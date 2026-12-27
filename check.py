#!/usr/bin/env python3
"""Pre-deploy checks for OSCP Atlas.

A bad command in this tool gets read under exam pressure and trusted, so
nothing ships without passing these. Exit code is non-zero if any check fails.

  python3 -I check.py          run everything
  python3 -I check.py --quick  skip the per-command shell parsing (the slow one)
"""
import json, io, os, re, shutil, sys, subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
CURR_JSON = os.path.join(HERE, 'curriculum.json')
CURR_JS = os.path.join(HERE, 'curriculum.js')

SUB = {'$SUBNET': '10.10.10.0/24', '$ALL_IPS': '10.10.10.5 10.10.10.6', '$DC_IP': '10.10.10.1', '$IP': '10.10.10.5',
       '$HOSTNAME': 'box', '$DC_HOST': 'dc01', '<PORTS>': '22,80', '<SNMP_PORT>': '4444',
       'ATTACKER_IP': '10.10.14.2'}
WIN = re.compile(
    r'^\s*(reg|powershell|cmd|certutil|copy|type|clip|net |netsh|wmic|dir |schtasks|'
    r'sc |sc\.exe |icacls|systeminfo|tasklist|nltest|dsquery|setspn|vssadmin|Get-|Set-|Invoke-|'
    r'New-|Add-|Find-|Import-|Start-|\d+\.\.\d+ \| |\.\\|[A-Za-z]:\\|IEX|\$env:|msiexec|mshta|regsvr32|'
    r'rundll32|bitsadmin|cmdkey|findstr|ipconfig|diskshadow|ntdsutil|dnscmd|gpupdate|'
    r'lsadump|privilege|token|sekurlsa|kerberos|crypto|misc|for /f|echo Set |'
    r'MATCH |SELECT |SET )', re.I)

failures = []


def ok(msg):
    print('  ok    ' + msg)


def bad(msg, detail=()):
    print('  FAIL  ' + msg)
    for d in list(detail)[:25]:
        print('          ' + str(d))
    failures.append(msg)


def all_cmds(data):
    # 2026-12-12: READ step entries can carry a `sample` string field (real
    # winPEAS output rendered as an inline box). The step itself still has
    # step:true + empty cmd, which the downstream checks already exempt - no
    # extra filtering needed here.
    for i in data:
        stage_cmds = [c for st in (i.get('attack') or [])
                      for c in st.get('commands', []) + (st.get('alternatives') or [])]
        for c in i.get('commands', []) + stage_cmds + (i.get('alternatives') or []):
            yield i, c


def check_parsers(data):
    for f in ('app.js', 'custom-methodology.js'):
        r = subprocess.run(['node', '--check', os.path.join(HERE, f)],
                           capture_output=True, text=True)
        ok(f + ' parses') if r.returncode == 0 else bad(f + ' does not parse',
                                                        [r.stderr.strip()[:200]])
    css = io.open(os.path.join(HERE, 'style.css'), encoding='utf-8').read()
    (ok if css.count('{') == css.count('}') else
     lambda m: bad(m))('style.css braces balanced')


def check_generated(data):
    js = io.open(CURR_JS, encoding='utf-8').read()
    m = re.search(r'window\.__CURRICULUM__=(.*);\s*$', js, re.S)
    if not m:
        return bad('curriculum.js has no window.__CURRICULUM__ assignment')
    gen = json.loads(m.group(1).replace('<\\/', '</'))
    if gen != data:
        return bad('curriculum.js is STALE relative to curriculum.json — run build-curriculum.py')
    ok(f'curriculum.js matches curriculum.json ({len(data)} tasks)')
    ids = [i['id'] for i in data]
    (ok if len(set(ids)) == len(ids) else lambda m: bad(m, ['duplicate ids']))('task ids unique')


def check_schema(data):
    issues = []
    STATUSES = {'todo', 'working', 'done', 'done_find', 'done_none', 'na', 'blocked', 'review'}
    ENVS = {'kali', 'windows', 'linux', 'either', 'mixed'}
    ids = {i['id'] for i in data}
    for i in data:
        if not i.get('objective'):
            issues.append(f"{i['id']}: no objective (unconverted)")
        if i.get('kind') not in ('check', 'reference'):
            issues.append(f"{i['id']}: kind={i.get('kind')!r}")
        if i.get('env') not in ENVS:
            issues.append(f"{i['id']}: env={i.get('env')!r}")
        alternatives = i.get('alternatives') or []
        if any('rowKey' in row for row in alternatives):
            keys = [row.get('rowKey') for row in alternatives]
            if not all(isinstance(k, str) and re.fullmatch(r'w[0-9]+', k) for k in keys) or len(set(keys)) != len(keys):
                issues.append(f"{i['id']}: every alternative needs a unique saved row key")
        max_commands = 9 if i['id'] == 'v6-exp-snmp' else 4
        if len(i.get('commands', [])) > max_commands:
            issues.append(f"{i['id']}: {len(i['commands'])} primary commands (max {max_commands})")
        # An attack stage is a second half of the same card, held to the same
        # bar: it is a thing you do, so it needs a goal, commands, what you
        # should see and what it means.
        for n, st in enumerate(i.get('attack') or []):
            where = f"{i['id']} attack[{n}]"
            if len(st.get('commands', [])) > 4:
                issues.append(f"{where}: {len(st['commands'])} commands (max 4)")
            for f in ('title', 'objective', 'commands', 'expected', 'interpretation'):
                if not st.get(f):
                    issues.append(f"{where}: missing {f}")
        for dd in i.get('decision') or []:
            if dd.get('set') not in STATUSES:
                issues.append(f"{i['id']}: decision status {dd.get('set')!r}")
        if 'leadsFrom' in i:
            src = next((x for x in data if x['id'] == i['leadsFrom']), None)
            if i.get('leads') or not src or not src.get('leads'):
                issues.append(f"{i['id']}: leadsFrom must name a card with leads, and replaces this card's own")
        for L in i.get('leads') or []:
            if not L.get('see') or not L.get('then'):
                issues.append(f"{i['id']}: lead needs both 'see' and 'then'")
            if L.get('next') and L['next'] not in ids:
                issues.append(f"{i['id']}: lead points at unknown card {L['next']!r}")
            if 'cmd' in L and not (isinstance(L['cmd'], str) and L['cmd'].strip()):
                issues.append(f"{i['id']}: lead cmd must be a non-empty string")
            if 'group' in L and not (isinstance(L['group'], str) and L['group'].strip()):
                issues.append(f"{i['id']}: lead group must be a non-empty string")
        if i.get('kind') == 'check':
            for f in ('expected', 'interpretation'):
                if not i.get(f):
                    issues.append(f"{i['id']}: check missing {f}")
    bad(f'{len(issues)} schema problems', issues) if issues else ok('every task has a complete card')


def check_resources(data):
    dead = set()
    for i, c in all_cmds(data):
        if '2>/dev/null' in c['cmd']:
            continue
        for p in re.findall(r'/usr/share/[A-Za-z0-9_.%/-]+', c['cmd']):
            p = p.rstrip('.,;:)')
            if not os.path.exists(p):
                dead.add(f"{i['id']}: {p}")
    bad(f'{len(dead)} dead resource paths', sorted(dead)) if dead else ok('no dead resource paths')


def check_tokens(data):
    issues = []
    for i, c in all_cmds(data):
        if '$SUBNET/24' in c['cmd']:
            issues.append(f"{i['id']}: $SUBNET/24 (already includes /24)")
        if re.search(r'(?<![-\w])certipy(?!-ad)', c['cmd']):
            issues.append(f"{i['id']}: bare 'certipy' (Kali ships certipy-ad)")
        if re.search(r'(?<![-\w])nxc\b.*--spider_plus', c['cmd']):
            issues.append(f"{i['id']}: --spider_plus is a module (-M spider_plus), not a flag")
        # a low-priv dir on C:\Windows\Temp can say File Not Found for a file that is there
        if re.match(r'cmd /c "dir [A-Za-z]:\\', c['cmd']):
            issues.append(f"{i['id']}: file check uses dir - use if exist <path> (echo OK) else (echo MISSING)")
    bad(f'{len(issues)} executable/token defects', issues) if issues else ok('tokens and executables clean')


def check_links(data):
    # Word-anchored: an unanchored 'erb' matched "Kerberos" and an unanchored
    # 'api' matches plenty of prose, which produced confident nonsense.
    TOPIC = {'lfi': r'\blfi\b|file inclusion', 'rfi': r'\brfi\b|remote file',
             'cmdinj': r'command inj|cmd inj|bypass filters', 'upload': r'\bupload',
             'wordpress': r'wordpress', 'drupal': r'drupal', 'jwt': r'\bjwt\b',
             'api': r'\bapi\b', 'vhost': r'\bvhost|subdomain',
             'ssti': r'\bssti\b|template inj|\btwig\b|\bjinja\b|\berb\b|freemarker|velocity',
             'sql': r'\bsql\b|sqli|union attack|mssql|postgres|mysql|nosql',
             'xxe': r'\bxxe\b', 'ssrf': r'\bssrf\b',
             'deser': r'deserial|ysoserial|phpggc', 'traversal': r'traversal|path traversal',
             'cgi': r'shellshock|\bcgi\b', 'iis': r'\biis\b',
             'webdav': r'webdav|cadaver', 'brute': r'brute|default cred'}
    topics = lambda s: {k for k, p in TOPIC.items() if re.search(p, s.lower())}
    bad_links = []
    for i in data:
        tt = topics(i['title'])
        if not tt:
            continue
        for l in i.get('links') or []:
            lt = topics(l.get('label', ''))
            if lt and not (tt & lt):
                bad_links.append(f"{i['id']} ({i['title'][:34]}) -> {l.get('label')}")
    (bad(f'{len(bad_links)} links point at the wrong topic', bad_links)
     if bad_links else ok('reference links match their task topic'))


# 2026-12-12 (v9): seeAlso / inline step links / lead-next / jumpToCard targets
# must resolve to a card that exists. Catches dead refs after a card is deleted
# or a tab is removed.
def check_dangling_refs(data):
    ids = {i['id'] for i in data}
    bad_refs = []
    for i in data:
        for s in i.get('seeAlso') or []:
            if not isinstance(s, dict):   # a bare 'card-id' string crashed this check
                bad_refs.append(f"{i['id']}: seeAlso entry {s!r} is not {{id, title}}")
                continue
            if s.get('id') and s['id'] not in ids:
                bad_refs.append(f"{i['id']}: seeAlso -> {s['id']} (missing)")
        for k in ('commands', 'alternatives'):
            for o in i.get(k) or []:
                for lid, _ in (o.get('links') or []):
                    if lid not in ids:
                        bad_refs.append(f"{i['id']} ({k} link): {lid} (missing)")
        for L in i.get('leads') or []:
            if L.get('next') and L['next'] not in ids:
                bad_refs.append(f"{i['id']} (lead): {L['next']} (missing)")
        for d in i.get('decision') or []:
            if d.get('next') and d['next'] not in ids:
                bad_refs.append(f"{i['id']} (decision): {d['next']} (missing)")
    (bad(f'{len(bad_refs)} refs point at a card that no longer exists', bad_refs)
     if bad_refs else ok('every seeAlso / link / lead / decision points at a card that exists'))


def check_shell(data):
    n = 0
    broken = []
    lead_cmds = [(i, {'cmd': L['cmd'], 'lead': True}) for i in data for L in i.get('leads') or [] if L.get('cmd')]
    for i, c in list(all_cmds(data)) + lead_cmds:
        s = c['cmd']
        # a lead's cmd is always a Kali line, so it is parsed even with a VAR=value prefix
        if not c.get('lead') and (WIN.match(s) or not re.match(r'^\s*[a-z0-9_./$~-]+(\s|$)', s)):
            continue
        t = s
        for k, v in SUB.items():
            t = t.replace(k, v)
        n += 1
        for sh in ('bash', 'zsh'):
            if subprocess.run([sh, '-n'], input=t, capture_output=True,
                              text=True).returncode != 0:
                broken.append(f"{i['id']}: {s[:70]}")
                break
    (bad(f'{len(broken)} commands do not parse', broken)
     if broken else ok(f'{n} shell commands parse in bash and zsh'))


# Files a card tells the target to fetch from Kali must exist in ~/evil, or the
# chain breaks at the transfer step (certutil CANNOT_CONNECT / file not found
# cost a whole card in the lab). Names the card itself generates are allowed.
GENERATED = re.compile(r'^(shell|rev|payload|evil|tool|exploit|script|s)\.[a-z0-9]+$|^(tool|xxe|dirtypipe|PwnKit|bypass\.ps1|amsi-bypass\.ps1)$')
SERVED = re.compile(r'https?://(?:ATTACKER_IP|<KALI_IP>)(?::\d+)?/([A-Za-z0-9_.\-]+)')

def check_served(data):
    evil = os.path.expanduser('~/evil')
    if not os.path.isdir(evil):
        ok('served-file check skipped (no ~/evil on this machine)'); return
    have = set(os.listdir(evil))
    missing = {}
    for i, c in all_cmds(data):
        for f in SERVED.findall(c['cmd'] if isinstance(c, dict) else str(c)):
            if f not in have and not GENERATED.match(f):
                missing.setdefault(f, []).append(i['id'])
    (bad(f'{len(missing)} served files missing from ~/evil',
         [f'{f} <- {", ".join(ids)}' for f, ids in sorted(missing.items())])
     if missing else ok('every file a card serves from Kali is staged in ~/evil'))


# Card text that names an AD tab must name one that exists. The AD group was
# renumbered twice (v8, v9) and stale "AD Set: Credential Attacks" style
# pointers survived in the user's custom items. Any "AD Set: " in card text
# (curriculum.json, phase fields aside, and custom-methodology.js) must start
# with a current AD tab name.
def check_ad_tab_names(data):
    tabs = sorted({i['phase'] for i in data if i['phase'].startswith('AD Set: ')}, key=len, reverse=True)
    stale = []
    def scan(text, where):
        for m in re.finditer(r'AD Set: ', text):
            rest = text[m.start():]
            if not any(rest.startswith(t) for t in tabs):
                stale.append(f'{where}: {rest[:45]!r}')
    def walk(o, where):
        if isinstance(o, dict):
            for k, v in o.items():
                if k != 'phase':
                    walk(v, where)
        elif isinstance(o, list):
            for v in o:
                walk(v, where)
        elif isinstance(o, str):
            scan(o, where)
    for i in data:
        walk(i, i['id'])
    custom = io.open(os.path.join(HERE, 'custom-methodology.js'), encoding='utf-8').read()
    for n, line in enumerate(custom.splitlines(), 1):
        if not line.lstrip().startswith('//'):
            scan(line, f'custom-methodology.js:{n}')
    (bad(f'{len(stale)} pointers to AD tabs that no longer exist', stale)
     if stale else ok('every "AD Set: ..." in card text names a current AD tab'))


# The same for prose pointers: "→ <name> tab" must end with the name of a tab
# that exists - a phase (full or without its "Standalone: " style prefix,
# "Reference: X" also as "X Reference") or one of the AD-loop labels app.js
# draws (AD_TAB_LABELS, AD_BRANCH).
def check_arrow_tab_names(data):
    names = set()
    for ph in {i['phase'] for i in data}:
        short = ph.split(': ', 1)[-1]
        names |= {ph.lower(), short.lower()}
        if ph.startswith('Reference: '):
            names.add((short + ' Reference').lower())
    app = io.open(os.path.join(HERE, 'app.js'), encoding='utf-8').read()
    m = re.search(r'const AD_TAB_LABELS=\{(.*?)\};', app, re.S)
    if m:
        names |= {v.lower() for v in re.findall(r":'([^']+)'", m.group(1))}
    m = re.search(r"const AD_BRANCH=\{label:'([^']+)'", app)
    if m:
        names.add(m.group(1).lower())
    # The top page-nav buttons (Checklist / Findings / Summary / Workbook /
    # Loot) are navigation tabs too, so "→ Loot tab" is a real pointer.
    names |= {re.sub(r'^[^A-Za-z]+', '', lbl).strip().lower()
              for lbl in re.findall(r'data-page="[^"]*">([^<]+)</button>',
                                    io.open(os.path.join(HERE, 'index.html'), encoding='utf-8').read())}
    texts = [(i['id'], json.dumps({k: v for k, v in i.items() if k != 'phase'}, ensure_ascii=False)) for i in data]
    texts.append(('custom-methodology.js', io.open(os.path.join(HERE, 'custom-methodology.js'), encoding='utf-8').read()))
    stale = []
    for where, t in texts:
        for m in re.finditer(r'→\s*([^→\n"\\]{1,80}?)\s+tab\b', t):
            ref = m.group(1).strip().lower()
            if not any(ref.endswith(n) for n in names):
                stale.append(f'{where}: → {m.group(1)} tab')
    (bad(f'{len(stale)} "→ ... tab" pointers name a tab that does not exist', stale)
     if stale else ok('every "→ ... tab" pointer names a current tab'))


# sub() in app.js fills the legacy "dom/user:" impacket form with the active
# user name. Unanchored, it also ate Windows switches after a space -
# "net use \\\\x\\s /user:k k", "runas /user:", "lsadump::dcsync /user:" -
# and rendered the user name in their place. Take the regex straight from
# app.js and prove it leaves every space-preceded "/user:" in the curriculum
# alone.
def check_user_switch(data):
    app = io.open(os.path.join(HERE, 'app.js'), encoding='utf-8').read()
    m = re.search(r"\.replace\(/((?:[^/\\\n]|\\.)*\\/user:\(\?!password\\b\))/g", app)
    if not m:
        bad('the "/user:" substitution regex was not found in app.js'); return
    rx = re.compile(m.group(1))
    hit = []
    for i, c in all_cmds(data):
        cmd = c['cmd'] if isinstance(c, dict) else str(c)
        for mm in rx.finditer(cmd):
            if mm.start() == 0 or cmd[mm.start() - 1].isspace():
                hit.append(f"{i['id']}: {cmd[:70]}")
    (bad(f'{len(hit)} Windows "/user:" switches would be replaced by the user name', hit)
     if hit else ok('the "/user:" substitution leaves Windows switches (net use, runas, dcsync) alone'))


# A command whose explanation sells it as pass-the-hash must actually pass a
# hash: impacket -hashes, nxc/evil-winrm -H, or xfreerdp /pth:. Otherwise it
# renders a password (or a literal user:password) and quietly fails the one
# thing it promised.
PTH_DESC = re.compile(r'authenticate with (?:a|the) hash', re.I)
PTH_FLAG = re.compile(r'(?:^|\s)-hashes\b|(?:^|\s)-H\b|/pth:')
# identify / crack tools describe the hash, they do not pass it
PTH_SKIP = re.compile(r'^(?:hashid|hashid2|hashcat|john)\b')
def check_pth(data):
    bad_lines = []
    for i, c in all_cmds(data):
        cmd = c['cmd'] if isinstance(c, dict) else str(c)
        exp = (c.get('explanation', '') if isinstance(c, dict) else '')
        if not cmd or PTH_SKIP.match(cmd.strip()):
            continue
        if PTH_DESC.search(exp) and not PTH_FLAG.search(cmd):
            bad_lines.append(f"{i['id']}: {cmd[:70]}")
    (bad(f'{len(bad_lines)} pass-the-hash lines render without a hash flag', bad_lines)
     if bad_lines else ok('every pass-the-hash line passes a hash (-hashes / -H / /pth:)'))


# nxc_plus is not nxc: it runs the domain and the local pass itself and never
# stops at a hit, so --local-auth / --continue-on-success make argparse exit,
# and there is no --full. Its -t is ONE argument (comma-separated), so the
# space-separated $ALL_IPS splits into stray positionals - use $ALL_IPS_CSV.
NXCPLUS_BAD = re.compile(r'--local-auth\b|--continue-on-success\b|--full\b|\$ALL_IPS\b(?!_)')
def check_nxcplus(data):
    hit = []
    for i, c in all_cmds(data):
        cmd = c['cmd'] if isinstance(c, dict) else str(c)
        if re.match(r'\s*nxc_plus\b', cmd) and NXCPLUS_BAD.search(cmd):
            hit.append(f"{i['id']}: {cmd[:80]}")
    (bad(f'{len(hit)} nxc_plus lines use flags it does not take', hit)
     if hit else ok('nxc_plus lines use only its own flags (no --local-auth / --continue-on-success / --full, -t as CSV)'))


# PowerShell 5.1 (evil-winrm) rejects & as a separator: "The ampersand (&)
# character is not allowed". A line shown on a PowerShell route - its route
# names evil-winrm/PowerShell, or it is untagged on a card that has such a route
# or a ps shell option - may not chain with an unquoted & or &&. Wrap it in
# cmd /c "..." or split it. shell:'cmd' and Kali lines are exempt.
PS_ROUTE = re.compile(r'evil-winrm|powershell', re.I)
def _routes(c):
    r = c.get('route')
    return r if isinstance(r, list) else ([r] if r else [])
def ps_amp_lines(data):
    hit = []
    for i in data:
        L = (i.get('commands') or []) + (i.get('alternatives') or [])
        has_ps = any(PS_ROUTE.search(r) for c in L for r in _routes(c)) or \
                 any(s.get('id') == 'ps' for s in (i.get('shells') or []))
        if not has_ps:
            continue
        for c in L:
            cmd = c.get('cmd') or ''
            if not cmd or c.get('shell') == 'cmd' or (c.get('env') or i.get('env')) == 'kali' or c.get('step'):
                continue
            if 'KALI' in (c.get('section') or '').upper():
                continue  # a KALI section runs in bash, where && is valid
            rs = _routes(c)
            if rs and not any(PS_ROUTE.search(r) for r in rs):
                continue
            bare = re.sub(r"'[^']*'|\"[^\"]*\"", '', cmd)
            bare = re.sub(r'\d?>&\d', '', bare)
            # A leading PowerShell call operator invokes a path/expression;
            # only later ampersands are command separators on this route.
            bare = re.sub(r'^\s*&\s*(?=\()', '', bare)
            if '&' in bare:
                hit.append(f"{i['id']}: {cmd[:80]}")
    return hit
def check_ps_amp(data):
    hit = ps_amp_lines(data)
    (bad(f'{len(hit)} lines shown on a PowerShell route chain with an unquoted &', hit)
     if hit else ok('no unquoted & chaining on a PowerShell / evil-winrm route'))


# 2026-12-11 (v9): evil-winrm's download/upload strip backslashes and fail
# ("Download failed. Check filenames or paths"). The remote path must use
# forward slashes: download C:/Windows/Temp/wp.txt wp.txt. Impacket's
# mssqlclient upload is a different helper and accepts Windows paths.
def check_evilwinrm_slash(data):
    hit = [f"{i['id']}: {c['cmd'][:80]}" for i, c in all_cmds(data)
           if re.match(r'^(download|upload) ', c.get('cmd') or '') and '\\' in c['cmd']
           and c.get('client') != 'mssqlclient']
    (bad(f'{len(hit)} evil-winrm download/upload lines use a backslash path (use forward slashes)', hit)
     if hit else ok('every evil-winrm download/upload path uses forward slashes'))


# 2026-12-13: the impacket tools that only talk to the DC take -dc-ip/-dc-host,
# never -target-ip, -target or -no-smb (argparse: "unrecognized arguments").
# Only the @<target> tools (psexec, wmiexec, smbexec, secretsdump, mssqlclient,
# smbclient...) take -target-ip. Flags below are each tool's -h on this Kali
# (Impacket 0.13); every -flag on the line must be one of them.
IMPACKET_DC_FLAGS = {
    'GetUserSPNs': '-aesKey -dc-host -dc-ip -debug -h -hashes -k -machine-only -no-pass -no-preauth -no-rc4 -outputfile -request -request-machine -request-user -save -stealth -target-domain -ts -usersfile',
    'GetNPUsers': '-aesKey -dc-host -dc-ip -debug -format -h -hashes -k -no-pass -outputfile -request -ts -usersfile',
    'GetADUsers': '-aesKey -all -dc-host -dc-ip -debug -h -hashes -k -no-pass -ts -user',
    'findDelegation': '-aesKey -dc-host -dc-ip -debug -disabled -h -hashes -k -no-pass -target-domain -ts -user',
    'getTGT': '-aesKey -dc-ip -debug -h -hashes -k -no-pass -principalType -service -ts',
    'getST': '-additional-ticket -aesKey -altservice -dc-ip -debug -dmsa -force-forwardable -h -hashes -identity -impersonate -k -no-pass -renew -self -spn -ts -u2u',
    'addcomputer': '-aesKey -baseDN -computer-group -computer-name -computer-pass -dc-host -dc-ip -debug -delete -domain-netbios -h -hashes -k -method -no-add -no-pass -port -ts',
    'rbcd': '-action -aesKey -dc-host -dc-ip -debug -delegate-from -delegate-to -h -hashes -k -no-pass -ts -use-ldaps',
}
IMPACKET_DC_RE = re.compile(r'(?:impacket-|examples/)(' + '|'.join(IMPACKET_DC_FLAGS) + r')(?:\.py)?\s+([^|;&]*)')


def impacket_dc_flag_gaps(data):
    hit = []
    for i, c in all_cmds(data):
        for tool, args in IMPACKET_DC_RE.findall(c.get('cmd') or ''):
            ok_flags = set(IMPACKET_DC_FLAGS[tool].split())
            badf = [f for f in re.findall(r'(?:^|\s)(-[A-Za-z][\w-]*)', args) if f not in ok_flags]
            if badf:
                hit.append(f"{i['id']}: {tool} rejects {' '.join(badf)} :: {c['cmd'][:70]}")
    return hit


# 2026-12-13: sections whose every step is a "what this means -> go there" row.
# Each step in them must carry at least one link button, so a row never ends
# in prose with nowhere to jump (the HTTP / web* row on Kerberoasting did).
LINKED_SECTIONS = {('v3-ad-3', 'SERVICE ACCOUNT TYPES')}


def linked_section_gaps(data):
    hit = []
    for i in data:
        for card, sec in LINKED_SECTIONS:
            if i['id'] != card:
                continue
            rows = [c for c in (i.get('commands') or []) + (i.get('alternatives') or []) if c.get('section') == sec]
            if not rows:
                hit.append(f'{card}: section {sec} is gone - update LINKED_SECTIONS')
            hit += [f"{card} / {sec}: no link button :: {(c.get('explanation') or c.get('cmd') or '')[:60]}"
                    for c in rows if not c.get('links')]
    return hit


def check_linked_sections(data):
    hit = linked_section_gaps(data)
    (bad(f'{len(hit)} link-row steps have no link button', hit)
     if hit else ok(f'every step in the link-row sections has a link button ({", ".join(f"{a} {b}" for a, b in LINKED_SECTIONS)})'))


# 2026-12-13: Loot's spray lists are plain file names, run from the folder you
# saved them in (users_domain.txt, never ~/loot/users_domain.txt). markreport's
# own ~/loot/<target>.json store is a real tool path and stays.
def check_loot_paths(data):
    hit = [f"{i['id']}: {(c.get('cmd') or '')[:70]}" for i, c in all_cmds(data)
           if '~/loot/' in (c.get('cmd') or '') + (c.get('explanation') or '') + (c.get('note') or '')
           and 'markreport' not in (c.get('cmd') or '')]
    (bad(f'{len(hit)} lines name ~/loot/ (use the plain list file name)', hit)
     if hit else ok('Loot list files are plain names on every card (no ~/loot/ prefix)'))


# 2026-12-13: CVE research belongs on the Standalone tabs (v3-recon-searchmap and
# friends). No AD Set card may run searchmap in a cmd field; a step that LINKS
# to v3-recon-searchmap is the way to point there. nmap -sCV is held to the same
# rule except where the user kept it (AD_SCV_KEEP, with the reason).
AD_SCV_KEEP = {
    'v3-ad-identify': '1 Breach fingerprint: the user kept its nmap lines (2026-12-13)',
}


def ad_scan_gaps(data):
    hit = []
    for i in data:
        if not i['phase'].startswith('AD Set'):
            continue
        for c in (i.get('commands') or []) + (i.get('alternatives') or []):
            cmd = c.get('cmd') or ''
            if 'searchmap' in cmd:
                hit.append(f"{i['id']} ({i['phase']}): runs searchmap :: {cmd[:60]}")
            elif '-sCV' in cmd and i['id'] not in AD_SCV_KEEP:
                hit.append(f"{i['id']} ({i['phase']}): nmap -sCV :: {cmd[:60]}")
    return hit


def check_ad_no_cve_scan(data):
    hit = ad_scan_gaps(data)
    (bad(f'{len(hit)} AD Set lines run searchmap or -sCV (link to v3-recon-searchmap instead)', hit)
     if hit else ok(f'no AD Set line runs searchmap or -sCV ({len(AD_SCV_KEEP)} kept: {", ".join(AD_SCV_KEEP)})'))


# 2026-12-14: Atlas Paths. Every query in paths/queries.js has its own test in
# tests/paths/queries.test.js, titled '<id>: ...' - no query ships untested.
# Every card a path step opens (NEXT) must exist.
def paths_query_gaps(data):
    qf, tf = os.path.join(HERE, 'paths', 'queries.js'), os.path.join(HERE, 'tests', 'paths', 'queries.test.js')
    if not os.path.exists(qf):
        return []
    src = open(qf, encoding='utf-8').read()
    body = src[src.index('const QUERIES'):]
    ids = re.findall(r"\{id: '([a-z0-9-]+)'", body)
    tests = open(tf, encoding='utf-8').read() if os.path.exists(tf) else ''
    hit = [f'{q}: no test titled \'{q}: ...\' in tests/paths/queries.test.js' for q in ids
           if not re.search(r"test\('" + re.escape(q) + r":", tests)]
    have = {i['id'] for i in data}
    nxt = src[src.index('const NEXT'):src.index('const DEFAULT_TEMPLATE')]
    hit += [f'NEXT card {c} does not exist' for c in re.findall(r"card: '([^']+)'", nxt) if c not in have]
    if not ids:
        hit.append('no queries found in paths/queries.js (QUERIES moved?)')
    return hit


def check_paths_queries(data):
    hit = paths_query_gaps(data)
    (bad(f'{len(hit)} Atlas Paths query / card problems', hit)
     if hit else ok('every Atlas Paths query has its own test and every path-step card exists'))


# 2026-12-14: Next Moves rules (paths/rules.json) stay exam-agnostic and tested:
# every rule has a test titled '<id>: ...' in tests/paths/rules.test.js, uses
# a condition rules.js knows, opens a card that exists, and no template holds a
# lab's own value - a domain, host, user, IP - or $IP (the selected box; rules
# use {target.ip}). Values come only from the state at render time.
NEXT_LAB_WORDS = re.compile(r'oscp\.exam|corp\.local|celia|almeda|web_svc|sql_svc|mary\.williams|joe\.helpdesk|'
                            r'\bms0\d\b|\bdc0\d\b|secura|tom_admin', re.I)
NEXT_FQDN = re.compile(r'\b[a-z0-9-]+\.(local|exam|htb|lab|test|corp|internal|yzx)\b', re.I)
NEXT_IP = re.compile(r'\b\d{1,3}(\.\d{1,3}){3}\b')


def next_rule_gaps(data):
    rf = os.path.join(HERE, 'paths', 'rules.json')
    if not os.path.exists(rf):
        return []
    try:
        rules = json.load(open(rf, encoding='utf-8'))
    except ValueError as exc:
        return [f'paths/rules.json does not parse: {exc}']
    tests = open(os.path.join(HERE, 'tests', 'paths', 'rules.test.js'), encoding='utf-8').read()
    engine = open(os.path.join(HERE, 'paths', 'rules.js'), encoding='utf-8').read()
    conds = set(re.findall(r'^\s{4}(\w+)\(state', engine, re.M))
    have = {i['id'] for i in data}
    hit, ids = [], [r.get('id') for r in rules]
    hit += [f'duplicate rule id {i}' for i in sorted({i for i in ids if ids.count(i) > 1})]
    for r in rules:
        rid = r.get('id', '?')
        if not re.search(r"test\('" + re.escape(rid) + r":", tests):
            hit.append(f"{rid}: no test titled '{rid}: ...' in tests/paths/rules.test.js")
        if r.get('match') not in conds:
            hit.append(f"{rid}: unknown condition {r.get('match')!r} (rules.js has {', '.join(sorted(conds))})")
        if r.get('cardId') not in have:
            hit.append(f"{rid}: cardId {r.get('cardId')!r} is not a card")
        # a HIGH rule also shows as one line in the loose-ends strip on the card tabs: it needs a short form
        if r.get('confidence') == 'high' and not (r.get('short') or '').strip():
            hit.append(f"{rid}: HIGH rule with no 'short' (the one line the card tabs' loose-ends strip shows)")
        tpls = [r.get('text', ''), r.get('short', '') or '', r.get('command', ''), r.get('commandNoCred', '') or '', r.get('textExhausted', '') or ''] + list((r.get('textByResult') or {}).values())
        for t in tpls:
            for rx, why in ((NEXT_LAB_WORDS, 'a lab value'), (NEXT_FQDN, 'a domain name'), (NEXT_IP, 'an IP')):
                m = rx.search(t)
                if m:
                    hit.append(f'{rid}: template holds {why} ({m.group(0)!r}) - use a token')
            if re.search(r'\$IP\b', t):
                hit.append(f'{rid}: $IP in a template - use {{target.ip}}')
    return hit


def check_next_rules(data):
    hit = next_rule_gaps(data)
    n = len(json.load(open(os.path.join(HERE, 'paths', 'rules.json')))) if os.path.exists(os.path.join(HERE, 'paths', 'rules.json')) else 0
    (bad(f'{len(hit)} Next Moves rule problems', hit)
     if hit else ok(f'all {n} Next Moves rules tested, exam-agnostic, on known conditions and real cards'))


def check_impacket_dc_flags(data):
    hit = impacket_dc_flag_gaps(data)
    (bad(f'{len(hit)} DC-only impacket lines carry a flag the tool rejects (-target-ip/-target/-no-smb belong to @<target> tools)', hit)
     if hit else ok(f'every DC-only impacket line ({", ".join(IMPACKET_DC_FLAGS)}) uses only flags its -h lists'))


# 2026-12-11 (v9): one command, one home card per Windows tab. The same command
# text on two cards of a Windows tab fails - keep it on its home card and link
# from the others (a step with links). Cards for different roles (forRole ad /
# standalone) never show together, so twins across roles are fine. DUP_ALLOW
# holds the deliberate repeats, each with its reason.
DUP_TAB = re.compile(r'Windows')
DUP_ALLOW = {
    "xfreerdp3 /v:$IP /u:'<USER>' /p:'<PASS>' /cert:ignore /dynamic-resolution /drive:evil,/home/mark/evil":
        'the RDP route block every transfer section opens with',
    'net localgroup administrators':
        'the "Not sure" check on the state picker - the picker decides with it',
    'sc.exe qc <ServiceName>':
        'verify step inside each service chain, on that chain\'s own service',
    'cmd /c "sc.exe stop <ServiceName> && sc.exe start <ServiceName>"':
        'trigger step that ends each service chain',
    'listener_add --addr 0.0.0.0:443 --to 127.0.0.1:443 --tcp':
        'each callback card needs the Ligolo relay command beside its payload',
}
def dup_lines(data):
    seen = {}
    for i in data:
        if not DUP_TAB.search(i.get('phase', '')):
            continue
        for c in (i.get('commands') or []) + (i.get('alternatives') or []):
            t = (c.get('cmd') or '').strip()
            if t and t not in DUP_ALLOW:
                seen.setdefault((i['phase'], t), {}).setdefault(i['id'], i.get('forRole'))
    hit = []
    for (ph, t), cards in seen.items():
        roles = set(cards.values())
        if len(cards) > 1 and not (None not in roles and len(roles) == len(cards)):
            hit.append(f"{ph}: {t[:70]}  <- {', '.join(cards)}")
    return hit
def check_dup_lines(data):
    hit = dup_lines(data)
    (bad(f'{len(hit)} commands repeated on two cards of one Windows tab (keep one home, link the rest)', hit)
     if hit else ok('every command on a Windows tab has one home card'))


# 2026-12-11 audit: a cracking line names a rule file that is not on this Kali
# (best64.rule is under /usr/share/john/rules here, hashcat ships best66.rule).
# The command then fails in a way that reads like the hash being wrong. Every
# -r <path> on a hashcat/john line must exist on disk.
RULE_ARG = re.compile(r'(?:^|\s)-r\s+(\S+)')
def check_rule_files(data):
    hit = []
    for i, c in all_cmds(data):
        cmd = c['cmd'] if isinstance(c, dict) else str(c)
        if not re.match(r'\s*(sudo\s+)?(hashcat|john)\b', cmd):
            continue
        for r in RULE_ARG.findall(cmd):
            r = r.strip("'\"")
            if r.startswith('/') and not os.path.exists(r):
                hit.append(f"{i['id']}: {r}")
    (bad(f'{len(hit)} cracking lines name a rule file that is not on this Kali', hit)
     if hit else ok('every hashcat/john -r rule file exists on this Kali'))


# BloodHound CE's File Ingest takes only CE-format zips (bloodhound-ce-python,
# SharpHound 2.x); bloodhound-python writes legacy data and CE rejects it. A
# line that sends you to CE must name a CE collector, and the CE collector
# must be installed here.
def check_bh_formats(data):
    hit = []
    for i, c in all_cmds(data):
        if not isinstance(c, dict):
            continue
        text = (c.get('cmd') or '') + ' ' + (c.get('explanation') or '')
        if (re.match(r'\s*(sudo\s+)?bloodhound-start\b', c.get('cmd') or '') or 'File Ingest' in text) \
                and not re.search(r'bloodhound-ce-python|SharpHound', text):
            hit.append(f"{i['id']}: sends you to BloodHound CE without naming a CE collector")
        if re.match(r'\s*bloodhound-ce-python\b', c.get('cmd') or '') and not shutil.which('bloodhound-ce-python'):
            hit.append(f"{i['id']}: bloodhound-ce-python is not installed (sudo apt install bloodhound-ce-python)")
    (bad(f'{len(hit)} BloodHound CE lines would get a legacy zip', hit)
     if hit else ok('every BloodHound CE line names a CE collector, and bloodhound-ce-python is installed'))


# Two cards with the same title in one phase render as a duplicate - unless
# they are role twins (forRole 'ad' vs 'standalone'), which the role gate shows
# one at a time.
def check_dup_titles(data):
    seen = {}
    hit = []
    for i in data:
        seen.setdefault((i['phase'], i['title']), []).append(i)
    for (ph, t), L in seen.items():
        if len(L) < 2:
            continue
        roles = [x.get('forRole') for x in L]
        if len(L) == 2 and sorted(roles) == ['ad', 'standalone']:
            continue
        hit.append(f"{ph} / {t[:50]}: {[x['id'] for x in L]}")
    (bad(f'{len(hit)} titles appear twice in one phase', hit)
     if hit else ok('no duplicate card title in a phase (role twins excepted)'))


# An entry with no cmd renders an empty code box unless it is step:true, which
# the page shows as a plain instruction line (no <pre>, no copy button).
def check_empty_cmd(data):
    hit = [f"{i['id']}: {(c.get('explanation') or '')[:60]}" for i, c in all_cmds(data)
           if isinstance(c, dict) and not (c.get('cmd') or '').strip() and not c.get('step')]
    (bad(f'{len(hit)} command entries have an empty cmd without step:true', hit)
     if hit else ok('every empty cmd entry is a step:true instruction'))


# A command box that holds prose ("# BloodHound GUI: right-click...", "Open the
# Findings page...") gets a copy button and a shell parse for a sentence. Prose
# is a step:true instruction. A line starting with "# " or reading like an
# English sentence (Capitalised word, then two lowercase words) must be a step;
# Windows cmdlets (Get-...), SQL and the report template (##) are not prose.
PROSE = re.compile(r'^(#\s|[A-Z][a-z]+ [a-z]+ [a-z]+)')
def check_prose_cmd(data):
    hit = []
    for i, c in all_cmds(data):
        cmd = c['cmd'] if isinstance(c, dict) else str(c)
        if isinstance(c, dict) and not c.get('step') and PROSE.match(cmd) and not WIN.match(cmd):
            hit.append(f"{i['id']}: {cmd[:70]}")
    (bad(f'{len(hit)} command boxes hold prose - make them step:true', hit)
     if hit else ok('no prose in a command box (instructions are step:true)'))


# 2026-12-15: the crack ladder is OffSec's "rockyou + shipped rules" and
# nothing past it: rockyou, rockyou + best66.rule -O, rockyou +
# rockyou-30000.rule -O, then "wrong path". hashcat 7 ships best66 (best64 is
# gone); john's best64 is not a drop-in (hashcat skips the john-syntax rules:
# 77 lines in, 20 candidates out). Bigger third-party rule sets and online
# crackers are not the exam's answer. Also covers Next Moves' rules.json.
CRACK_BANNED = re.compile(r'OneRule|best64\.rule|weakpass|crackstation|hashmob', re.I)
CRACK_BANNED_TEXT = re.compile(r'OneRule|NotSoSecure|password_cracking_rules|weakpass|crackstation|hashmob', re.I)
RULE_DIRS = ('/usr/share/hashcat/rules/', '/usr/share/john/rules/')
def hashcat_segments(cmd):
    return [seg.strip() for seg in re.split(r'&&|\|\||;|\|', cmd or '') if re.match(r'\s*(sudo\s+)?hashcat\b', seg)]
def check_crack_ladder(data):
    lines = [(i['id'], c) for i, c in all_cmds(data) if isinstance(c, dict)]
    try:
        lines += [('rules.json:' + r['id'], {'cmd': r.get('command') or ''}) for r in json.load(open('paths/rules.json'))]
    except FileNotFoundError:
        pass
    banned, badrule, w3 = [], [], []
    for cid, c in lines:
        cmd = c.get('cmd') or ''
        if CRACK_BANNED.search(cmd):
            banned.append(f"{cid}: {cmd[:80]}")
        for seg in hashcat_segments(cmd):
            if '--stdout' not in seg:   # a rule preview, not a crack
                badrule += [f"{cid}: -r {r}" for r in (x.strip("'\"") for x in RULE_ARG.findall(seg))
                            if not r.startswith(RULE_DIRS)]
            if re.search(r'(^|\s)-w\s*3\b', seg) and 'optional' not in ((c.get('explanation') or '') + (c.get('useWhen') or '')).lower():
                w3.append(f"{cid}: {seg[:80]}")
    banned += [f"{i['id']}: card text" for i in data
               if CRACK_BANNED_TEXT.search(json.dumps({k: v for k, v in i.items() if k not in ('commands', 'alternatives', 'attack')}))]
    (bad(f'{len(banned)} lines name OneRule / best64.rule / an online cracker (ladder: rockyou, best66, rockyou-30000)', banned)
     if banned else ok('no OneRule, best64.rule, weakpass, crackstation or hashmob anywhere'))
    (bad(f'{len(badrule)} hashcat -r paths outside /usr/share/hashcat/rules or /usr/share/john/rules', badrule)
     if badrule else ok('every hashcat -r rule is under /usr/share/hashcat/rules or /usr/share/john/rules'))
    (bad(f'{len(w3)} hashcat lines use -w 3 without saying it is optional', w3)
     if w3 else ok('-w 3 only on lines that say it is optional'))


# winPEAS has one home card (v3-sa-37): every other card links to it instead
# of carrying its own download, so a fix to the transfer chain lands once.
def check_winpeas_home(data):
    hit = [f"{i['id']}: {c['cmd'][:70]}" for i, c in all_cmds(data)
           if isinstance(c, dict) and 'winPEASx64.exe' in (c.get('cmd') or '') and i['id'] != 'v3-sa-37']
    (bad(f'{len(hit)} winPEAS downloads outside the WinPEAS card', hit)
     if hit else ok('winPEAS is downloaded on its home card only'))


# 2026-12-12: tools stage in the shell user's own %TEMP%. Confirmed on MS01:
# C:\Windows\Temp is not writable for a low-priv user there, %TEMP% is. Any
# on-box line (not a Kali line, not a step or sample) that names
# C:\Windows\Temp fails - unless it carries elevated:true, which marks a line
# that only ever runs as admin / SYSTEM (where C:\Windows\Temp is writable).
WINTEMP = re.compile(r'C:[\\/]Windows[\\/]Temp', re.I)
KALI_LINE = re.compile(r'^(impacket-|cd ~/evil|smbclient |nxc |evil-winrm |xfreerdp|sudo |proxychains)')
def check_tab_sections(data):
    """tabSection draws a divider where the section changes, so each section
    must be one unbroken run of cards inside its tab, and a tab that uses
    sections puts every card in one."""
    bad_runs=[]
    for ph in dict.fromkeys(i['phase'] for i in data):
        cards=[i for i in data if i['phase']==ph]
        if not any(i.get('tabSection') for i in cards): continue
        seen=[];prev=object()
        for i in cards:
            sec=i.get('tabSection')
            if not isinstance(sec,str) or not sec.strip(): bad_runs.append(f"{i['id']}: no tabSection in sectioned tab {ph}")
            elif sec!=prev and sec in seen: bad_runs.append(f"{i['id']}: '{sec}' split into two runs in {ph}")
            if sec!=prev: seen.append(sec)
            prev=sec
        notes=[i['id'] for i in cards if i.get('tabSectionNote') and not i.get('tabSection')]
        bad_runs+= [f"{n}: tabSectionNote without tabSection" for n in notes]
    (bad('tabSection runs broken', bad_runs) if bad_runs else ok('tabSection: every sectioned tab is unbroken runs, every card in one'))

# 2026-12-12: a sectioned card draws a heading only where `section` changes
# (armWorkflowLayout), and a line with no section does not reset it - so it is
# drawn under the previous heading. Every line of a sectioned card needs one,
# text steps (step:true) included: no step skip here, unlike the other checks.
# SECTION_PENDING holds known cards still to be sectioned, with the reason.
SECTION_PENDING = {
    'v3-sa-41': '22 legacy alternatives with no section render under WINDOWS.OLD - needs sectioning',
}
def cmd_section_gaps(data):
    hit = []
    for i in data:
        L = (i.get('commands') or []) + (i.get('alternatives') or [])
        if i['id'] in SECTION_PENDING or not any(c.get('section') for c in L):
            continue
        miss = [c.get('cmd') or '(text) ' + (c.get('explanation') or '') for c in L if not c.get('section')]
        if miss:
            hit.append(f"{i['id']}: {len(miss)} line(s) with no section, first: {miss[0][:60]}")
    return hit
def check_cmd_sections(data):
    hit = cmd_section_gaps(data)
    (bad(f'{len(hit)} sectioned cards have lines with no section (text steps count)', hit)
     if hit else ok(f'every line of a sectioned card has a section, text steps included ({len(SECTION_PENDING)} pending: {", ".join(SECTION_PENDING)})'))

def check_windows_temp(data):
    hit = [f"{i['id']}: {c['cmd'][:80]}" for i, c in all_cmds(data)
           if isinstance(c, dict) and WINTEMP.search(c.get('cmd') or '') and not c.get('step')
           and c.get('env') != 'kali' and not KALI_LINE.match(c.get('cmd') or '') and not c.get('elevated')]
    (bad(f'{len(hit)} on-box lines stage in C:\\Windows\\Temp - use %TEMP% (elevated:true only for admin/SYSTEM-only lines)', hit)
     if hit else ok('every on-box download/run/check stages in %TEMP% (C:\\Windows\\Temp only on elevated:true lines)'))


# 2026-12-12: samples (real tool output rendered as a box inside a READ step)
# are a step field, not a numbered step of their own. Fail the three ways this
# has gone wrong before: a leftover "What the ... output looks like" step, a
# sample field on a non-step, or a sample rendered through the command tokenizer.
def check_samples(data):
    hit = []
    for i in data:
        for k in ('commands', 'alternatives'):
            for o in i.get(k) or []:
                exp = (o.get('explanation') or '')
                if exp.startswith('What the ') and 'output looks like' in exp:
                    hit.append(f"{i['id']}: leftover 'What the ... output looks like' step")
                if o.get('sample'):
                    if not o.get('step'):
                        hit.append(f"{i['id']}: sample on a non-step (would get its own number)")
                    if (o.get('cmd') or '').strip():
                        hit.append(f"{i['id']}: sample alongside a real cmd (would render through the tokenizer)")
    (bad(f'{len(hit)} sample-rendering problems', hit)
     if hit else ok('every sample is a field on a step, never its own numbered command'))


# 2026-12-12: flag two cards in distinct roles (e.g. standalone vs ad) whose
# visible commands overlap by more than 50% - usually one was copied from the
# other and will drift. check_dup_lines already covers whole-tab identical
# lines; this is the cross-role variant.
def check_card_overlap(data):
    def cmds(x):
        return {(c.get('cmd') or '').strip() for c in (x.get('commands') or []) + (x.get('alternatives') or []) if (c.get('cmd') or '').strip()}
    pairs = []
    for i, a in enumerate(data):
        for b in data[i+1:]:
            # only compare pairs likely to overlap by intent: close ids or same bare id
            ai, bi = a['id'], b['id']
            if not (ai.replace('-standalone','') == bi.replace('-standalone','')
                    or ai.endswith('-standalone') and ai[:-len('-standalone')] == bi
                    or bi.endswith('-standalone') and bi[:-len('-standalone')] == ai):
                continue
            ca, cb = cmds(a), cmds(b)
            if not ca or not cb:
                continue
            shared = ca & cb
            overlap = 100 * len(shared) // max(len(ca), len(cb))
            if overlap > 50:
                pairs.append(f"{ai} vs {bi}: {overlap}% overlap ({len(shared)} shared / {max(len(ca), len(cb))} max)")
    (bad(f'{len(pairs)} card pairs overlap > 50% of their commands', pairs)
     if pairs else ok('no near-duplicate card pairs (standalone vs ad twins)'))


# 2026-12-16: the Active cred picker groups every Loot cred by scope + type
# (domain / local / machine x password / NT hash / crack-only / key-ticket).
# Loot rows live in state.json, outside the repo, so the guard sits on the code
# that makes them: every kind Loot can hold maps to exactly one picker group,
# app.js's crack-only set is the Paths engine's, every place that adds a cred
# sets both kind and scope, and the dump parser only emits known kinds. An
# untyped row from an old state lands in UNKNOWN TYPE with a Loot warning.
def js_set(src, name):
    m = re.search(r'const ' + re.escape(name) + r"\s*=\s*(?:new Set\()?\[([^\]]*)\]", src)
    return set(re.findall(r"'([^']+)'", m.group(1))) if m else None


def cred_group_gaps():
    src = io.open(os.path.join(HERE, 'app.js'), encoding='utf-8').read()
    gaps = []
    kinds = js_set(src, 'LOOT_KINDS')
    sets = {n: js_set(src, n) for n in ('CRED_PW_KINDS', 'CRED_NT_KINDS', 'CRED_CRACK_ONLY', 'CRED_OTHER_KINDS')}
    if kinds is None or any(v is None for v in sets.values()):
        return ['app.js: LOOT_KINDS or a CRED_*_KINDS / CRED_CRACK_ONLY set is missing']
    for k in sorted(kinds | {'hash'}):
        homes = [n for n, v in sets.items() if k in v]
        if len(homes) != 1:
            gaps.append(f"kind '{k}' maps to {len(homes)} picker groups ({', '.join(homes) or 'none'})")
    sa = io.open(os.path.join(HERE, 'paths', 'state-adapter.js'), encoding='utf-8').read()
    eng = js_set(sa, 'CRACK_ONLY')
    if eng != sets['CRED_CRACK_ONLY']:
        gaps.append(f"CRED_CRACK_ONLY {sorted(sets['CRED_CRACK_ONLY'])} != state-adapter CRACK_ONLY {sorted(eng or [])}")
    # every creds.push(...) gives the new row a kind and a scope
    for m in re.finditer(r'creds\.push\(\s*(\{|\w+)', src):
        line = src.count('\n', 0, m.start()) + 1
        if m.group(1) == '{':
            lit, after = src[m.start(1):src.index('});', m.start(1)) + 1], ''
        else:
            v = m.group(1)
            d = src.rfind(f'const {v}=' + '{', 0, m.start())
            if d < 0 or m.start() - d > 800:
                gaps.append(f'app.js:{line}: creds.push({v}) - no object literal for {v} in reach')
                continue
            end = src.index('};', d)
            lit, after = src[d:end], src[end:m.start()]
        if not re.search(r"\bkind:\s*(?!''|\"\")\S", lit):
            gaps.append(f'app.js:{line}: a cred added without kind')
        if not (re.search(r'\bscope:', lit) or re.search(r'\.scope=', after)):
            gaps.append(f'app.js:{line}: a cred added without scope')
    # the dump parser's add(user, secret, KIND, ...) only emits kinds Loot knows
    i = src.find('function lootParseDump(')
    body = src[i:src.find('\nfunction ', i + 10)]
    for k in re.findall(r"\badd\([^;]*?,\s*'([a-z0-9-]+)'\s*,", body):
        if k not in kinds:
            gaps.append(f"lootParseDump adds kind '{k}', not in LOOT_KINDS")
    return gaps


def check_cred_groups(data):
    gaps = cred_group_gaps()
    (bad(f'{len(gaps)} Loot cred typing gaps (the Active cred picker cannot group them)', gaps)
     if gaps else ok('every Loot cred gets a scope and a type, and every type has one Active cred group'))


# 2026-12-16: smbmap is deprecated (it often resets the connection on
# SMB-signed targets). It may stay as a fallback, never as a primary, and every
# smbmap line says so. On the two Service tabs every line that runs commands
# through SMB/WMI (psexec, smbexec, wmiexec, atexec, nxc -x/-X) carries
# needs:'admin', so it gets the NEEDS LOCAL ADMIN tag and greys for a cred that
# only has a login on the box.
SMBMAP_NOTE = 'smbmap often fails on SMB-signed targets with ECONNRESET (error 104)'
EXEC_LINE = re.compile(r'^\s*(?:sudo\s+|proxychains4\s+(?:-q\s+)?)?(?:impacket-(?:psexec|smbexec|wmiexec|atexec)\b|nxc\s+(?:smb|wmi)\b.*\s-[xX]\s)')
def smb_tier_gaps(data):
    hit = []
    for i in data:
        for k, c in [('primary', c) for c in i.get('commands') or []] + [('alt', c) for c in i.get('alternatives') or []]:
            cmd = c.get('cmd') or ''
            if re.match(r'\s*smbmap\b', cmd):
                if k == 'primary':
                    hit.append(f"{i['id']}: smbmap as a primary :: {cmd[:60]}")
                if SMBMAP_NOTE not in (c.get('explanation') or ''):
                    hit.append(f"{i['id']}: smbmap line without the signing note :: {cmd[:60]}")
            if i['phase'] in ('Standalone: Service Exploitation', 'Standalone: Service Enumeration') \
                    and EXEC_LINE.search(cmd) and c.get('needs') != 'admin':
                hit.append(f"{i['id']}: exec line without needs:'admin' :: {cmd[:60]}")
    return hit


def check_smb_tiers(data):
    hit = smb_tier_gaps(data)
    (bad(f'{len(hit)} smbmap / admin-exec lines out of line', hit)
     if hit else ok("smbmap only as a noted fallback; Service-tab exec lines carry needs:'admin'"))


# 2026-12-16: the nxc_plus paste reads loot (SAM / LSA / GPP), sessions and
# pivots, and two Next Moves rules fire on what it stores. Guards:
# - a rule on a paste-fed condition is tested on the nxc_plus fixture
#   (its '<id>: ...' test reads tests/fixtures/nxcplus-loot.txt), and that
#   fixture holds the section the condition reads;
# - the parser survives a truncated paste (every prefix of the fixture, and
#   the fixture with each section cut out) and dedupes a double paste on
#   (user, hash or password, scope, box).
PASTE_CONDS = {'boxSession': 'LOGGED-ON USERS', 'boxPivot': 'NETWORK INTERFACES'}
NXC_FIXTURE = os.path.join(HERE, 'tests', 'fixtures', 'nxcplus-loot.txt')
def paste_loot_gaps():
    hit = []
    rf = os.path.join(HERE, 'paths', 'rules.json')
    tests = open(os.path.join(HERE, 'tests', 'paths', 'rules.test.js'), encoding='utf-8').read()
    fx = open(NXC_FIXTURE, encoding='utf-8').read() if os.path.exists(NXC_FIXTURE) else ''
    if not fx:
        return ['tests/fixtures/nxcplus-loot.txt is missing (make it with tests/fixtures/make_nxcplus_fixture.py)']
    for r in json.load(open(rf, encoding='utf-8')):
        sec = PASTE_CONDS.get(r.get('match'))
        if not sec:
            continue
        m = re.search(r"\ntest\('" + re.escape(r['id']) + r":(.*?)(?=\ntest\(|\Z)", tests, re.S)
        if not m or not re.search(r'NXC_FIX|boxesFromPaste\(', m.group(1).split('\n', 1)[-1]):
            hit.append(f"{r['id']}: its test does not read the nxc_plus fixture (tests/fixtures/nxcplus-loot.txt)")
        if '── ' + sec not in fx:
            hit.append(f"{r['id']}: the nxc_plus fixture has no '── {sec}' section for {r['match']} to read")
    js = r"""
const I = require(process.argv[1] + '/paths/probe-import.js');
const fx = require('fs').readFileSync(process.argv[2], 'utf8'), lines = fx.split('\n'), bad = [];
const n = l => ['hashes', 'secrets', 'sessions', 'pivots'].map(k => l[k].length).join('/');
for (let i = 0; i <= lines.length; i++) { try { I.parse(lines.slice(0, i).join('\n'), 'x'); } catch (e) { bad.push('prefix of ' + i + ' lines throws: ' + e.message); break; } }
const heads = lines.map((l, i) => /^\s*── /.test(l) ? i : -1).filter(i => i >= 0);
for (let k = 0; k < heads.length; k++) {
  const cut = lines.slice(0, heads[k]).concat(lines.slice(heads[k + 1] || lines.length));
  try { I.parse(cut.join('\n'), 'x'); } catch (e) { bad.push('without "' + lines[heads[k]].trim().slice(0, 40) + '" throws: ' + e.message); }
}
const one = I.parse(fx, 'x').loot, two = I.parse(fx + '\n' + fx, 'x').loot;
if (n(one) !== n(two)) bad.push('a double paste reads ' + n(two) + ', a single one ' + n(one) + ' (hashes/secrets/sessions/pivots)');
if (!one.hashes.length || !one.secrets.length || !one.sessions.length || !one.pivots.length) bad.push('the fixture reads ' + n(one) + ': a section is not parsed');
console.log(JSON.stringify(bad));
"""
    try:
        out = subprocess.run(['node', '-e', js, HERE, NXC_FIXTURE], capture_output=True, text=True, timeout=60)
        hit += json.loads(out.stdout.strip() or '["node produced no output: ' + out.stderr.strip()[:120].replace('"', "'") + '"]')
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        hit.append(f'could not run the paste parser under node: {exc}')
    return hit


def check_paste_loot(data):
    hit = paste_loot_gaps()
    (bad(f'{len(hit)} nxc_plus paste-import problems', hit)
     if hit else ok('nxc_plus paste: paste-fed rules tested on the fixture; truncated and double pastes parse cleanly'))


def main():
    quick = '--quick' in sys.argv
    data = json.load(io.open(CURR_JSON, encoding='utf-8'))
    print(f'=== OSCP Atlas checks ({len(data)} tasks) ===')
    check_parsers(data)
    check_generated(data)
    check_schema(data)
    check_resources(data)
    check_tokens(data)
    check_links(data)
    check_rule_files(data)
    check_bh_formats(data)
    check_crack_ladder(data)
    check_cred_groups(data)
    check_smb_tiers(data)
    check_dup_titles(data)
    check_empty_cmd(data)
    check_served(data)
    check_ad_tab_names(data)
    check_arrow_tab_names(data)
    check_user_switch(data)
    check_pth(data)
    check_nxcplus(data)
    check_ps_amp(data)
    check_dup_lines(data)
    check_evilwinrm_slash(data)
    check_impacket_dc_flags(data)
    check_loot_paths(data)
    check_ad_no_cve_scan(data)
    check_paths_queries(data)
    check_next_rules(data)
    check_paste_loot(data)
    check_linked_sections(data)
    check_windows_temp(data)
    check_tab_sections(data)
    check_cmd_sections(data)
    check_dangling_refs(data)
    check_samples(data)
    check_card_overlap(data)
    if quick:
        print('  skip  per-command shell parsing (--quick)')
    else:
        check_shell(data)
    print()
    if failures:
        print(f'FAILED: {len(failures)} check(s)')
        return 1
    print('ALL CHECKS PASSED')
    return 0


if __name__ == '__main__':
    sys.exit(main())
