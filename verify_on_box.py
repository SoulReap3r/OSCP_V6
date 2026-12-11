#!/usr/bin/env python3
"""Run the read-only enumeration commands from the Atlas Windows cards against a
real lab box and report which ones actually work there.

LAB USE ONLY. You pass the target and credentials at run time; nothing is stored
and nothing is written to the curriculum. Only read-only enumeration commands are
ever sent to the target - the destructive / exploit / file-transfer lines on the
same cards are listed as SKIP, never executed.

  python3 verify_on_box.py <ip> <user> <password-or-NThash> [options]

  --admin            the creds are local admin  -> use the nxc SMB exec channel
  --channel nxc|winrm   force a channel (default: winrm, or nxc with --admin)
  --domain DOMAIN    domain for the account (default: local auth)
  --cards id,id,...  card ids to pull commands from (default: the cards this
                     session edited)
  --dc-ip IP         value for $DC_IP / $DC_HOST (default: the target)
  --kali-ip IP       value for ATTACKER_IP / <KALI_IP> (default: auto-detected)
  --dry-run          print what would run, send nothing
  --timeout N        per-command seconds (default 40)

Channels:
  nxc    nxc smb <ip> ... -x "<cmd>"  (cmd lines) / -X "<cmd>" (PowerShell lines).
         Needs local admin. Pass-the-hash with -H when the secret is a hash.
  winrm  pipes each command to evil-winrm over stdin. Works for a user in Remote
         Management Users without admin. Hash auth with -H.
"""
import argparse, json, os, re, subprocess, sys, shutil, socket

HERE = os.path.dirname(os.path.abspath(__file__))
CURR = os.path.join(HERE, 'curriculum.json')

# Cards edited this session (Windows privesc + the download/upload reference cards).
DEFAULT_CARDS = [
    'v3-sa-37', 'v4-wpe-read', 'v3-sa-42c', 'v3-sa-42d', 'v3-ad-1', 'v3-shell-2',
    'v4-ad-lowpriv', 'v3-sa-39', 'v3-sa-42b', 'v3-wpe-1', 'v3-sa-38', 'v3-wpe-10',
    'v3-sa-40', 'v3-wpe-11', 'v3-sa-postwin-standalone', 'v3-wpe-0',
    'v8-sa-state-win', 'v8-sa-proof-win',
]

# Read-only enumeration: safe to run. Matched against the command start, after a
# leading `cmd /c "`, `powershell -c "` or `powershell -ep bypass -c "` wrapper
# is stripped. Anything not matching here is reported SKIP and never sent.
SAFE = re.compile(r'''^(
    whoami| systeminfo| ver\b| hostname| ipconfig| route\ print| arp\ -a|
    net\ user| net\ localgroup| net\ accounts| nltest|
    tasklist| netstat| query\ user| qwinsta|
    reg\ query| sc\.exe\ query| sc\.exe\ qc| sc\ query| sc\ qc| schtasks\ /query|
    cmdkey\ /list| icacls| cacls| dir\b| type\b| findstr| fsutil|
    wmic\ .*\ get| wmic\ qfe|
    Get-| gci| gc\b| ls\b| cat\b| echo\ %| set\b
)''', re.I | re.X)

# Never run, even if SAFE would match a prefix: these change box state, need a
# file on disk, or are Kali-side.
DANGER = re.compile(r'''(
    sc\.exe\ (config|stop|start)| sc\ (config|stop|start)| reg\ save| reg\ add|
    net\ user\ \S+\ \S+\ /add| /add\b| robocopy| diskshadow| vssadmin| ntdsutil|
    certutil| \biwr\b| Invoke-WebRequest| curl\ http| wget\ | bitsadmin|
    \bcopy\b| \bmove\b| del\ | Remove-Item| Set-Content| Out-File| >\ C:| >>\ C:|
    msfvenom| mingw| gcc| start\ /b| Start-Process| mshta| regsvr32| rundll32|
    \.exe\b.*-cmd| download\ | upload\ | Import-Module| IEX| DownloadString|
    accesschk| \bwp\.exe| \bsb\.exe| \bsh\.exe| PowerUp| PrivescCheck| Seatbelt|
    peasread| markreport| wes\.py| bloodhound| impacket-| evil-winrm| nxc |
    netexec| xfreerdp| GetUserSPNs| GetNPUsers| secretsdump
)''', re.I | re.X)

RESET = '\033[0m'; GRN = '\033[32m'; RED = '\033[31m'; YEL = '\033[33m'; DIM = '\033[2m'


def detect_kali_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(('10.10.10.10', 80))
        ip = s.getsockname()[0]; s.close(); return ip
    except Exception:
        return '127.0.0.1'


def is_hash(secret):
    return bool(re.fullmatch(r'[0-9a-fA-F]{32}', secret) or
                re.fullmatch(r'[0-9a-fA-F]{32}:[0-9a-fA-F]{32}', secret))


def strip_wrapper(cmd):
    m = re.match(r'^(?:cmd /c|powershell(?: -ep bypass)? -c|powershell -c) "(.*)"\s*$', cmd)
    return (m.group(1), True) if m else (cmd, False)


def subst(cmd, a):
    reps = {
        '$ALL_IPS_CSV': a.ip, '$ALL_IPS': a.ip, '$DC_IP': a.dc_ip, '$DC_HOST': a.dc_ip,
        '$IP': a.ip, '$SUBNET': a.ip + '/24', '$HOSTNAME': a.ip,
        'ATTACKER_IP': a.kali_ip, '<KALI_IP>': a.kali_ip,
        "'<USER>'": a.user, "'<PASS>'": a.secret, "'<DOMAIN>'": (a.domain or ''),
        "'<NTHASH>'": a.secret, '<USER>': a.user, '<PASS>': a.secret,
        '<DOMAIN>': (a.domain or ''), '<NTHASH>': a.secret, '<PORT>': '445',
    }
    for k, v in reps.items():
        cmd = cmd.replace(k, v)
    return cmd


def is_ps(inner):
    return bool(re.match(r'^\s*(Get-|Set-|Find-|New-|Add-|Import-|Invoke-|\$|gci|gc\b|ls\b|cat\b)', inner)) \
        or '| Select' in inner or '| Where' in inner or '| Sort' in inner or '-ErrorAction' in inner


def build_auth(a):
    """common nxc/evil-winrm auth args"""
    cred = ['-H', a.secret] if a.is_hash else ['-p', a.secret]
    scope = ['-d', a.domain] if a.domain else ['--local-auth']
    return cred, scope


def run_nxc(inner, ps, a):
    cred, scope = build_auth(a)
    flag = '-X' if ps else '-x'
    cmd = ['nxc', 'smb', a.ip, '-u', a.user] + cred + scope + [flag, inner]
    return cmd


def run_winrm(inner, ps, a):
    # evil-winrm has no domain/local switch; the username carries it if needed.
    cred = ['-H', a.secret] if a.is_hash else ['-p', a.secret]
    user = a.user if not a.domain else f'{a.user}'
    cmd = ['evil-winrm', '-i', a.ip, '-u', user] + cred
    # PowerShell session already; cmd lines run fine too. Pipe the line in.
    feed = inner + '\nexit\n'
    return cmd, feed


ANSI = re.compile(r'\033\[[0-9;]*m')
WINRM_NOISE = re.compile(r'^(Evil-WinRM|Info:|Warning:|\s*$)')


def execute(cmd, a, feed=None):
    try:
        p = subprocess.run(cmd, input=feed, capture_output=True, text=True, timeout=a.timeout)
        out = (p.stdout or '') + (p.stderr or '')
        return p.returncode, out
    except subprocess.TimeoutExpired:
        return 124, '(timeout)'
    except FileNotFoundError:
        return 127, f'(tool not found: {cmd[0]})'


def clean_winrm(out, inner):
    """strip ANSI, the banner, and the *Evil-WinRM* PS ...> command-echo prompts"""
    out = ANSI.sub('', out)
    lines = []
    for ln in out.splitlines():
        if WINRM_NOISE.match(ln):
            continue
        ln = re.sub(r'^\*Evil-WinRM\* PS \S+>\s?', '', ln)
        if ln.strip() in ('', inner.strip(), 'exit'):
            continue
        lines.append(ln)
    return '\n'.join(lines).strip()


WINRM_ERR = re.compile(r'is not recognized|FullyQualifiedErrorId|ParserError|'
                       r'CommandNotFoundException|ObjectNotFound|Access is denied|'
                       r'Cannot find|does not exist|Unauthorized|is denied', re.I)


FAIL_SIGNS = re.compile(r'STATUS_LOGON_FAILURE|STATUS_ACCESS_DENIED|ACCESS_DENIED|'
                        r'is not recognized|cannot find|failed|denied|Unauthorized|'
                        r'STATUS_|Error:', re.I)


def classify(rc, out, channel):
    if rc == 127:
        return 'TOOL', out.strip()
    if rc == 124:
        return 'TIMEOUT', ''
    low = out.lower()
    if 'logon_failure' in low or 'authentication failed' in low or ('[-]' in out and 'smb' in low):
        return 'AUTH', 'auth rejected'
    if 'access_denied' in low or 'unauthorized' in low or 'access is denied' in low:
        return 'DENIED', 'access denied (need higher privs?)'
    body = re.sub(r'^(SMB|WINRM)\s+\S+\s+\d+\s+\S+\s+\[[-*+]\].*$', '', out, flags=re.M).strip()
    if rc == 0 and body:
        return 'OK', body
    if rc == 0:
        return 'EMPTY', ''
    return 'FAIL', out.strip()


def main():
    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument('ip'); ap.add_argument('user'); ap.add_argument('secret')
    ap.add_argument('--admin', action='store_true')
    ap.add_argument('--channel', choices=['nxc', 'winrm'])
    ap.add_argument('--domain', default='')
    ap.add_argument('--cards', default='')
    ap.add_argument('--dc-ip', dest='dc_ip', default='')
    ap.add_argument('--kali-ip', dest='kali_ip', default='')
    ap.add_argument('--dry-run', action='store_true')
    ap.add_argument('--timeout', type=int, default=40)
    a = ap.parse_args()
    a.is_hash = is_hash(a.secret)
    a.dc_ip = a.dc_ip or a.ip
    a.kali_ip = a.kali_ip or detect_kali_ip()
    a.channel = a.channel or ('nxc' if a.admin else 'winrm')
    cards = a.cards.split(',') if a.cards else DEFAULT_CARDS

    if not shutil.which('nxc' if a.channel == 'nxc' else 'evil-winrm'):
        sys.exit(f'{a.channel} channel needs that tool on PATH')

    data = {x['id']: x for x in json.load(open(CURR))}
    print(f'{DIM}target {a.ip}  user {a.user}  {"hash" if a.is_hash else "password"}  '
          f'channel {a.channel}  domain {a.domain or "(local)"}  kali {a.kali_ip}{RESET}')
    print(f'{DIM}read-only enumeration only; exploit / transfer / Kali lines are SKIP{RESET}\n')

    tally = {}
    seen = set()
    for cid in cards:
        x = data.get(cid)
        if not x:
            print(f'{YEL}?? unknown card {cid}{RESET}'); continue
        print(f'\033[1m{cid}\033[0m  {x["title"]}')
        for o in (x.get('commands') or []) + (x.get('alternatives') or []):
            raw = (o.get('cmd') or '').strip()
            if not raw:
                continue
            if (o.get('env') or x.get('env')) == 'kali':
                continue  # runs on Kali, not the target
            inner, _ = strip_wrapper(raw)
            if DANGER.search(raw) or not SAFE.match(inner.strip()):
                print(f'  {DIM}SKIP  {raw[:88]}{RESET}')
                tally['SKIP'] = tally.get('SKIP', 0) + 1
                continue
            cmd_s = subst(raw, a)
            inner_s, _ = strip_wrapper(cmd_s)
            key = inner_s
            if key in seen:
                continue
            seen.add(key)
            ps = is_ps(inner_s)
            if a.dry_run:
                print(f'  {DIM}WOULD  [{"ps" if ps else "cmd"}] {inner_s[:84]}{RESET}')
                tally['DRY'] = tally.get('DRY', 0) + 1
                continue
            if a.channel == 'nxc':
                rc, out = execute(run_nxc(inner_s, ps, a), a)
                verd, note = classify(rc, out, a.channel)
            else:
                c, feed = run_winrm(inner_s, ps, a)
                rc, out = execute(c, a, feed)
                if rc in (124, 127):
                    verd, note = classify(rc, out, a.channel)
                elif 'Connection failure' in out or 'authorization' in out.lower() or 'Connection refused' in out:
                    verd, note = 'AUTH', 'evil-winrm could not connect / authenticate'
                else:
                    body = clean_winrm(out, inner_s)
                    if WINRM_ERR.search(body):
                        verd, note = 'FAIL', body.splitlines()[0][:160] if body else 'error'
                    elif body:
                        verd, note = 'OK', body
                    else:
                        verd, note = 'EMPTY', ''
            tally[verd] = tally.get(verd, 0) + 1
            col = {'OK': GRN, 'EMPTY': YEL, 'DENIED': YEL, 'AUTH': RED,
                   'FAIL': RED, 'TIMEOUT': RED, 'TOOL': RED}.get(verd, '')
            print(f'  {col}{verd:<7}{RESET}{inner_s[:80]}')
            if verd in ('FAIL', 'AUTH', 'TOOL') and note:
                print(f'          {DIM}{note[:160]}{RESET}')

    print('\n' + '  '.join(f'{k}={v}' for k, v in sorted(tally.items())))
    if tally.get('AUTH'):
        print(f'{RED}auth failed - check the credentials / channel / domain{RESET}')


if __name__ == '__main__':
    main()
