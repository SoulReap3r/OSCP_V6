#!/usr/bin/env python3
"""Exam rules held against the official source.

These are the rules that cost a whole machine when they are wrong, so they are
asserted rather than trusted: no prohibited technique may appear as a command,
and the facts confirmed in the OSCP+ Exam Guide must actually be on the cards."""
import os, sys, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pw import atlas, Checks

chk = Checks()

with atlas() as (page, js, qsa, texts, attrs, errors):
    cmds = js("""return data.flatMap(i=>(i.commands||[]).concat(i.alternatives||[])
                   .map(c=>({id:i.id,cmd:c.cmd})))""")
    prose = js("""return data.map(i=>[i.id,[i.title,i.description||'',i.objective||'',
                   i.interpretation||'',i.expected||''].join(' ')])""")
    allprose = ' '.join(p[1] for p in prose)

    # ── spoofing is prohibited: no poisoning flags anywhere ─────────────────
    poison = [c for c in cmds if re.search(r'responder', c['cmd'], re.I)
              and re.search(r'\s-\w*[dw]\w*\b', c['cmd'])]
    chk('no Responder command enables poisoning', not poison,
        str([c['cmd'] for c in poison]))
    resp = [c['cmd'] for c in cmds if re.search(r'responder', c['cmd'], re.I)]
    chk('Responder, where used, is analyze mode only',
        all('-A' in c for c in resp), str(resp))
    chk('the forced-authentication listener is a plain SMB server',
        any('impacket-smbserver' in c['cmd'] for c in cmds))
    chk('the poisoning ban is stated where Responder appears',
        'prohibited' in js("""return (data.find(i=>i.id==='v3-ad-6a')||{}).interpretation||''"""))

    # ── prohibited tools never appear as a command outside a warning card ───
    BANNED = {'sqlmap': r'\bsqlmap\b', 'nessus': r'\bnessus\b',
              'openvas': r'\bopenvas\b', 'db_autopwn': r'db_autopwn'}
    for name, pat in BANNED.items():
        bad = [c['id'] for c in cmds
               if re.search(pat, c['cmd'], re.I) and c['id'] not in ('v3-exam-1',)]
        chk(f'{name} is not used as a command', not bad, str(bad))

    # ── facts confirmed in the guide must be present ────────────────────────
    FACTS = [
        ('standalone split 10 access + 10 privesc', r'10 for initial access and 10'),
        ('AD set split 10 / 10 / 20', r'10 ?/ ?10 ?/ ?20'),
        ('scaled scoring and its date', r'1 December 2026'),
        ('24 reverts, resettable once', r'24 reverts, resettable once'),
        ('no Metasploit pivoting', r'Metasploit\s*\n?\s*pivoting is not allowed'),
        ('check counts as a Metasploit use', r'running check counts'),
        ('report clock starts at the scheduled end', r'SCHEDULED end time'),
        ('graded in report order', r'order they appear in your report'),
        ('AI chatbots prohibited', r'AI chatbots are prohibited'),
    ]
    for name, pat in FACTS:
        chk(name, bool(re.search(pat, allprose, re.I | re.S)))

    chk('the pass mark is not stated as a bare fact',
        not re.search(r'Pass mark: 70 points', allprose),
        'scaled scoring makes a raw 70 misleading')
    chk('tools the course does not teach say so',
        len([p[0] for p in prose if 'Not taught in PEN-200' in p[1]]) >= 4,
        str([p[0] for p in prose if 'Not taught in PEN-200' in p[1]]))
    # ── the course's own method must be reachable, not only the Kali-side one ──
    COURSE = [
        ('net user /domain from the host', r'net user /domain'),
        ('PowerView enumeration', r'PowerView'),
        ('SharpHound collected on the host', r'Invoke-BloodHound'),
        ('winrs lateral movement', r'winrs'),
        ('wmic process call create', r'process call create'),
        ('DCOM via MMC20', r'MMC20'),
        ('net accounts before spraying', r'net accounts'),
        ('hostnames not IPs for Kerberos', r'IP forces NTLM'),
        ('NSE is the allowed vulnerability scanner', r'script\.db'),
        ('unix-privesc-check as a second opinion', r'unix-privesc-check'),
        ('AppArmor can block a GTFOBins vector', r'aa-status'),
        ('SeShutdownPrivilege restarts a service', r'SeShutdown'),
        ('runas needs a GUI', r'runas needs a GUI'),
        ('smb-os-discovery needs SMBv1', r'smb-os-discovery needs SMBv1'),
    ]
    for name, pat in COURSE:
        chk(name, bool(re.search(pat, allprose + ' ' + ' '.join(c['cmd'] for c in cmds), re.I)))

    # ── one marker per course module, so a regression names the module ──────
    MODULES = [
        ('02 enumeration', r'script\.db'),
        ('03 web', r'http-enum'),
        ('04 exploits and AV', r'EXITFUNC'),
        ('05 password attacks', r'pw-nt-hash'),
        ('06 windows privesc', r'quickfixengineering'),
        ('07 linux privesc', r'unix-privesc-check'),
        ('08 pivoting', r'ProxyCommand'),
        ('09 metasploit', r'msfdb init'),
        ('10 active directory', r'MMC20'),
        ('11 methodology', r'IP forces NTLM'),
    ]
    hay = allprose + ' ' + ' '.join(c['cmd'] for c in cmds)
    for name, pat in MODULES:
        chk(f'module {name} is represented', bool(re.search(pat, hay, re.I)))

    chk('no JS errors', not errors, str(errors))

chk.finish()
