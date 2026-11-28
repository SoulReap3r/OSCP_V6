#!/usr/bin/env python3
"""Assign `scope` (domain-wide vs host-specific) and `ports` (service gating).

Both drive real UI behaviour, so this is deliberately conservative:

- `scope: "domain"` makes a task's progress shared across every workspace. Only
  tasks that genuinely ask a question about the DOMAIN get it; everything else
  stays host-specific, which is the default and needs no field.
- `ports` makes a task fold away on hosts that do not run the service. Applied
  only to service-specific enumeration, never to privilege escalation or
  general technique material, because a wrongly-gated task silently disappears.

Run with --dry to review assignments without writing.
"""
import json, io, os, sys, re
from collections import Counter

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'curriculum.json')

# Hand-assigned: the AD assume-breach workflow, where I know the intent exactly.
DOMAIN_IDS = {
    'v4-ad-02-dc', 'v3-ade-0', 'v3-ad-0', 'v3-ad-2', 'v3-ade-6', 'v3-ad-1',
    'v3-ade-4', 'v3-ade-7', 'v3-ade-8', 'v4-ad-10-review', 'v4-ad-13-reenum',
    'v3-ade-1', 'v3-ade-3', 'v4-ad-ref-bhqueries',
}
HOST_IDS = {  # explicitly host-specific even though they live in an AD phase
    'v3-ad-identify', 'v4-ad-05-hosts', 'v3-ade-5', 'v3-ad-2a',
    # these read as domain-wide to the heuristic but act on one chosen host
    'v3-ad-9b',   # share pillaging is per host, even when the shares are the DC's
    'v3-adx-9',   # KrbRelayUp is local privesc on the host you already hold
}

# Phases whose tasks are candidates for domain scope at all.
AD_PHASE_RE = re.compile(r'^AD Set:|^Reference: AD ')

# A task in an AD phase is domain-wide if it queries the directory rather than
# acting on one chosen host.
DOMAIN_HINT = re.compile(
    r'\$DC_IP|ldap://|GetUserSPNs|GetNPUsers|bloodhound|secretsdump.*-just-dc|'
    r'DCSync|golden|silver ticket|krbtgt|ms-DS-MachineAccountQuota|enum_trusts|'
    r'\bSYSVOL\b|NETLOGON|adcs|certipy|GPO', re.I)
HOST_HINT = re.compile(
    r'evil-winrm|xfreerdp|psexec|wmiexec|smbexec|--local-auth|lsassy|'
    r'\bmimikatz\b|runas|\btsclient\b|@\$IP', re.I)

# Service gating. Only phases listed in PORT_PHASES are gated at all.
PORT_PHASES = {'Standalone: Service Enumeration', 'Standalone: Service Exploitation', 'Standalone: Web Attacks'}
SERVICE_PORTS = [
    (r'\bsmb\b|\bsamba\b|smbclient|smbmap|445',        ['445', '139']),
    (r'\bldap\b',                                       ['389', '636', '3268']),
    (r'\bkerberos\b|\bkrb\b',                           ['88']),
    (r'\bftp\b',                                        ['21']),
    (r'\bssh\b',                                        ['22']),
    (r'\bsmtp\b|\bmail\b',                              ['25']),
    (r'\bdns\b|zone transfer|dnsrecon|\bdig\b',         ['53']),
    (r'\bsnmp\b',                                       ['161']),
    (r'\bnfs\b|showmount',                              ['2049']),
    (r'\brdp\b|remote desktop',                         ['3389']),
    (r'\bwinrm\b',                                      ['5985', '5986']),
    (r'\bmssql\b|sql server',                           ['1433']),
    (r'\bmysql\b|mariadb',                              ['3306']),
    (r'\bpostgres',                                     ['5432']),
    (r'\bredis\b',                                      ['6379']),
    (r'\bvnc\b',                                        ['5900']),
    (r'\bpop3\b|\bimap\b',                              ['110', '143']),
    (r'\brpc\b|rid.?brute|rid.?cycl',                   ['135', '111']),
]
WEB_PORTS = ['80', '443', '8080', '8443']
WEB_RE = re.compile(r'\bweb\b|http|burp|gobuster|feroxbuster|ffuf|nikto|wpscan|'
                    r'sqlmap|xss|lfi|rfi|ssti|idor|csrf|upload|directory', re.I)


def blob(i):
    return ' '.join([i.get('title', ''), i.get('description', ''),
                     i.get('objective', '') or '',
                     ' '.join(c['cmd'] + ' ' + c.get('explanation', '')
                              for c in i.get('commands', [])),
                     ' '.join(a['cmd'] for a in i.get('alternatives', []) or [])])


def main():
    dry = '--dry' in sys.argv
    data = json.load(io.open(SRC, encoding='utf-8'))
    dom = host = gated = 0
    report = []

    for i in data:
        b = blob(i)
        # ── scope ──
        if i['id'] in DOMAIN_IDS:
            i['scope'] = 'domain'; dom += 1; why = 'explicit'
        elif i['id'] in HOST_IDS:
            i.pop('scope', None); host += 1; why = 'explicit host'
        elif AD_PHASE_RE.match(i['phase']) and i.get('kind') != 'reference':
            dh, hh = len(DOMAIN_HINT.findall(b)), len(HOST_HINT.findall(b))
            if dh and dh > hh:
                i['scope'] = 'domain'; dom += 1; why = f'heuristic d{dh}/h{hh}'
            else:
                i.pop('scope', None); host += 1; why = f'heuristic d{dh}/h{hh}'
        else:
            i.pop('scope', None); why = ''
        if why:
            report.append((i.get('scope', 'host'), i['id'], i['phase'][:26], i['title'][:52], why))

        # ── ports ──
        if i['phase'] in PORT_PHASES and i.get('kind') != 'reference':
            ports = []
            if i['phase'] == 'Standalone: Web Attacks' or WEB_RE.search(i['title']):
                ports = list(WEB_PORTS)
            else:
                for pat, ps in SERVICE_PORTS:
                    if re.search(pat, i['title'], re.I):
                        ports = ps; break
            if ports:
                i['ports'] = ports; gated += 1
            else:
                i.pop('ports', None)
        else:
            i.pop('ports', None)

    if not dry:
        io.open(SRC, 'w', encoding='utf-8').write(
            json.dumps(data, indent=1, ensure_ascii=False) + '\n')

    print(f'scope: {dom} domain-wide, {host} host-specific (AD phases only)')
    print(f'ports: {gated} tasks service-gated')
    print('\nscope assignments:')
    for sc, tid, ph, ti, why in sorted(report):
        print(f'  {sc:7} {tid:22} {ph:27} {ti:54} {why}')
    if dry:
        print('\n(dry run - nothing written)')


if __name__ == '__main__':
    main()
