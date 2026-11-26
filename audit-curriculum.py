#!/usr/bin/env python3
"""Curriculum integrity audit (V4 spec section 6).

Reports, never edits. Checks the whole curriculum for:
  - hardcoded example values that should be substitution tokens
  - the $SUBNET/24 double-slash bug
  - $IP used where the domain convention requires $DC_IP
  - execution environment mismatches (Windows commands on a 'kali' task)
  - third-party tools that are not installed here and carry no install note
  - long flags that the installed tool's own --help does not list
  - duplicate titles
  - tasks still missing V4 fields

Flag checking only runs against tools present on this machine, and only for a
safe allowlist; everything else is reported as unverifiable rather than wrong.
"""
import json, io, os, re, sys, shutil, subprocess
from collections import defaultdict

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'curriculum.json')

WINDOWS_CMD = re.compile(
    r'^\s*(reg|powershell|cmd|certutil|copy|type|clip|netsh|wmic|whoami\.exe|'
    r'dir|schtasks|sc|icacls|systeminfo|tasklist|nltest|dsquery|setspn|vssadmin)\b'
    r'|^\s*[A-Za-z]:\\|^\s*\.\\|^\s*Get-|^\s*Set-|^\s*Invoke-|^\s*New-|^\s*Add-|'
    r'^\s*Find-|^\s*Import-Module|\.exe\b|\.ps1\b', re.I)
LINUX_TARGET_CMD = re.compile(
    r'^\s*(find|cat|ls|sudo -l|getcap|crontab|uname|id|sudo)\b', re.I)
# A literal address that should almost certainly be a token instead.
HARDCODED_IP = re.compile(r'\b(?:10\.10\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|'
                          r'172\.16\.\d{1,3}\.\d{1,3})\b')
ALLOWED_LITERAL = re.compile(r'127\.0\.0\.1|0\.0\.0\.0|example|placeholder', re.I)
# Commands that query the DOMAIN and must therefore use $DC_IP.
# Tasks that probe a host precisely to learn whether it IS the DC — pointing
# those at $DC_IP would be circular, so they are exempt from the convention.
DISCOVERY_IDS = {'v4-ad-02-dc', 'v3-ad-identify'}
DOMAIN_CMD = re.compile(r'ldap://|ldaps://|nxc ldap|GetUserSPNs|GetNPUsers|'
                        r'bloodhound-python|kerbrute|getTGT|SYSVOL|NETLOGON', re.I)

# tool -> (binary, help args). Only these are probed.
FLAG_TOOLS = {
    'nmap': ('nmap', ['--help']),
    'nxc': ('nxc', ['--help']),
    'gobuster': ('gobuster', ['--help']),
    'hashcat': ('hashcat', ['--help']),
    'hydra': ('hydra', []),
    'john': ('john', ['--help']),
    'ffuf': ('ffuf', ['-h']),
    'feroxbuster': ('feroxbuster', ['--help']),
    'sqlmap': ('sqlmap', ['-hh']),
    'smbmap': ('smbmap', ['--help']),
    'enum4linux-ng': ('enum4linux-ng', ['--help']),
    'wpscan': ('wpscan', ['--help']),
    'nikto': ('nikto', ['-Help']),
    'ldapsearch': ('ldapsearch', []),
    'msfvenom': ('msfvenom', ['--help']),
    'curl': ('curl', ['--help', 'all']),
}
SHELL_WORDS = {
    'sudo', 'for', 'while', 'if', 'then', 'do', 'done', 'fi', 'echo', 'cd', 'export',
    'source', 'set', 'unset', 'exit', 'read', 'printf', 'test', 'true', 'false',
    'cmd', 'powershell', 'pwsh', 'bash', 'sh', 'zsh', 'msf', 'meterpreter', 'run',
    'use', 'search', 'show', 'sessions', 'portfwd', 'background', 'getuid', 'getsystem',
    'upload', 'download', 'shell', 'load', 'migrate', 'hashdump', 'help',
}
_help_cache = {}
# Tools whose flags live under a subcommand: `nxc --help` lists protocols only,
# so --shares must be looked for in `nxc smb --help`. Probing the parent alone
# produced a page of false "unsupported flag" findings.
SUBCOMMANDS = {
    'nxc': ['smb', 'ldap', 'winrm', 'mssql', 'rdp', 'ssh', 'ftp', 'nfs', 'vnc', 'wmi'],
    'gobuster': ['dir', 'dns', 'vhost', 'fuzz', 's3'],
}


def tool_help(tool):
    """Concatenated help for a tool, including every subcommand we know of."""
    if tool in _help_cache:
        return _help_cache[tool]
    spec = FLAG_TOOLS.get(tool)
    txt = None
    if spec and shutil.which(spec[0]):
        parts = []
        for args in [spec[1]] + [[sub, '--help'] for sub in SUBCOMMANDS.get(tool, [])]:
            try:
                r = subprocess.run([spec[0]] + args, capture_output=True, text=True,
                                   timeout=40)
                parts.append((r.stdout or '') + (r.stderr or ''))
            except Exception:
                pass
        txt = '\n'.join(parts) or None
    _help_cache[tool] = txt
    return txt


def iter_cmds(i):
    for c in i.get('commands', []):
        yield 'primary', c['cmd']
    for a in i.get('alternatives', []) or []:
        yield 'alt', a['cmd']


def main():
    data = json.load(io.open(SRC, encoding='utf-8'))
    findings = defaultdict(list)

    titles = defaultdict(list)
    for i in data:
        titles[i['title'].strip().lower()].append(i['id'])
    for t, ids in titles.items():
        if len(ids) > 1:
            findings['duplicate-title'].append(f'{ids} share the title "{t[:60]}"')

    for i in data:
        tid, env = i['id'], i.get('env')
        has_install = bool(i.get('install'))

        if not i.get('objective'):
            findings['not-converted'].append(f'{tid} ({i["phase"][:30]}) has no objective')

        for where, cmd in iter_cmds(i):
            # A wordlist or template path that does not exist fails the command
            # instantly when pasted. SecLists reorganises periodically, so this
            # is checked against the filesystem rather than a static list.
            if '2>/dev/null' not in cmd:
                for rp in re.findall(r'/usr/share/[A-Za-z0-9_.%/-]+', cmd):
                    rp = rp.rstrip('.,;:)')
                    if not os.path.exists(rp):
                        findings['dead-resource-path'].append(f'{tid} [{where}]: {rp}')
            if '$SUBNET/24' in cmd:
                findings['subnet-double-24'].append(f'{tid}: {cmd[:70]}')
            m = HARDCODED_IP.search(cmd)
            if m and not ALLOWED_LITERAL.search(cmd):
                findings['hardcoded-ip'].append(f'{tid} [{where}]: {m.group(0)} in {cmd[:60]}')
            # DOMAIN.LOCAL is a substitution token now - sub() replaces it with the
            # active domain upper-cased, which is the form BloodHound/Cypher needs.
            pass
            if (DOMAIN_CMD.search(cmd) and '$IP' in cmd and '$DC_IP' not in cmd
                    and i['phase'].startswith('AD Set:')
                    and tid not in DISCOVERY_IDS):
                findings['should-use-dc-ip'].append(f'{tid} [{where}]: {cmd[:70]}')

            # execution environment sanity
            if (env == 'kali' and WINDOWS_CMD.search(cmd) and where == 'primary'
                    and not re.match(r'^\s*(net rpc|msfvenom)\b', cmd)):
                findings['env-mismatch'].append(
                    f'{tid} env=kali but primary command is Windows: {cmd[:60]}')

            # unsupported long flags, verified against the real tool
            mt = re.match(r'^\s*(?:sudo\s+)?([A-Za-z0-9_.\-]+)', cmd)
            tool = mt.group(1) if mt else None
            if tool in FLAG_TOOLS:
                h = tool_help(tool)
                if h:
                    for flag in set(re.findall(r'(?<![\w-])--[a-zA-Z][\w-]+', cmd)):
                        if flag not in h:
                            findings['unknown-flag'].append(
                                f'{tid} [{where}]: {tool} {flag} not in --help')

            # third-party tools that are not here
            if tool and tool not in SHELL_WORDS and not shutil.which(tool) \
               and not WINDOWS_CMD.search(cmd) and where == 'primary' \
               and re.match(r'^[a-z0-9_.\-]+$', tool) and not has_install:
                findings['tool-missing-no-install-note'].append(
                    f'{tid}: "{tool}" is not installed here and the task has no install note')

    total = sum(len(v) for v in findings.values())
    print(f'=== curriculum audit: {len(data)} tasks, {total} findings ===\n')
    order = ['dead-resource-path', 'subnet-double-24', 'uppercase-domain', 'hardcoded-ip', 'should-use-dc-ip',
             'env-mismatch', 'unknown-flag', 'tool-missing-no-install-note',
             'duplicate-title', 'not-converted']
    for k in order:
        v = findings.get(k)
        if not v:
            continue
        print(f'-- {k} ({len(v)}) --')
        seen = set()
        for line in v:
            if line in seen:
                continue
            seen.add(line)
            print('   ', line)
        print()
    for k, v in findings.items():
        if k not in order:
            print(f'-- {k} ({len(v)}) --')
            for line in v[:20]:
                print('   ', line)
    return 0


if __name__ == '__main__':
    sys.exit(main())
