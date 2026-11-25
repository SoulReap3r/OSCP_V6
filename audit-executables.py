#!/usr/bin/env python3
"""Executable-name and availability audit against THIS Kali box.

For every command in the curriculum, take the leading executable and check
whether it exists. When it does not, look for a differently-named binary that
plainly provides it (certipy -> certipy-ad) and for a Kali package that would,
so the curriculum can prefer the native package name over an alias or a
hand-rolled install.

Reports only. --fix applies the rename map.
"""
import json, io, os, re, sys, shutil, subprocess, glob

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'curriculum.json')

# Verified by running the tool on this machine.
RENAME = {
    'certipy': 'certipy-ad',   # Kali ships certipy-ad; `certipy` does not exist
}

# Not executables: shell builtins, Windows verbs, msf console words, prose.
NOT_A_TOOL = {
    'sudo', 'for', 'while', 'if', 'then', 'do', 'done', 'fi', 'echo', 'cd', 'export',
    'source', 'set', 'unset', 'exit', 'read', 'printf', 'test', 'true', 'false',
    'bash', 'sh', 'zsh', 'time', 'env', 'exec', 'eval', 'let', 'local', 'return',
    'cmd', 'powershell', 'pwsh', 'reg', 'copy', 'type', 'clip', 'net', 'netsh',
    'wmic', 'dir', 'schtasks', 'sc', 'icacls', 'systeminfo', 'tasklist', 'nltest',
    'dsquery', 'setspn', 'vssadmin', 'certutil', 'whoami', 'start', 'takeown',
    'msf', 'meterpreter', 'run', 'use', 'search', 'show', 'sessions', 'portfwd',
    'background', 'getuid', 'getsystem', 'upload', 'download', 'shell', 'load',
    'migrate', 'hashdump', 'help', 'MATCH', 'Get-', 'Set-', 'Invoke-',
}


def leading(cmd):
    m = re.match(r'^\s*(?:sudo\s+)?([A-Za-z0-9_.\-]+)', cmd)
    if not m:
        return None
    t = m.group(1)
    if t in NOT_A_TOOL or t.startswith(('Get-', 'Set-', 'Invoke-', 'New-', 'Add-', 'Find-')):
        return None
    if re.match(r'^[A-Z]:', t) or t.endswith(('.exe', '.ps1', '.dll', '.msi')):
        return None
    return t


def candidates(tool):
    """Binaries on PATH whose name plainly provides this tool."""
    out = set()
    for d in os.environ.get('PATH', '').split(':'):
        for p in glob.glob(os.path.join(d, tool + '*')) + glob.glob(os.path.join(d, '*' + tool)):
            b = os.path.basename(p)
            if b != tool and os.access(p, os.X_OK):
                out.add(b)
    return sorted(out)[:4]


def apt_provides(tool):
    try:
        r = subprocess.run(['apt-file', 'search', '-x', f'bin/{re.escape(tool)}$'],
                           capture_output=True, text=True, timeout=20)
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout.strip().splitlines()[0]
    except Exception:
        pass
    try:
        r = subprocess.run(['apt-cache', 'policy', tool], capture_output=True,
                           text=True, timeout=15)
        if 'Candidate:' in r.stdout and '(none)' not in r.stdout.split('Candidate:')[1][:20]:
            return f'apt package "{tool}" exists'
    except Exception:
        pass
    return None


def main():
    fix = '--fix' in sys.argv
    data = json.load(io.open(SRC, encoding='utf-8'))
    seen, renamed = {}, 0

    for i in data:
        for c in list(i.get('commands', [])) + list(i.get('alternatives') or []):
            t = leading(c['cmd'])
            if not t:
                continue
            seen.setdefault(t, []).append(i['id'])
            if fix and t in RENAME:
                new = RENAME[t]
                c['cmd'] = re.sub(r'^(\s*(?:sudo\s+)?)' + re.escape(t) + r'\b',
                                  r'\1' + new, c['cmd'])
                renamed += 1

    if fix:
        # a tool that exists under its real name needs no install note
        for i in data:
            note = i.get('install', '')
            for old, new in RENAME.items():
                if note and old in note and shutil.which(new):
                    del i['install']
                    print(f'  removed stale install note on {i["id"]} '
                          f'("{new}" is a native package and already present)')
                    break
        io.open(SRC, 'w', encoding='utf-8').write(
            json.dumps(data, indent=1, ensure_ascii=False) + '\n')
        print(f'\nrenamed {renamed} command(s) using: {RENAME}')
        return 0

    present, missing = [], []
    for t, ids in sorted(seen.items()):
        (present if shutil.which(t) else missing).append((t, ids))

    print(f'=== executable audit: {len(seen)} distinct tools across {len(data)} tasks ===\n')
    print(f'-- present on this box ({len(present)}) --')
    print('   ' + ', '.join(t for t, _ in present))
    print(f'\n-- NOT found ({len(missing)}) --')
    for t, ids in missing:
        cand = candidates(t)
        pkg = apt_provides(t) if not cand else None
        hint = ''
        if cand:
            hint = f'  -> RENAME? found on PATH: {", ".join(cand)}'
        elif pkg:
            hint = f'  -> {pkg}'
        print(f'   {t:22} used by {len(ids):2} task(s): {", ".join(ids[:4])}{hint}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
