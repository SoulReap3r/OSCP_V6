#!/usr/bin/env python3
"""Execute an Atlas workflow phase against a real range, in order.

Static checks prove a command parses; only running it proves it works. Running
the AD workflow against a live lab found three faults that every parser had
passed: a step calling tools that are not installed, a step reading a file
nothing creates, and a step using a NetExec module that has been removed.

NO CREDENTIALS IN THIS FILE - everything comes from the environment, so it is
safe to keep in the repo:

    export ATLAS_DOMAIN=corp.local
    export ATLAS_USER=jdoe
    export ATLAS_PASS='...'
    export ATLAS_DC=10.0.0.10
    export ATLAS_DC_HOST=DC01
    export ATLAS_ATTACKER=10.0.0.2
    export ATLAS_HOSTS='DC01=10.0.0.10,WEB01=10.0.0.21'
    python3 -I tests/run_lab_flow.py

Run it only against systems you are authorised to test. Subnet sweeps are
skipped deliberately: the cards flag those as expanding scope beyond the hosts
you were assigned. BloodHound and Windows-foothold steps are skipped by
default via ATLAS_SKIP.
"""
import json, io, os, re, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
CUR = os.path.join(HERE, '..', 'curriculum.json')
PHASE = os.environ.get('ATLAS_PHASE', 'AD Set: Assume-Breach Workflow')
DOMAIN = os.environ.get('ATLAS_DOMAIN', '')
USER = os.environ.get('ATLAS_USER', '')
PASS = os.environ.get('ATLAS_PASS', '')
DC_IP = os.environ.get('ATLAS_DC', '')
DC_HOST = os.environ.get('ATLAS_DC_HOST', 'DC01')
ATTACKER = os.environ.get('ATLAS_ATTACKER', '')
SUBNET = os.environ.get('ATLAS_SUBNET', '')
HOSTS = dict(p.split('=', 1) for p in os.environ.get('ATLAS_HOSTS', '').split(',') if '=' in p)
SKIP_IDS = set(filter(None, os.environ.get('ATLAS_SKIP', 'v3-ad-1,v4-ad-13-reenum').split(',')))
SKIP_ENV = {'windows'}
TIMEOUT = int(os.environ.get('ATLAS_TIMEOUT', '150'))

if not all([DOMAIN, USER, PASS, DC_IP, HOSTS]):
    sys.exit('set ATLAS_DOMAIN, ATLAS_USER, ATLAS_PASS, ATLAS_DC and ATLAS_HOSTS first '
             '(see the docstring at the top of this file)')

def sub(cmd, ip):
    base = DOMAIN.split('.')
    out = (cmd.replace('$DC_HOST', DC_HOST).replace('$DC_IP', DC_IP)
              .replace('$SUBNET', SUBNET).replace('$IP', ip)
              .replace('ATTACKER_IP', ATTACKER)
              .replace('DC=domain,DC=local', ','.join('DC=' + p for p in base))
              .replace('domain.local', DOMAIN)
              .replace("-u user", "-u " + USER).replace("'user'", "'" + USER + "'")
              .replace('user@', USER + '@')
              .replace('/user:password', '/' + USER + ':' + PASS)
              .replace('user:password', USER + ':' + PASS)
              .replace("-p 'password'", "-p '" + PASS + "'")
              .replace("'password'", "'" + PASS + "'"))
    return out


def run(cmd):
    t0 = time.time()
    try:
        r = subprocess.run(['bash', '-c', cmd], capture_output=True, text=True,
                           timeout=TIMEOUT)
        return r.returncode, (r.stdout or '') + (r.stderr or ''), time.time() - t0
    except subprocess.TimeoutExpired:
        return 124, '[TIMED OUT after %ds]' % TIMEOUT, time.time() - t0


def verdict(rc, out):
    low = out.lower()
    if rc == 124:
        return 'TIMEOUT'
    if 'command not found' in low or 'no such file or directory' in low and rc != 0:
        return 'TOOL MISSING'
    if 'usage:' in low and rc != 0:
        return 'BAD ARGS'
    if 'traceback' in low:
        return 'CRASH'
    if rc != 0:
        return 'NONZERO(%d)' % rc
    return 'ok'


def main():
    data = json.load(io.open(CUR, encoding='utf-8'))
    wf = [i for i in data if i['phase'] == PHASE]
    wf.sort(key=lambda i: (i.get('step') or 0))
    results = []
    for it in wf:
        if it['id'] in SKIP_IDS or it['env'] in SKIP_ENV:
            print(f"\n### step {it.get('step')} {it['id']} — SKIPPED ({it['title']})")
            continue
        # a domain-scoped task runs once; a host-scoped one runs per host
        targets = [('—', DC_IP)] if it.get('scope') == 'domain' else list(HOSTS.items())
        for n, c in enumerate(it['commands']):
            raw = c['cmd']
            if raw.startswith(('Open the', 'Add the new', 'Tick each')):
                print(f"\n### step {it.get('step')} {it['id']}[{n}] — prose, not a command")
                continue
            if '$SUBNET' in raw:
                print(f"\n### step {it.get('step')} {it['id']}[{n}] — SKIPPED (subnet sweep, scope)")
                continue
            for hname, ip in targets:
                cmd = sub(raw, ip)
                tag = f"step {it.get('step')} {it['id']}[{n}]" + (f" @{hname}" if hname != '—' else '')
                print(f"\n### {tag}")
                print(f"$ {cmd[:190]}")
                rc, out, dt = run(cmd)
                v = verdict(rc, out)
                print(f"[{v}] rc={rc} {dt:.1f}s")
                body = '\n'.join(l for l in out.splitlines() if l.strip())[:900]
                print(body if body else '(no output)')
                results.append((tag, v, cmd, body[:200]))
                if it.get('scope') == 'domain':
                    break
    print('\n\n==================== SUMMARY ====================')
    for tag, v, cmd, _ in results:
        mark = ' ' if v == 'ok' else '!'
        print(f'{mark} {v:14} {tag}')
    bad = [r for r in results if r[1] != 'ok']
    print(f'\n{len(results)-len(bad)}/{len(results)} commands returned cleanly; {len(bad)} need attention')


if __name__ == '__main__':
    sys.exit(main())
