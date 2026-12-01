#!/usr/bin/env python3
"""Eyes and hands for the atlas-tester agent.

The agent reads cards and substitutes command tokens through this helper so it
never fumbles substitution by hand, then runs the real command itself (via its
own shell) so it sees exactly what executed. No credentials live here —
everything comes from the environment, so this file is safe in the repo.

    export ATLAS_DOMAIN=corp.local ATLAS_USER=jdoe ATLAS_PASS='...' \
           ATLAS_DC=10.0.0.10 ATLAS_DC_HOST=DC01 ATLAS_ATTACKER=10.0.0.2 \
           ATLAS_HOSTS='DC01=10.0.0.10,WEB01=10.0.0.21'

Usage:
    atlas_probe.py phases                     # phase names + card counts
    atlas_probe.py cards "<phase name>"       # cards in flow order, as JSON
    atlas_probe.py card  <id>                 # one card, as JSON
    atlas_probe.py sub "<command>" [--ip IP]  # substitute tokens, print result
"""
import json, io, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
CUR = os.path.join(HERE, '..', 'curriculum.json')

ENV = {
    'domain': os.environ.get('ATLAS_DOMAIN', 'domain.local'),
    'user':   os.environ.get('ATLAS_USER', 'user'),
    'pass':   os.environ.get('ATLAS_PASS', 'password'),
    'dc':     os.environ.get('ATLAS_DC', '$DC_IP'),
    'dchost': os.environ.get('ATLAS_DC_HOST', '$DC_HOST'),
    'atk':    os.environ.get('ATLAS_ATTACKER', 'ATTACKER_IP'),
    'subnet': os.environ.get('ATLAS_SUBNET', '$SUBNET'),
}
HOSTS = dict(p.split('=', 1) for p in os.environ.get('ATLAS_HOSTS', '').split(',') if '=' in p)

CARD_FIELDS = ('id', 'phase', 'step', 'title', 'kind', 'env', 'scope', 'conditional',
               'ports', 'install', 'objective', 'prereqs', 'expected',
               'interpretation', 'decision', 'alternatives', 'seeAlso', 'commands')


def load():
    return json.load(io.open(CUR, encoding='utf-8'))


def sub(cmd, ip=None):
    """Mirror the app's sub() for the tokens that matter to execution."""
    ip = ip or (list(HOSTS.values())[0] if HOSTS else '$IP')
    base = ENV['domain'].split('.')
    out = cmd
    out = out.replace('$DC_HOST', ENV['dchost']).replace('$DC_IP', ENV['dc'])
    out = out.replace('$SUBNET', ENV['subnet']).replace('$IP', ip)
    out = out.replace('ATTACKER_IP', ENV['atk'])
    out = out.replace('DC=domain,DC=local', ','.join('DC=' + p for p in base))
    out = out.replace('domain.local', ENV['domain'])
    u, p = ENV['user'], ENV['pass']
    out = re.sub(r"-u 'user'", f"-u '{u}'", out)
    out = re.sub(r"-u user\b", f"-u {u}", out)
    out = re.sub(r"\buser@", f"{u}@", out)
    out = out.replace("/user:password", f"/{u}:{p}")
    out = out.replace("user:password", f"{u}:{p}")
    out = out.replace("user%password", f"{u}%{p}")
    out = out.replace("-p 'password'", f"-p '{p}'")
    out = out.replace("-p password", f"-p '{p}'")
    out = out.replace("'password'", f"'{p}'")
    out = re.sub(r"'user'", f"'{u}'", out)
    return out


def main():
    if len(sys.argv) < 2:
        print(__doc__); return 2
    cmd, data = sys.argv[1], load()

    if cmd == 'phases':
        from collections import Counter
        for ph, n in Counter(i['phase'] for i in data).items():
            print(f'{n:3}  {ph}')
        return 0

    if cmd == 'cards':
        if len(sys.argv) < 3:
            sys.exit('usage: atlas_probe.py cards "<phase>"')
        cards = [i for i in data if i['phase'] == sys.argv[2]]
        cards.sort(key=lambda i: (i.get('step') or 0))
        print(json.dumps([{k: c[k] for k in CARD_FIELDS if k in c} for c in cards],
                         indent=1, ensure_ascii=False))
        return 0

    if cmd == 'card':
        c = next((i for i in data if i['id'] == sys.argv[2]), None) if len(sys.argv) > 2 else None
        if not c:
            sys.exit('usage: atlas_probe.py card <id>  (id not found)')
        print(json.dumps({k: c[k] for k in CARD_FIELDS if k in c}, indent=1, ensure_ascii=False))
        return 0

    if cmd == 'sub':
        if len(sys.argv) < 3:
            sys.exit('usage: atlas_probe.py sub "<command>" [--ip IP]')
        ip = sys.argv[sys.argv.index('--ip') + 1] if '--ip' in sys.argv else None
        print(sub(sys.argv[2], ip))
        return 0

    sys.exit(f'unknown command: {cmd}')


if __name__ == '__main__':
    sys.exit(main())
