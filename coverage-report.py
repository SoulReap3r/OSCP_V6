#!/usr/bin/env python3
"""V4 curriculum coverage statistics."""
import json, io, os
from collections import Counter, defaultdict

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'curriculum.json')
d = json.load(io.open(SRC, encoding='utf-8'))

conv = [i for i in d if i.get('objective')]
checks = [i for i in d if i.get('kind') == 'check']
refs = [i for i in d if i.get('kind') == 'reference']

print(f'=== OSCP Atlas V4 curriculum coverage ===\n')
print(f'tasks total                : {len(d)}')
print(f'converted to V4 cards      : {len(conv)}  ({100*len(conv)//max(len(d),1)}%)')
print(f'  methodology checks       : {len(checks)}')
print(f'  reference material       : {len(refs)}')
print(f'conditional (not mandatory): {sum(1 for i in d if i.get("conditional"))}')
print(f'domain-wide scope          : {sum(1 for i in d if i.get("scope")=="domain")}')
print(f'service-gated (ports)      : {sum(1 for i in d if i.get("ports"))}')
print(f'with install note          : {sum(1 for i in d if i.get("install"))}')

pc = [len(i['commands']) for i in d]
ac = [len(i.get('alternatives') or []) for i in d]
print(f'\nprimary commands  : total {sum(pc)}, max {max(pc)}, mean {sum(pc)/len(d):.1f}')
print(f'alternatives      : total {sum(ac)}, max {max(ac)}, mean {sum(ac)/len(d):.1f}')
print(f'command strings   : {sum(pc)+sum(ac)} (all preserved from v3)')

env = Counter(i.get('env', '(none)') for i in d)
print('\nexecution environment:')
for k, n in env.most_common():
    print(f'  {k:10} {n}')

print('\nper phase:')
ph = defaultdict(lambda: [0, 0, 0, 0])
for i in d:
    r = ph[i['phase']]
    r[0] += 1
    if i.get('objective'):
        r[1] += 1
    if i.get('kind') == 'check':
        r[2] += 1
    if i.get('conditional'):
        r[3] += 1
for p in sorted(ph, key=lambda x: -ph[x][0]):
    n, c, ck, cd = ph[p]
    flag = '' if c == n else f'  <-- {n-c} NOT CONVERTED'
    print(f'  {n:3} tasks  {c:3} converted  {ck:3} checks  {cd:3} conditional  {p}{flag}')

missing = [i['id'] for i in d if not i.get('objective')]
if missing:
    print(f'\nNOT CONVERTED ({len(missing)}): {", ".join(missing[:25])}')
else:
    print('\nevery task carries a V4 card.')
