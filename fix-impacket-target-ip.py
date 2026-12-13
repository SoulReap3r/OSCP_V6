"""Drop -target-ip from impacket tools that only talk to the DC (they reject it:
'unrecognized arguments: -target-ip'). Tools that take @<target> keep it."""
import json, re
p = 'curriculum.json'; c = json.load(open(p))
DC_ONLY = r'(?:impacket-(?:GetUserSPNs|GetNPUsers|GetADUsers|findDelegation|getTGT|getST|addcomputer)|examples/rbcd\.py)'
n = 0
for x in c:
    for k in ('commands', 'alternatives'):
        for m in x.get(k) or []:
            s = m.get('cmd') or ''
            if re.search(DC_ONLY, s) and ' -target-ip ' in s:
                m['cmd'] = s.replace(' -target-ip $DC_IP', ''); n += 1
                print(x['id'], '|', m['cmd'])
assert n == 11, n
json.dump(c, open(p, 'w'), indent=1, ensure_ascii=False); open(p, 'a').write('\n')
