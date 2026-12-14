"""v3-ad-1 AFTER COLLECTION leads with Atlas Paths; BloodHound CE folds under it."""
import json
p = 'curriculum.json'; c = json.load(open(p)); x = {i['id']: i for i in c}['v3-ad-1']
A = x['alternatives']
i = next(n for n, m in enumerate(A) if m.get('section') == 'AFTER COLLECTION')
start = A[i]
assert start['cmd'] == 'sudo bloodhound-start' and not start.get('fallback')
start['fallback'] = True
start['useWhen'] = 'you need what Paths leaves out (ADCS, Azure, trusts) or the full BloodHound UI'
A.insert(i, {"cmd": "", "step": True, "section": "AFTER COLLECTION",
             "explanation": ("Open the zip in Atlas: tick Paths (beta) in the ⚙ config bar, open ⌖ Paths, Import BloodHound zip. "
                             "It shows the paths from your Loot creds to Domain Admin with the card and a copy-ready command for each step - "
                             "no Docker, no Neo4j, no 8080 clash with Ligolo. bloodhound-python and SharpHound zips, legacy or CE, both load")})
json.dump(c, open(p, 'w'), indent=1, ensure_ascii=False); open(p, 'a').write('\n')

# the CE line is a fallback now - it no longer opens the section
c = json.load(open(p)); x = {i['id']: i for i in c}['v3-ad-1']
m = next(m for m in x['alternatives'] if m.get('cmd') == 'sudo bloodhound-start')
if m['explanation'].startswith('Open the data: '):
    m['explanation'] = m['explanation'][len('Open the data: '):]
json.dump(c, open(p, 'w'), indent=1, ensure_ascii=False); open(p, 'a').write('\n')
