"""Remove searchmap from the AD Set cards; point at the Standalone searchmap card instead."""
import json
p = 'curriculum.json'; c = json.load(open(p)); by = {i['id']: i for i in c}
STEP = {"cmd": "", "step": True,
        "explanation": "Need unauthenticated CVE research on this box? That's a last resort on the AD set; go to Standalone Recon → searchmap card.",
        "links": [["v3-recon-searchmap", "searchmap card"]]}
# v3-ad-identify: the searchmap step becomes the link step; nmap and nxc lines stay
x = by['v3-ad-identify']
i = next(n for n, m in enumerate(x['commands']) if 'searchmap' in m.get('cmd', ''))
x['commands'][i] = dict(STEP)
x['seeAlso'] = [s for s in (x.get('seeAlso') or []) if s['id'] != 'v3-recon-searchmap'] or None
# v4-ad-10-review: the searchmap line is already gone; the link step follows the review step
r = by['v4-ad-10-review']
assert not any('searchmap' in (m.get('cmd') or '') for m in r['commands'] + r['alternatives'])
r['commands'].append(dict(STEP))
# v4-ad-12-services: its footer note already says CVE hunting is a last resort - add the button there
t = by['v4-ad-12-services']
f = t['alternatives'][-1]; assert f.get('step') and 'credentialed triage' in f['explanation']
f['links'].append(["v3-recon-searchmap", "searchmap card"])
json.dump(c, open(p, 'w'), indent=1, ensure_ascii=False); open(p, 'a').write('\n')
