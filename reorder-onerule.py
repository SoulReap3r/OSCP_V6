"""v3-ad-3: OneRule download first, run from ~/rules primary, the john-path run folded."""
import json
p = 'curriculum.json'; c = json.load(open(p)); A = {i['id']: i for i in c}['v3-ad-3']['alternatives']
j = next(n for n, m in enumerate(A) if (m.get('cmd') or '').endswith('/usr/share/john/rules/OneRuleToRuleThemAll.rule'))
old, dl, run = A[j:j + 3]
assert 'wget' in dl['cmd'] and '~/rules/OneRule' in run['cmd'], A[j:j + 3]
for m in (dl, run):
    m.pop('fallback', None); m.pop('useWhen', None)
dl['explanation'] = "Heaviest ladder rung: OneRuleToRuleThemAll (52k rules). Download it once, from the NotSoSecure repo"
run['explanation'] = "OneRuleToRuleThemAll run - slow but broad. Background it and work another path"
old['fallback'] = True
old['useWhen'] = "your Kali already has it at this path (check: ls /usr/share/john/rules/OneRule*) - skips the download"
old['explanation'] = "The same OneRule run from the copy some john packages ship - slow but broad"
A[j:j + 3] = [dl, run, old]
json.dump(c, open(p, 'w'), indent=1, ensure_ascii=False); open(p, 'a').write('\n')
