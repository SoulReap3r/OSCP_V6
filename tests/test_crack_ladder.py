#!/usr/bin/env python3
"""The OffSec crack ladder (2026-12-15): rockyou, rockyou + best66.rule -O,
rockyou + rockyou-30000.rule -O, then "wrong path" - and nothing past it. The
rendered cards, not the json: every rule file named exists on this Kali, no
OneRule / best64.rule anywhere on the page, -w 3 only as the optional tip."""
import os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pw import atlas, Checks

chk = Checks()
END = "re-examine the attack path - this hash is likely not the intended route"
CARDS = {'v3-pwd-3': 'Reference: Password Cracking', 'v3-ref-4': 'Reference: Password Cracking',
         'v3-ad-6': 'AD Set: 6 Spray & Paths', 'v3-ad-4': 'AD Set: 6 Spray & Paths',
         'v3-ad-3': 'AD Set: 6 Spray & Paths', 'v4-ad-markroast': 'AD Set: 6 Spray & Paths',
         'v4-tool-hashcat': 'Reference: Tools'}

with atlas(960, 1400) as (page, js, qsa, texts, attrs, errors):
    js("""state={version:2,active:0,workspaces:[{...fresh('DC01'),target:'10.0.0.1',domain:'corp.local',role:'dc',os:'windows'}],
          loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};save();fields();showAllTabs=true;""")
    seen = {}
    for cid, ph in CARDS.items():
        js("phase=arguments[0];setPage('checklist');renderAll();", ph); page.wait_for_timeout(250)
        seen[cid] = js("""const c=document.querySelector('.task-card[data-id="'+arguments[0]+'"]');if(!c)return null;
            c.querySelectorAll('details').forEach(d=>d.open=true);
            return {cmds:[...c.querySelectorAll('code.cmd-code, pre.alt-cmd')].map(e=>e.textContent),
                    callouts:[...c.querySelectorAll('.cmd-callout')].map(e=>e.textContent), text:c.textContent}""", cid)
        chk(f'{cid} renders', seen[cid] is not None)
    every = [x for v in seen.values() if v for x in v['cmds']]
    hc = [x for x in every if 'hashcat' in x]
    rules = sorted({r for x in hc for r in re.findall(r'-r (\S+)', x)})
    chk('only best66 and rockyou-30000 as -r rules on the ladder cards',
        set(rules) <= {'/usr/share/hashcat/rules/best66.rule', '/usr/share/hashcat/rules/rockyou-30000.rule'}, str(rules))
    chk('every rule file named exists on this Kali', all(os.path.exists(r) for r in rules), str(rules))
    chk('no OneRule / best64.rule / NotSoSecure on any ladder card',
        not any(re.search(r'OneRule|best64\.rule|NotSoSecure', v['text']) for v in seen.values() if v))
    chk('every best66 / rockyou-30000 rung runs with -O',
        all(seg.strip().endswith('-O') or ' -O ' in seg + ' ' for x in hc for seg in re.split(r'\|\||&&', x) if '-r /usr/share/hashcat/rules/' in seg), str(hc))
    for cid, v in seen.items():
        if v:
            chk(f'{cid}: the last rung carries the OffSec wrong-path note', any(END in t for t in v['callouts']), str(v['callouts']))
    p = seen['v3-pwd-3']['cmds']
    chk('Offline cracking workflow: the three rungs in order as its primaries',
        len(p) >= 3 and p[0].endswith('rockyou.txt') and p[1].endswith('best66.rule -O') and p[2].endswith('rockyou-30000.rule -O'), str(p[:3]))
    chk('-w 3 only once, as the optional speed tip folded under the card',
        [x for x in every if ' -w 3' in x] == [x for x in p[3:] if ' -w 3' in x] and len([x for x in every if ' -w 3' in x]) == 1
        and 'Speed tip (optional' in seen['v3-pwd-3']['text'])
    chk('the one-time rules setup sits on the workflow card',
        any(x.startswith('sudo mkdir -p /usr/share/hashcat/rules && cd /tmp && wget -q https://github.com/hashcat/hashcat/archive/refs/heads/master.tar.gz') for x in p))
    kr = [x for x in seen['v3-ad-3']['cmds'] if x.startswith('hashcat -m 13100 kerberoast.txt /usr/share/wordlists/rockyou.txt')]
    chk('Kerberoasting: exactly the three rungs', len(kr) == 3, str(kr))
    mr = [x for x in seen['v4-ad-markroast']['cmds'] if x.startswith('hashcat -m ')]
    chk('Markroast: RC4, AES and AS-REP each get the three rungs', len(mr) == 9, str(mr))
    chk('no JS errors', not errors, str(errors))

chk.finish()
