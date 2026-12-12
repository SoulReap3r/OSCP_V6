#!/usr/bin/env python3
"""6 Spray & Paths is one tab in three runs: use the creds you have, get new
creds from the domain, escalate via permissions. Dividers come from the card
field tabSection; the third carries the BloodHound note, whose tab numbers
follow the user's tab order."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pw import atlas, Checks

chk = Checks()
PH = 'AD Set: 6 Spray & Paths'
WANT = ['v3-ad-5', 'v3-ad-6', 'v3-adx-0', 'v3-ad-3', 'v4-ad-markroast', 'v3-ad-4', 'v3-ad-15a', 'v3-ad-15b', 'v3-ad-6a',
        'v3-ad-10', 'v3-adx-11', 'v3-adx-1', 'v3-ad-13', 'v3-ad-11', 'v3-ad-15c']

with atlas(960, 1400) as (page, js, qsa, texts, attrs, errors):
    def go():
        js("""phase=arguments[0];renderAll();""", PH); page.wait_for_timeout(700)
    js("""state={version:2,active:0,workspaces:[{...fresh('MS01'),target:'10.0.0.5',os:'windows',role:'member'}],
          loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};applyUserLayout();save();fields();""")
    go()
    seq = js("return [...document.querySelectorAll('#checks > .task-card, #checks > .tab-section')].map(n=>n.classList.contains('tab-section')?'|'+n.querySelector('.tab-section-head').textContent:n.dataset.id.split('#')[0])")
    cards = [x for x in seq if not x.startswith('|')]
    chk('the 15 cards render in the requested order', cards == WANT, str(cards))
    heads = [x[1:] for x in seq if x.startswith('|')]
    chk('three dividers, in order', heads == ['Use the creds you have', 'Get new creds from the domain',
                                              'Escalate via permissions (BloodHound paths)'], str(heads))
    chk('each divider sits right before the first card of its run',
        [seq[seq.index('|' + h) + 1] for h in heads] == ['v3-ad-5', 'v3-ad-3', 'v3-ad-10'], str(seq))
    note = js("return [...document.querySelectorAll('#checks .tab-section-note')].map(n=>n.textContent)")
    chk('only the third divider carries a note', len(note) == 1 and 'Only chase these when BloodHound shows a path' in note[0], str(note))
    chk('the note names 7 If spray fails and 5 Find next host', '7 If spray fails' in note[0] and '5 Find next host' in note[0], note[0])
    chk('tasks number 1..15 straight through the dividers',
        js("return [...document.querySelectorAll('#checks .task-card .jump-select option:first-child')].map(o=>o.textContent)") == ['Task %d' % n for n in range(1, 16)])
    chk('ids unchanged: every card keeps its id and phase',
        js("return arguments[0][0].every(id=>(data.find(i=>i.id===id)||{}).phase===arguments[0][1])", [WANT, PH]))

    # tab numbers in the note follow the user's tab order
    js("""const L=layout();L.tabs.ad=defaultTabGroups().ad.slice();const o=L.tabs.ad;
          const f=o.indexOf('AD Set: 5 Find next host');o.splice(f,1);o.unshift('AD Set: 5 Find next host');save();""")
    go()
    note = js("return document.querySelector('#checks .tab-section-note').textContent")
    chk('the note renumbers when the tabs are reordered', '1 Find next host' in note, note)
    js("delete layout().tabs.ad;save();"); go()

    # a dragged card takes its section; no orphan or doubled divider
    js("moveCardInTab('v3-ad-10',-1)"); page.wait_for_timeout(500); go()
    heads2 = js("return [...document.querySelectorAll('#checks .tab-section-head')].map(n=>n.textContent)")
    chk('moving the first BloodHound card up gives it its own divider among the roasts',
        heads2.count('Escalate via permissions (BloodHound paths)') == 2, str(heads2))
    js("resetCardOrder(arguments[0])", PH); page.wait_for_timeout(500); go()
    chk('reset puts back exactly three dividers', js("return document.querySelectorAll('#checks .tab-section-head').length") == 3)
    chk('no divider on a tab that does not use sections',
        js("phase='AD Set: 1 Breach';renderAll();return document.querySelectorAll('#checks .tab-section').length") == 0)
    if os.environ.get('SHOT'):
        js("phase=arguments[0];renderAll();window.scrollTo(0,0)", PH); page.wait_for_timeout(500)
        page.locator('#checks').screenshot(path=os.environ['SHOT'])
    chk('no JS errors', not errors, str(errors))

chk.finish()
