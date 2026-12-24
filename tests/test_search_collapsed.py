#!/usr/bin/env python3
"""Global search finds words inside collapsed cards on other tabs."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pw import atlas, Checks

chk = Checks()
with atlas(960, 1000) as (page, js, qsa, texts, attrs, errors):
    js("""state={version:2,active:0,workspaces:[{...fresh('BOX'),target:'10.0.0.5',checks:{}}],
          loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};
          indexTaskScope();save();fields();phase='AD Set: 3 High priv acc';renderAll();""")
    page.fill('#global-search', 'PrintSpoofer64.exe')
    page.wait_for_function("document.querySelector('#checks mark.hl-current')")
    cards = js("""return [...document.querySelectorAll('#checks .task-card')]
        .map(c=>({title:c.querySelector('.task-title').textContent,
                  match:!!c.querySelector('.task-body mark'),
                  collapsed:c.classList.contains('collapsed')}))""")
    chk('search finds commands on other tabs', bool(cards) and all(c['match'] for c in cards), str(cards))
    chk('first result opens and shows the highlighted command',
        not cards[0]['collapsed'] and bool(js("return document.querySelector('#checks .task-body mark.hl-current')")))
    page.fill('#global-search', 'SeImpersonatePrivilege')
    collapsed = js("return document.querySelectorAll('#checks .task-card.collapsed').length")
    chk('other collapsed results show a search marker', collapsed > 0 and
        js("return [...document.querySelectorAll('#checks .task-card.collapsed')].every(c=>!!c.querySelector('.search-card-match'))"),
        str(collapsed))
    page.locator('#global-search').press('Enter')
    chk('Enter navigates to a visible highlighted match',
        bool(js("return document.querySelector('#checks mark.hl-current')?.getClientRects().length")),
        str(js("""const m=document.querySelector('#checks mark.hl-current');
            return {text:m?.textContent,parent:m?.parentElement?.outerHTML.slice(0,350),
              hidden:m?.closest('[hidden]')?.outerHTML.slice(0,150),card:m?.closest('.task-card')?.className}""")))
    page.locator('#global-search').press('Escape')
    chk('Escape clears search', not js("return document.querySelector('#checks mark.hl-current')"))
    page.fill('#global-search', 'pat')
    chk('short searches show matches across the checklist',
        bool(js("return document.querySelectorAll('#checks .task-card').length"))
        and not js("return document.querySelector('#checks .empty-state')"))
    chk('no JavaScript errors', not errors, str(errors))

chk.finish()
