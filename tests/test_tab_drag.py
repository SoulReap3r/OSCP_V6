#!/usr/bin/env python3
"""Tabs drag and drop like cards. The order lives in state.layout.tabs per
group, the AD numbers follow the position, the "Service fallback" branch moves
as one block, and reset puts the default back."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pw import atlas, Checks

chk = Checks()
DRAG = """const [a,b,after]=arguments[0];
  const q=s=>s.startsWith('@')?document.querySelector('#tab-group-ad .tab-branch'):document.querySelector('#tab-group-ad .tab-btn[data-phase="'+s+'"]');
  const from=q(a),to=q(b),dt=new DataTransfer();
  from.dispatchEvent(new DragEvent('dragstart',{bubbles:true,dataTransfer:dt}));
  const r=to.getBoundingClientRect(),x=after?r.right-3:r.left+3,y=r.top+r.height/2;
  to.dispatchEvent(new DragEvent('dragover',{bubbles:true,cancelable:true,dataTransfer:dt,clientX:x,clientY:y}));
  to.dispatchEvent(new DragEvent('drop',{bubbles:true,cancelable:true,dataTransfer:dt,clientX:x,clientY:y}));
  from.dispatchEvent(new DragEvent('dragend',{bubbles:true,dataTransfer:dt}));"""

with atlas(960, 1200) as (page, js, qsa, texts, attrs, errors):
    js("""state={version:2,active:0,workspaces:[{...fresh('MS01'),target:'10.0.0.5',os:'windows',role:'member'}],
          loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};applyUserLayout();save();fields();
          showAllTabs=true;phase='AD Set: 1 Breach';renderAll();""")
    page.wait_for_timeout(900)
    lab = lambda: js("return [...document.querySelectorAll('#tab-group-ad .tab-group-body > .tab-btn:not(.tab-ghost) .tab-label, #tab-group-ad .tab-branch-lab')].map(n=>n.textContent)")
    base = lab()
    chk('AD tabs render numbered 1..9 in the default order', [l.split(' ')[0] for l in base] == [str(n) for n in range(1, 10)], str(base))
    chk('every AD tab and the branch are draggable',
        js("return [...document.querySelectorAll('#tab-group-ad .tab-btn:not(.tab-ghost), #tab-group-ad .tab-branch')].every(n=>n.draggable)"))

    js(DRAG, ['AD Set: 4 Pivot', 'AD Set: 3 High priv acc', False]); page.wait_for_timeout(600)
    now = lab()
    chk('dropping Pivot before High priv acc makes it "3 Pivot"', now[2] == '3 Pivot' and now[3] == '4 High priv acc', str(now))
    chk('the order is in state.layout.tabs.ad',
        js("const o=state.layout.tabs.ad;return o.indexOf('AD Set: 4 Pivot')<o.indexOf('AD Set: 3 High priv acc')"))
    chk('phase names are unchanged (only labels renumber)',
        js("return data.some(i=>i.phase==='AD Set: 4 Pivot')"))

    js(DRAG, ['@branch', 'AD Set: 1 Breach', False]); page.wait_for_timeout(600)
    now = lab()
    chk('the Service fallback branch moves as one block and becomes 1', now[0] == '1 Service fallback' and now[1] == '2 Breach', str(now))
    chk('its three tabs stay inside it',
        js("return document.querySelectorAll('#tab-group-ad .tab-branch .tab-btn').length") == 3)

    page.locator('#tab-group-ad .tab-branch-lab').click()
    js(DRAG, ['Standalone: Service Exploitation', 'Standalone: Service Enumeration', False]); page.wait_for_timeout(600)
    branch_phases = attrs('#tab-group-ad .tab-branch .tab-btn', 'data-phase')
    chk('a branch tab reorders inside the branch',
        branch_phases == ['Standalone: Service Exploitation', 'Standalone: Service Enumeration',
                          'Standalone: Web Attacks'], str(branch_phases))
    js(DRAG, ['AD Set: 1 Breach', 'Standalone: Web Attacks', True]); page.wait_for_timeout(600)
    chk('a plain tab dropped on a branch tab lands beside the branch, not inside it',
        js("return document.querySelectorAll('#tab-group-ad .tab-branch .tab-btn').length") == 3
        and js("return !document.querySelector('#tab-group-ad .tab-branch .tab-btn[data-phase=\"AD Set: 1 Breach\"]')"))

    js("state.layout.tabs.ad=state.layout.tabs.ad.filter(p=>p!=='Standalone: Windows Privilege Escalation');state.layout.tabs.ad.unshift('Standalone: Windows Privilege Escalation');save();phase='AD Set: 8 Move to next host';renderAll()")
    page.wait_for_timeout(600)
    chk('the loop banner names the escalate tab by its new number',
        'Back to 1 Escalate' in js("return document.getElementById('phase-banner').textContent"), js("return document.getElementById('phase-banner').textContent"))

    page.reload(); page.wait_for_timeout(1800)
    js("showAllTabs=true;renderAll()"); page.wait_for_timeout(600)
    chk('the tab order survives a reload', lab()[0].endswith('Low priv acc'), str(lab()))
    chk('a dragged card still drops on a tab (card move unaffected)',
        js("return typeof armTabDrop==='function'&&!!document.querySelector('#tab-group-ad .tab-btn').ondrop"))

    js("document.querySelector('#tab-group-ad .tab-reset').click()"); page.wait_for_timeout(600)
    chk('Reset tab order restores 1 Breach .. 9 Domain Takeover', lab() == base, str(lab()))
    chk('and clears the saved order', js("return !state.layout.tabs.ad"))
    chk('the reset button goes away', not js("return !!document.querySelector('#tab-group-ad .tab-reset')"))
    chk('no JS errors', not errors, str(errors))

chk.finish()
