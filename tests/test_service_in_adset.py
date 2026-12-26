#!/usr/bin/env python3
"""Service enumeration is shared into the AD Set, progress is scoped to the
ports ticked on the selected workspace, and the redundant "Skip unless: port N
is open" banner is gone from the service cards."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pw import atlas, Checks

ENUM = 'Standalone: Service Enumeration'
chk = Checks()

with atlas(1500, 1600) as (page, js, qsa, texts, attrs, errors):
    # a box with exactly three service ports open
    js("""state={version:2,active:0,workspaces:[{...fresh('ERA'),target:'10.0.0.5',
          ports:[{port:'445',open:true,note:'microsoft-ds'},
                 {port:'5985',open:true,note:'winrm'},
                 {port:'5432',open:true,note:'postgres'}]}],
          loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};
          indexTaskScope();save();fields();renderAll();""")
    page.wait_for_timeout(1200)

    heads = lambda sel: [t.split('\n')[0] for t in texts(sel)]
    page.locator('#tab-group-ad .tab-branch-lab').click()
    ad = heads('#tab-group-ad .tab-btn')
    sa = heads('#tab-group-standalone .tab-btn')
    chk('Service Enumeration appears under AD Set, inside the "7 Service fallback" branch', 'Service enum' in ad
        and js("return [...document.querySelectorAll('#tab-group-ad .tab-branch .tab-btn')].map(b=>b.dataset.phase).includes('Standalone: Service Enumeration')")
        and js("return document.querySelector('#tab-group-ad .tab-branch-lab').textContent") == '7 Service fallback', str(ad))
    chk('it is still under Standalone Machines too', 'Service Enumeration' in sa)
    nums = [x.split(' ')[0] for x in heads('#tab-group-ad .tab-group-body > .tab-btn, #tab-group-ad .tab-branch-lab') if x[:1].isdigit() and 'hidden' not in x]
    chk('the AD loop reads 1 Breach .. 9 Domain Takeover, one number per step, the branch as 7',
        nums == [str(n) for n in range(1, 10)] and ad[0].startswith('1 Breach') and any(x.startswith('9 Domain Takeover') for x in ad), str(nums) + str(ad))

    # the phase is shared, not duplicated into new cards
    chk('no duplicate AD copy of the service cards',
        js("return data.filter(i=>/Service Enumeration/.test(i.phase)).length")
        == js("return data.filter(i=>i.phase===arguments[0]).length", ENUM))

    # --- progress scoped to the ticked ports -----------------------------
    total_cards = js("return data.filter(i=>i.phase===arguments[0]).length", ENUM)
    applicable = js("""
      const w=state.workspaces[0];
      const open=new Set(w.ports.filter(p=>p.open).map(p=>String(p.port)));
      return data.filter(i=>i.phase===arguments[0])
                 .filter(i=>{const r=requiredPorts(i);return !r||r.some(p=>open.has(p))}).length;""",
      ENUM)
    chk('scoping actually narrows the phase', applicable < total_cards,
        f'{applicable} applicable of {total_cards}')

    # mark every applicable service card done -> tab must read 100%
    js("""const w=state.workspaces[0];
          const open=new Set(w.ports.filter(p=>p.open).map(p=>String(p.port)));
          data.filter(i=>i.phase===arguments[0])
              .filter(i=>{const r=requiredPorts(i);return !r||r.some(p=>open.has(p))})
              .forEach(i=>putChk(w,i.id,{status:'done'}));
          save();renderAll();""", ENUM)
    page.wait_for_timeout(1000)
    badge = [t for t in texts('#tab-group-standalone .tab-btn')
             if t.startswith('Service Enumeration')]
    chk('tab completes once the applicable cards are done, not the whole phase',
        badge and ('Done' in badge[0] or '100%' in badge[0]), str(badge))
    chk('the same tab under AD Set reports the same state',
        [t.replace('Service enum','Service Enumeration',1) for t in texts('#tab-group-ad .tab-btn')
         if t.startswith('Service enum')] == badge)
    chk('headline counter reports what was folded out',
        'not applicable to this box' in page.inner_text('#progress'),
        page.inner_text('#progress'))

    # --- the redundant Skip unless banner is gone ------------------------
    chk('port-only "Skip unless" removed from the service cards',
        js("""return ['v3-sa-4','v3-sa-9','v3-sa-14b','v3-sa-14c','v3-sa-12']
                .every(id=>!(data.find(i=>i.id===id)||{}).conditional);"""))
    chk('conditionals that said something real are kept',
        js("""const t=data.find(i=>i.id==='v3-sa-13');
              return !!(t&&t.conditional&&/KDC/.test(t.conditional.when));"""))
    chk('no "Skip unless: port N is open" text renders anywhere',
        not js(r"""return [...document.querySelectorAll('.cond')]
                 .some(e=>/Skip unless:\s*port\s+\d+[\d,\s or]*is open\s*$/i.test(e.textContent));"""))
    chk('no JavaScript errors', not errors, str(errors))

    js("localStorage.clear()")

chk.finish()
