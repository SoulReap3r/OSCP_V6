"""The AD state card keeps the every-box landing routine visible and linked."""
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
from pw import Checks, atlas

chk = Checks()
CARD = '.task-card[data-id="v4-ad-state"]'

with atlas(960, 1200, settle=700) as (page, js, _, __, ___, errors):
    js("""state={version:2,active:0,workspaces:[{...fresh('BOX'),target:'10.0.0.5',
          os:'windows',role:'member',domain:'corp.local',ports:[{port:'445',open:true}],checks:{}}],
          loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};
          indexTaskScope();save();fields();setPhase('Standalone: Windows Privilege Escalation');
          setPage('checklist');rememberCollapse('v4-ad-state',false);renderAll()""")

    rows = js("""const c=data.find(i=>i.id==='v4-ad-state');return c.leads""")
    chk('eight ordered checklist steps, with the most-missed ones marked',
        len(rows) == 8 and all(r['see'].startswith(str(i) + ' ') for i, r in enumerate(rows, 1))
        and [i for i, r in enumerate(rows, 1) if '✱' in r['see']] == [1, 3, 5, 6])
    chk('links resolve and no command bodies are copied into the checklist',
        all('cmd' not in r and r.get('next') for r in rows)
        and js("""return data.find(i=>i.id==='v4-ad-state').leads
          .every(r=>data.some(i=>i.id===r.next))"""))
    chk('the full spray, single-pair matrix and low-priv cards remain linked',
        {'v3-ad-5', 'v4-ad-12-services', 'v4-ad-lowpriv'} <=
        set(js("return data.find(i=>i.id==='v4-ad-state').seeAlso.map(s=>s.id)")))
    chk('the AD member sees the open eight-row jump table',
        js("""const c=document.querySelector('.task-card[data-id="v4-ad-state"]');
          const list=c?.querySelector('.leads-table');
          return !!list && list.closest('details').open &&
            list.closest('details').querySelector('summary').textContent.includes('Every box') &&
            list.querySelectorAll('.leads-row').length===8 &&
            list.querySelectorAll('.leads-btn').length===8"""))
    chk('new identity and second NIC reminders are visible',
        'second NIC' in page.locator(CARD + ' .leads-table').inner_text()
        and 'New credential, host or identity?' in page.locator(CARD + ' .leads-table').inner_text())
    chk('no JavaScript errors', not errors, str(errors))

chk.finish()
