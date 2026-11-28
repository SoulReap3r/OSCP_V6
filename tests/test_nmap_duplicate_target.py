#!/usr/bin/env python3
"""Two workspaces on the same target, the ACTIVE one second: the import must
land on the one you are looking at, and say so before it does."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pw import atlas, Checks

S = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures')
chk = Checks()

with atlas(1500, 1200) as (page, js, qsa, texts, attrs, errors):
    js("""state={version:2,active:1,workspaces:[
          {...fresh('SECURE'),target:'127.0.0.1'},
          {...fresh('ERA'),target:'127.0.0.1'}],
          loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};
          indexTaskScope();save();fields();renderAll();""")
    page.wait_for_timeout(1000)
    js("""window.__msg='';window.confirm=m=>{window.__msg=m;return true};
          window.__t=t=>handleNmapFile(new File([t],'x.xml',{type:'text/xml'}))""")
    js("window.__t(arguments[0])", open(f'{S}/nmap-oX.xml').read())
    page.wait_for_timeout(1500)
    msg = js("return window.__msg")
    print('--- dialog ---'); print(msg); print('--------------')
    chk('preview names the destination workspace', '->  ERA' in msg, msg.split('\n')[2][:70])
    chk('preview warns about the duplicate IP', 'share this IP' in msg)
    chk('no bogus warning on a brand-new workspace', '-1 other workspace' not in msg,
        str([l for l in msg.split('\n') if 'other workspace' in l]))
    secure = js("return (state.workspaces[0].ports||[]).length")
    era = js("return (state.workspaces[1].ports||[]).filter(p=>p.open).length")
    chk('ports went to the ACTIVE workspace (ERA), not the first match',
        era > 0 and secure == 0, f'SECURE={secure} ERA={era}')
    chk('"nothing new" shown when a host has no new ports or on first import', 'new' in msg)
    chk('no JS errors', not errors, str(errors))

chk.finish()
