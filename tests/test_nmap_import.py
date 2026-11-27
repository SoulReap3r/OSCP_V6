#!/usr/bin/env python3
"""Drive the nmap XML import against a throwaway instance: good XML, text-as-xml,
one matching workspace and one that must be created."""
import os, sys, time, json
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service

URL = os.environ.get('ATLAS_URL', 'http://127.0.0.1:8897/')
S = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures')
o = Options()
for a in ('--headless=new','--no-sandbox','--window-size=1600,1200'): o.add_argument(a)
d = webdriver.Chrome(service=Service('/usr/bin/chromedriver'), options=o)
js = d.execute_script
ok=fail=0
def chk(name, cond, extra=''):
    global ok, fail
    if cond: ok+=1; print(f'  PASS  {name}' + (f' :: {extra}' if extra else ''))
    else: fail+=1; print(f'  FAIL  {name}' + (f' :: {extra}' if extra else ''))
try:
    d.get(URL); time.sleep(2.5)
    # one workspace already pointed at 127.0.0.1, none at 127.0.0.2
    js("""state={version:2,active:0,workspaces:[{...fresh('HOSTA'),target:'127.0.0.1'}],
           loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};
          indexTaskScope();save();fields();renderAll();""")
    time.sleep(1)
    chk('setup: 1 workspace, no ports', js("return state.workspaces.length")==1
        and not js("return (state.workspaces[0].ports||[]).length"))

    # 1. the failure the user hit: -oN text named .xml
    js("window.__notes=[];const n=window.notify;notify=m=>{window.__notes.push(m);return n&&n(m)}")
    js("""window.__t=(txt)=>{const f=new File([txt],'x.xml',{type:'text/xml'});
          handleNmapFile(f)}""")
    js("window.__t(arguments[0])", open(f'{S}/nmap-oN.txt').read()); time.sleep(1.2)
    msg = (js("return window.__notes.join(' | ')") or '')
    chk('-oN text rejected with a useful message', 'nmap TEXT output' in msg, msg[:95])

    # 2. real XML, auto-accept the confirm
    js("window.confirm=()=>true; window.__notes=[]")
    js("window.__t(arguments[0])", open(f'{S}/nmap-oX.xml').read()); time.sleep(1.5)
    msg = (js("return window.__notes.join(' | ')") or '')
    ws = js("return state.workspaces.map(w=>({t:w.target,p:(w.ports||[]).filter(x=>x.open).map(x=>x.port)}))")
    chk('XML import reported success', 'host(s)' in msg and 'failed' not in msg, msg[:80])
    chk('existing workspace 127.0.0.1 got its ports',
        any(w['t']=='127.0.0.1' and w['p'] for w in ws), json.dumps(ws))
    chk('second host 127.0.0.2 created as a new workspace',
        any(w['t']=='127.0.0.2' for w in ws), str([w['t'] for w in ws]))
    chk('ports carry a service note',
        js("return (state.workspaces[0].ports||[]).some(p=>(p.note||'').trim())"))

    # 3. re-import is idempotent
    before = js("return JSON.stringify(state.workspaces.map(w=>w.ports.length))")
    js("window.__notes=[];window.__t(arguments[0])", open(f'{S}/nmap-oX.xml').read()); time.sleep(1.2)
    chk('re-import does not duplicate ports',
        js("return JSON.stringify(state.workspaces.map(w=>w.ports.length))")==before, before)
    chk('no JavaScript errors',
        not [l for l in d.get_log('browser') if l['level']=='SEVERE'],
        str([l['message'][:90] for l in d.get_log('browser') if l['level']=='SEVERE']))
finally:
    d.quit()
print(f'\n{ok} passed, {fail} failed')
sys.exit(1 if fail else 0)
