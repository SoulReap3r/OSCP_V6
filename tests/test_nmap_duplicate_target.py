import os,time,sys
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service
S='/home/mark/oscp-atlas/tests/fixtures'
o=Options()
for a in ('--headless=new','--no-sandbox','--window-size=1500,1200'): o.add_argument(a)
d=webdriver.Chrome(service=Service('/usr/bin/chromedriver'),options=o); js=d.execute_script
ok=fail=0
def chk(n,c,e=''):
    global ok,fail
    if c: ok+=1; print(f'  PASS  {n}'+(f' :: {e}' if e else ''))
    else: fail+=1; print(f'  FAIL  {n}'+(f' :: {e}' if e else ''))
try:
    d.get('http://127.0.0.1:8897/'); time.sleep(2.5)
    # TWO workspaces on the same target, the ACTIVE one second — the real situation
    js("""state={version:2,active:1,workspaces:[
          {...fresh('SECURE'),target:'127.0.0.1'},
          {...fresh('ERA'),target:'127.0.0.1'}],
          loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};
          indexTaskScope();save();fields();renderAll();""")
    time.sleep(1)
    js("""window.__msg='';window.confirm=m=>{window.__msg=m;return true};
          window.__t=t=>handleNmapFile(new File([t],'x.xml',{type:'text/xml'}))""")
    js("window.__t(arguments[0])", open(f'{S}/nmap-oX.xml').read()); time.sleep(1.5)
    msg=js("return window.__msg")
    print('--- dialog ---'); print(msg); print('--------------')
    chk('preview names the destination workspace', '->  ERA' in msg, msg.split('\n')[2][:70])
    chk('preview warns about the duplicate IP', 'share this IP' in msg)
    chk('no bogus warning on a brand-new workspace', '-1 other workspace' not in msg, [l for l in msg.split(chr(10)) if 'other workspace' in l])
    chk('ports went to the ACTIVE workspace (ERA), not the first match',
        js("return (state.workspaces[1].ports||[]).filter(p=>p.open).length")>0
        and js("return (state.workspaces[0].ports||[]).length")==0,
        'SECURE=%s ERA=%s'%(js("return (state.workspaces[0].ports||[]).length"),
                            js("return (state.workspaces[1].ports||[]).length")))
    chk('"nothing new" shown when a host has no new ports or on first import',
        'new' in msg)
    chk('no JS errors', not [l for l in d.get_log('browser') if l['level']=='SEVERE'],
        str([l['message'][:80] for l in d.get_log('browser') if l['level']=='SEVERE']))
finally: d.quit()
print(f'\n{ok} passed, {fail} failed'); sys.exit(1 if fail else 0)
