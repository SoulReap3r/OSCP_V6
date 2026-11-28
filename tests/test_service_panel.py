import os,time,sys
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service
o=Options()
for a in ('--headless=new','--no-sandbox','--window-size=1500,1400'): o.add_argument(a)
d=webdriver.Chrome(service=Service('/usr/bin/chromedriver'),options=o); js=d.execute_script
ok=fail=0
def chk(n,c,e=''):
    global ok,fail
    if c: ok+=1; print(f'  PASS  {n}'+(f' :: {e}' if e else ''))
    else: fail+=1; print(f'  FAIL  {n}'+(f' :: {e}' if e else ''))
try:
    d.get('http://127.0.0.1:8897/'); time.sleep(2.5)
    js("""state={version:2,active:0,workspaces:[{...fresh('ERA'),target:'192.168.119.96',
          ports:[{port:'445',open:true,note:'microsoft-ds'},{port:'135',open:true,note:'msrpc'},
                 {port:'5040',open:true,note:'unknown'},{port:'7680',open:true,note:'pando-pub'},
                 {port:'47001',open:true,note:'winrm Microsoft HTTPAPI 2.0'},
                 {port:'49664',open:true,note:''},{port:'3306',open:true,note:'mysql'}]}],
          loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};
          indexTaskScope();save();fields();renderAll();
          const sn=document.querySelector('details.svc-nav'); if(sn) sn.open=true;""")
    time.sleep(1.3)
    extras=js("return [...document.querySelectorAll('.svc-chip-extra')].map(b=>b.textContent)")
    chk('non-standard ports now render as chips', len(extras)==4, str(extras))
    chk('47001 labelled from the scan service name',
        any('47001' in e and 'winrm' in e for e in extras), str(extras))
    chk('a port with no service note falls back to "other"',
        any('49664' in e and 'other' in e for e in extras), str(extras))
    chk('extras are all marked open (green)',
        all('on' in b.get_attribute('class') for b in d.find_elements('css selector','.svc-chip-extra')))
    # Derived, not hardcoded: COMMON_PORTS grows as service cards are added, and
    # a pinned count made this assert fail for the wrong reason every time it did.
    common=js('return COMMON_PORTS.length')
    extra_n=len(d.find_elements('css selector','.svc-chip-extra'))
    total=len(d.find_elements('css selector','.svc-chip'))
    chk('3306 stays in the common list, not duplicated as extra',
        not any('3306' in e for e in extras) and total==common+extra_n,
        f'{total} chips = {common} common + {extra_n} extra')
    # import button position
    foot=d.find_elements('css selector','.svc-foot .svc-import-btn')
    chk('import button is in the footer', len(foot)==1)
    chk('import button is not in the hint row at the top',
        not d.find_elements('css selector','.svc-hint-row .svc-import-btn'))
    if foot:
        chips=d.find_element('css selector','.svc-chips')
        b=foot[0]
        chk('button sits BELOW the chips', b.location['y']>chips.location['y']+chips.size['height']-5,
            f"btn y={b.location['y']} chips bottom={chips.location['y']+chips.size['height']}")
        panel=d.find_element('css selector','.svc-nav-body')
        chk('button is right-aligned',
            (b.location['x']+b.size['width']) > panel.location['x']+panel.size['width']*0.75,
            f"btn right={b.location['x']+b.size['width']} panel right={panel.location['x']+panel.size['width']}")
    chk('footer notes how many extras', '4 ports outside the common list' in
        (d.find_element('css selector','.svc-foot-note').text if d.find_elements('css selector','.svc-foot-note') else ''))
    # the card no longer has the prose step
    cmds=js("return data.find(i=>i.id==='v3-ad-identify').commands.map(c=>sub(c.cmd))")
    chk('card has 2 commands, no prose step', len(cmds)==2 and all(c.startswith(('mkdir','nmap')) for c in cmds), str(cmds))
    chk('<PORTS> expands incl. non-standard ports',
        '-p 135,445,3306,5040,7680,47001,49664' in cmds[1], cmds[1])
    chk('no JS errors', not [l for l in d.get_log('browser') if l['level']=='SEVERE'],
        str([l['message'][:80] for l in d.get_log('browser') if l['level']=='SEVERE']))
finally: d.quit()
print(f'\n{ok} passed, {fail} failed'); sys.exit(1 if fail else 0)
