# Enumeration and attack are tracked separately on one card, and the three
# stage views are pure presentation over that. Checks the two statuses do not
# bleed into each other, that progress counts both, and that the Services tab
# is listed in numerical port order with the work order kept as its own field.
import os,time,sys
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service
URL=os.environ.get('ATLAS_URL','http://127.0.0.1:8897/')
o=Options()
for a in ('--headless=new','--no-sandbox','--window-size=1400,1500'): o.add_argument(a)
d=webdriver.Chrome(service=Service('/usr/bin/chromedriver'),options=o); js=d.execute_script
ok=fail=0
def chk(n,c,e=''):
    global ok,fail
    if c: ok+=1; print(f'  PASS  {n}'+(f' :: {e}' if e else ''))
    else: fail+=1; print(f'  FAIL  {n}'+(f' :: {e}' if e else ''))
SVC='Standalone: Services'
def view(v):
    js("setStageView(arguments[0])",v); time.sleep(0.7)
try:
    d.get(URL); time.sleep(2.5)
    js("""state={version:2,active:0,workspaces:[{...fresh('ERA'),target:'192.168.119.96',
          ports:[{port:'135',open:true},{port:'139',open:true},{port:'445',open:true},
                 {port:'3306',open:true},{port:'5985',open:true}]}],
          loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};
          indexTaskScope();save();fields();phase='Standalone: Services';renderAll();""")
    time.sleep(1.2)

    # ── port order ──────────────────────────────────────────────────────
    rows=js("""return data.filter(i=>i.phase===arguments[0])
        .map(i=>[i.id,(i.ports||[]).map(Number),i.priority||0]);""",SVC)
    lead=[r[0] for r in rows[:3]]
    chk('the always-relevant cards lead the tab',
        lead==['v6-exp-intro','v3-enum-nxcplus','v3-sa-14e'], str(lead))
    ported=[(min(r[1]),r[0]) for r in rows[3:] if r[1]]
    chk('every other service is listed in numerical port order',
        [p for p,_ in ported]==sorted(p for p,_ in ported),
        str([p for p,_ in ported]))
    chk('111 and 135 are separate cards', 
        {r[0] for r in rows}>={'v6-svc-rpcbind','v3-sa-11'}
        and dict((r[0],r[1]) for r in rows)['v6-svc-rpcbind']==[111]
        and dict((r[0],r[1]) for r in rows)['v3-sa-11']==[135])
    chk('work order is kept as its own field, not implied by position',
        all(r[2] for r in rows) and [r[2] for r in rows]!=sorted(r[2] for r in rows),
        'priorities are set and deliberately out of display order')

    # ── two statuses, one card ──────────────────────────────────────────
    js("setStatus('v3-sa-4','done_none')"); time.sleep(0.6)
    st=js("return [chk(current(),'v3-sa-4').status, atkStatus(current(),'v3-sa-4',0)]")
    chk('marking the enumeration done leaves the attack untouched',
        st==['done_none','todo'], str(st))
    js("setAtkStatus('v3-sa-4',0,'done_find')"); time.sleep(0.6)
    st=js("return [chk(current(),'v3-sa-4').status, atkStatus(current(),'v3-sa-4',0)]")
    chk('the attack status records separately', st==['done_none','done_find'], str(st))
    chk('both pills render on the card',
        len(d.find_elements('css selector',"[data-id='v3-sa-4'] .status-pill"))==2)
    chk('the card only folds once both halves are closed',
        'collapsed' in d.find_element('css selector',"[data-id='v3-sa-4']").get_attribute('class'))

    # ── the three views ─────────────────────────────────────────────────
    view('enum')
    chk('Enumerate view hides the attack stages',
        not d.find_elements('css selector','#checks .attack-stage'))
    chk('Enumerate view still lists enumeration-only services',
        bool(d.find_elements('css selector',"[data-id='v6-svc-rpcbind']")))
    view('attack')
    chk('Attack view hides the enumeration commands',
        not d.find_elements('css selector','#checks .commands-section'))
    chk('Attack view drops services that have no attack stage',
        not d.find_elements('css selector',"[data-id='v6-svc-rpcbind']"))
    chk('Attack view still shows the attack stages',
        bool(d.find_elements('css selector','#checks .attack-stage')))
    view('all')
    chk('All view shows both halves',
        bool(d.find_elements('css selector','#checks .commands-section'))
        and bool(d.find_elements('css selector','#checks .attack-stage')))

    # ── progress counts both halves ─────────────────────────────────────
    totals={}
    for v in ('all','enum','attack'):
        view(v)
        totals[v]=js("""const w=current();
          return data.filter(i=>i.phase===arguments[0]).flatMap(i=>viewUnits(w,i)).length;""",SVC)
    chk('progress counts the attack stages as work of their own',
        totals['all']==totals['enum']+totals['attack'],
        f"all {totals['all']} = enum {totals['enum']} + attack {totals['attack']}")
    chk('no curriculum data was duplicated to make the views',
        js("return data.filter(i=>i.phase===arguments[0]).length",SVC)==totals['enum'])
    sev=[l['message'][:200] for l in d.get_log('browser')
         if l['level']=='SEVERE' and '/api/state' not in l['message']]
    chk('no JS errors', not sev, str(sev))
finally: d.quit()
print(f'\n{ok} passed, {fail} failed'); sys.exit(1 if fail else 0)
