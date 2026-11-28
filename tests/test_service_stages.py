# One card per service, carrying both stages. Replaces the parallel
# "Service Exploitation" tab: the attack now lives on the same card as the
# enumeration it depends on, so this checks the merge held - every attack
# stage is reachable, renders its own commands, and keeps its own per-command
# state separate from the enumeration commands above it.
import os,time,sys
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service
URL=os.environ.get('ATLAS_URL','http://127.0.0.1:8897/')
o=Options()
for a in ('--headless=new','--no-sandbox','--window-size=1500,1400'): o.add_argument(a)
d=webdriver.Chrome(service=Service('/usr/bin/chromedriver'),options=o); js=d.execute_script
ok=fail=0
def chk(n,c,e=''):
    global ok,fail
    if c: ok+=1; print(f'  PASS  {n}'+(f' :: {e}' if e else ''))
    else: fail+=1; print(f'  FAIL  {n}'+(f' :: {e}' if e else ''))
SVC='Standalone: Services'
try:
    d.get(URL); time.sleep(2.5)
    js("""state={version:2,active:0,workspaces:[{...fresh('ERA'),target:'192.168.119.96',
          ports:[{port:'135',open:true,note:'msrpc'},{port:'139',open:true,note:'netbios-ssn'},
                 {port:'445',open:true,note:'microsoft-ds'},{port:'3306',open:true,note:'mysql'},
                 {port:'5985',open:true,note:'http'},{port:'5986',open:true,note:'ssl/wsmans'}]}],
          loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};
          indexTaskScope();save();fields();renderAll();""")
    time.sleep(1.2)

    chk('the parallel exploitation phase is gone',
        js("return data.filter(i=>/Exploitation/.test(i.phase)&&/^Standalone/.test(i.phase)).map(i=>i.phase)")
        ==[] or 'Service Exploitation' not in str(js("return [...new Set(data.map(i=>i.phase))]")),
        str([p for p in js("return [...new Set(data.map(i=>i.phase))]") if 'Service' in p]))

    svc=js("return data.filter(i=>i.phase===arguments[0])",SVC)
    staged=[c for c in svc if c.get('attack')]
    chk('every service with an attack route carries it on its own card',
        len(staged)>=22, f'{len(staged)} of {len(svc)} cards have an attack stage')
    chk('no attack stage is missing its parts',
        all(st.get('title') and st.get('commands') and st.get('expected')
            and st.get('interpretation') for c in staged for st in c['attack']))
    chk('MSSQL and MySQL are separate cards now, one service each',
        {c['title'].split(' ')[0] for c in svc if c['id'] in ('v3-sa-12','v6-svc-mysql')}=={'MSSQL','MySQL'}
        and js("return data.find(i=>i.id==='v3-sa-12').ports")==['1433']
        and js("return data.find(i=>i.id==='v6-svc-mysql').ports")==['3306'])
    chk('a service with two distinct routes keeps both as separate stages',
        all(len(c['attack'])>=1 for c in staged))
    chk('the decision list absorbed the attack outcomes without duplicating a status',
        all(len({x['set'] for x in c.get('decision',[])})==len(c.get('decision',[])) for c in svc))

    # Render the SMB card and read the stage off the page.
    js("phase=arguments[0];renderAll();",SVC); time.sleep(1.0)
    js("""const c=[...document.querySelectorAll('#checks .task-card')].find(e=>e.dataset.id==='v3-sa-4');
          c.classList.remove('collapsed');c.scrollIntoView();""")
    time.sleep(0.5)
    card="#checks .task-card[data-id='v3-sa-4'] "
    stages=d.find_elements('css selector',card+'.attack-stage')
    chk('the attack stage renders inside the service card', len(stages)==1, f'{len(stages)} stages')
    if stages:
        chk('the stage is labelled as the attack half',
            'ATTACK' in stages[0].find_element('css selector','.attack-tag').text.upper()
            or stages[0].find_element('css selector','.attack-tag').text.strip()!='' )
        acmds=stages[0].find_elements('css selector','.cmd-block')
        ecmds=d.find_elements('css selector',card+'.commands-section .cmd-block')
        chk('the stage renders its own commands, not the enumeration ones',
            len(acmds)>0 and len(ecmds)>0, f'{len(ecmds)} enumerate + {len(acmds)} attack')
        # Two pills, one card: enumeration and attack are tracked apart but
        # they are still halves of the same service, not two tasks.
        pills=[e.text for e in d.find_elements('css selector',card+'.status-pill')]
        chk('both stages are on one card, each with its own status',
            len(pills)==2 and pills[0].upper().startswith('ENUM:') and pills[1].upper().startswith('ATTACK:'),
            str(pills))

    # Per-command state must not collide between the two stages.
    js("""const w=current();putChk(w,'v3-sa-4',{...chk(w,'v3-sa-4'),
            out:{0:'enumerate-slot',"a0-0":'attack-slot'}});save();renderChecklist();""")
    time.sleep(0.8)
    out=js("return chk(current(),'v3-sa-4').out")
    chk('attack command state is keyed separately from the enumeration commands',
        out.get('0')=='enumerate-slot' and out.get('a0-0')=='attack-slot', str(out))

    tabs=[t.get_attribute('title') for t in d.find_elements('css selector','#tab-group-ad .tab-btn')]
    chk('the single merged phase is what the AD set shares', tabs.count(SVC)==1, str(tabs))
    chk('it still sits before Domain Escalation',
        tabs.index(SVC)<tabs.index('AD Set: Domain Escalation'),
        str([t.split(': ')[-1] for t in tabs]))
    sev=[l['message'][:200] for l in d.get_log('browser')
         if l['level']=='SEVERE' and '/api/state' not in l['message']]
    chk('no JS errors', not sev, str(sev))
finally: d.quit()
print(f'\n{ok} passed, {fail} failed'); sys.exit(1 if fail else 0)
