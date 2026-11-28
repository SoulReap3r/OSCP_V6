# Enumeration and exploitation are separate cards in separate tabs, paired by
# port order and cross-linked both ways. Checks the split held after the
# un-merge: no card carries an embedded attack stage, every exploitation card
# has an enumeration card behind it, the two tabs read in the same order, and
# both are shared into the AD set in the right place.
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
ENUM='Standalone: Service Enumeration'; EXPL='Standalone: Service Exploitation'
try:
    d.get(URL); time.sleep(2.5)
    js("""state={version:2,active:0,workspaces:[{...fresh('ERA'),target:'192.168.119.96',
          ports:[{port:'135',open:true},{port:'139',open:true},{port:'445',open:true},
                 {port:'3306',open:true},{port:'5985',open:true}]}],
          loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};
          indexTaskScope();save();fields();renderAll();""")
    time.sleep(1.2)

    en=js("return data.filter(i=>i.phase===arguments[0])",ENUM)
    ex=js("return data.filter(i=>i.phase===arguments[0])",EXPL)
    chk('exploitation is its own tab again', len(ex)>=22, f'{len(ex)} cards')
    chk('no card still carries an embedded attack stage',
        not [c['id'] for c in en+ex if c.get('attack')])
    chk('each card has one status of its own', 
        all(c.get('decision') for c in ex))

    # ── port order, both tabs ───────────────────────────────────────────
    def ports(cards):
        return [min(int(p) for p in c['ports']) for c in cards if c.get('ports')]
    chk('enumeration is listed in numerical port order',
        ports(en)==sorted(ports(en)), str(ports(en)))
    chk('exploitation is listed in numerical port order',
        ports(ex)==sorted(ports(ex)), str(ports(ex)))
    chk('the always-relevant cards still lead the enumeration tab',
        [c['id'] for c in en[:3]]==['v6-exp-intro','v3-enum-nxcplus','v3-sa-14e'],
        str([c['id'] for c in en[:3]]))
    chk('111 and 135 are still separate services',
        {c['id'] for c in en}>={'v6-svc-rpcbind','v3-sa-11'})
    chk('work order is still a field, not implied by position',
        all(c.get('priority') for c in en) and all(c.get('priority') for c in ex))

    # ── the pairing reads both ways ─────────────────────────────────────
    fwd={c['id']:[s['id'] for s in c.get('seeAlso',[]) if s['id'].startswith('v6-exp-')] for c in en}
    back={c['id']:[s['id'] for s in c.get('seeAlso',[])] for c in ex}
    linked=[e for v in fwd.values() for e in v]
    chk('every exploitation card is linked from its enumeration card',
        {c['id'] for c in ex}<=set(linked),
        str(sorted({c['id'] for c in ex}-set(linked))))
    chk('and links back to it',
        all(any(b in fwd for b in back[c['id']]) for c in ex))
    chk('the two tabs run in the same order',
        [e for e in linked if e in {c['id'] for c in ex}]
        ==[c['id'] for c in ex if c['id'] in linked],
        'enumeration-derived order matches the exploitation tab')

    # ── grouping ────────────────────────────────────────────────────────
    sa=[t.get_attribute('title') for t in d.find_elements('css selector','#tab-group-standalone .tab-btn')]
    ad=[t.get_attribute('title') for t in d.find_elements('css selector','#tab-group-ad .tab-btn')]
    chk('both tabs are under Standalone Machines', ENUM in sa and EXPL in sa, str(sa))
    chk('both are shared into the AD set', ENUM in ad and EXPL in ad, str(ad))
    chk('and still sit before Domain Escalation',
        ad.index(EXPL)<ad.index('AD Set: Domain Escalation'),
        str([t.split(': ')[-1] for t in ad]))
    chk('exploitation folds with the box like enumeration does',
        all(c.get('ports') for c in ex), str([c['id'] for c in ex if not c.get('ports')]))
    sev=[l['message'][:200] for l in d.get_log('browser')
         if l['level']=='SEVERE' and '/api/state' not in l['message']]
    chk('no JS errors', not sev, str(sev))
finally: d.quit()
print(f'\n{ok} passed, {fail} failed'); sys.exit(1 if fail else 0)
