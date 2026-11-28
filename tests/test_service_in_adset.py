"""Service enumeration is shared into the AD Set, progress is scoped to the
ports ticked on the selected workspace, and the redundant "Skip unless: port N
is open" banner is gone from the service cards."""
import os, time, sys
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service

URL = os.environ.get('ATLAS_URL', 'http://127.0.0.1:8897/')
o = Options()
for a in ('--headless=new', '--no-sandbox', '--window-size=1500,1600'):
    o.add_argument(a)
d = webdriver.Chrome(service=Service('/usr/bin/chromedriver'), options=o)
js = d.execute_script
ok = fail = 0


def chk(n, c, e=''):
    global ok, fail
    if c:
        ok += 1; print(f'  PASS  {n}' + (f' :: {e}' if e else ''))
    else:
        fail += 1; print(f'  FAIL  {n}' + (f' :: {e}' if e else ''))


try:
    d.get(URL); time.sleep(2.5)

    # a box with exactly three service ports open
    js("""state={version:2,active:0,workspaces:[{...fresh('ERA'),target:'10.0.0.5',
          ports:[{port:'445',open:true,note:'microsoft-ds'},
                 {port:'5985',open:true,note:'winrm'},
                 {port:'5432',open:true,note:'postgres'}]}],
          loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};
          indexTaskScope();save();fields();renderAll();""")
    time.sleep(1.2)

    labels = lambda sel: [b.text.split('\n')[0] for b in d.find_elements('css selector', sel)]
    ad = labels('#tab-group-ad .tab-btn')
    sa = labels('#tab-group-standalone .tab-btn')
    chk('Services tab appears under AD Set', 'Service Enumeration' in ad, str(ad))
    chk('it is still under Standalone Machines too', 'Service Enumeration' in sa)
    chk('the AD workflow phases are still there',
        any('Assume-Breach' in x for x in ad), str(ad))

    # the phase is shared, not duplicated into new cards
    chk('no duplicate AD copy of the service cards',
        js("return data.filter(i=>/Service Enumeration/.test(i.phase)).length")
        == js("return data.filter(i=>i.phase==='Standalone: Service Enumeration').length"))

    # --- progress scoped to the ticked ports -----------------------------
    total_cards = js("return data.filter(i=>i.phase==='Standalone: Service Enumeration').length")
    applicable = js("""
      const w=state.workspaces[0];
      const open=new Set(w.ports.filter(p=>p.open).map(p=>String(p.port)));
      return data.filter(i=>i.phase==='Standalone: Service Enumeration')
                 .filter(i=>{const r=requiredPorts(i);return !r||r.some(p=>open.has(p))}).length;""")
    chk('scoping actually narrows the phase', applicable < total_cards,
        f'{applicable} applicable of {total_cards}')

    # mark every applicable service card done -> tab must read 100%
    js("""const w=state.workspaces[0];
          const open=new Set(w.ports.filter(p=>p.open).map(p=>String(p.port)));
          data.filter(i=>i.phase==='Standalone: Service Enumeration')
              .filter(i=>{const r=requiredPorts(i);return !r||r.some(p=>open.has(p))})
              .forEach(i=>{
                 // Both halves: a service card now carries an enumeration
                 // status and one per attack stage, and the tab counts all of
                 // them, so closing only the enumeration leaves it part-done.
                 const atk={};
                 (i.attack||[]).forEach((_,si)=>atk[si]='done');
                 putChk(w,i.id,{status:'done',atk});
               });
          save();renderAll();""")
    time.sleep(1.0)
    badge = [b.text for b in d.find_elements('css selector', '#tab-group-standalone .tab-btn')
             if b.text.startswith('Service Enumeration')]
    chk('tab completes once the applicable cards are done, not all 30',
        badge and ('Done' in badge[0] or '100%' in badge[0]), str(badge))

    chk('the same tab under AD Set reports the same state',
        [b.text for b in d.find_elements('css selector', '#tab-group-ad .tab-btn')
         if b.text.startswith('Service Enumeration')] == badge)

    chk('headline counter reports what was folded out',
        'not applicable to this box' in d.find_element('id', 'progress').text,
        d.find_element('id', 'progress').text)

    # --- the redundant Skip unless banner is gone ------------------------
    gone = js("""return ['v3-sa-4','v3-sa-9','v3-sa-14b','v3-sa-14c','v3-sa-12']
                   .every(id=>!(data.find(i=>i.id===id)||{}).conditional);""")
    chk('port-only "Skip unless" removed from the service cards', gone)
    kept = js("""const t=data.find(i=>i.id==='v3-sa-13');
                 return !!(t&&t.conditional&&/KDC/.test(t.conditional.when));""")
    chk('conditionals that said something real are kept', kept)
    chk('no "Skip unless: port N is open" text renders anywhere',
        not js("""return [...document.querySelectorAll('.cond')]
                    .some(e=>/Skip unless:\\s*port\\s+\\d+[\\d,\\s or]*is open\\s*$/i.test(e.textContent));"""))

    # Only script errors. A 409 from /api/state is the server's own conflict
    # merge answering a test that just overwrote state wholesale - a network
    # response, not a bug on the page.
    sev=[l['message'][:200] for l in d.get_log('browser')
         if l['level']=='SEVERE' and '/api/state' not in l['message']]
    chk('no JavaScript errors', not sev, str(sev))
finally:
    try:
        js("localStorage.clear()")
    except Exception:
        pass
    d.quit()

print(f'\n{ok} passed, {fail} failed')
sys.exit(1 if fail else 0)
