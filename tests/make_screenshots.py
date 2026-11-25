#!/usr/bin/env python3
"""Generate documentation screenshots from a SANITISED demo workspace.

Never screenshot the real lab state: a rendered command substitutes the active
credential in clear text, so a screenshot of a real workspace leaks a password
even though the Loot table masks it. This builds a throwaway workspace with
obviously fake values, captures the shots, then removes it again.
"""
import os, sys, time
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service

URL = os.environ.get('ATLAS_URL', 'https://10.10.10.187:8444/')
OUT = os.environ.get('ATLAS_SHOTS',
                     os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                  '..', 'docs', 'screenshots'))
OUT = os.path.abspath(OUT)
os.makedirs(OUT, exist_ok=True)

DEMO = '__demo__'
FAKE = {'target': '10.0.0.21', 'attacker': '10.0.0.2', 'domain': 'demo.lab',
        'dc': '10.0.0.10', 'user': 'svc_demo', 'secret': 'Demo_Password_1'}

o = Options()
for a in ('--headless=new', '--ignore-certificate-errors', '--no-sandbox',
          '--window-size=1600,1250', '--force-device-scale-factor=1'):
    o.add_argument(a)
d = webdriver.Chrome(service=Service('/usr/bin/chromedriver'), options=o)
js = d.execute_script
wait = lambda ms=900: time.sleep(ms / 1000)
shots = []


def shot(name, el=None):
    p = os.path.join(OUT, name)
    (el or d).screenshot(p)
    shots.append(name)
    print('  wrote', p)


try:
    d.get(URL); wait(3000)
    # stash the real state and work on a clean, fake one
    js("window.__real=JSON.stringify(state)")
    js(f"""state={{version:2,active:0,workspaces:[
        {{...fresh('{DEMO}-DC01'),target:{FAKE['dc']!r},attacker:{FAKE['attacker']!r},
          domain:{FAKE['domain']!r},role:'dc',os:'windows',
          ports:[{{port:'53',open:true}},{{port:'88',open:true}},{{port:'389',open:true}},
                 {{port:'445',open:true}},{{port:'3268',open:true}}]}},
        {{...fresh('{DEMO}-WEB01'),target:{FAKE['target']!r},attacker:{FAKE['attacker']!r},
          domain:{FAKE['domain']!r},role:'member',os:'windows',
          ports:[{{port:'80',open:true}},{{port:'445',open:true}},{{port:'5985',open:true}}]}}],
        loot:{{creds:[{{user:{FAKE['user']!r},secret:{FAKE['secret']!r},
          kind:'password',machine:'{DEMO}-WEB01',active:true}}],flags:[]}},
        domainChecks:{{}},credVal:{{}}}};
      state.active=1;
      indexTaskScope();fields();renderAll();""")
    wait(1500)

    # a little plausible progress so the dashboard is not empty
    js("""const w=current();
      const ids=data.filter(i=>i.kind==='check').slice(0,14).map(i=>i.id);
      const sts=['done_find','done_none','done_find','review','done_none','blocked',
                 'done_find','na','done_none','working','done_find','done_none',
                 'done_find','review'];
      ids.forEach((id,n)=>putChk(w,id,{...chk(w,id),status:sts[n%sts.length],
        note:n%3===0?'Recorded during the demo run.':''}));
      renderAll();""")
    wait(1200)

    js("setPhase('AD Set: Assume-Breach Workflow');setPage('checklist')"); wait(1600)
    shot('01-ad-workflow.png')

    # one decision card, isolated and fully expanded
    js("""const c=document.querySelector('.task-card[data-id="v3-ade-6"]');
          if(c){document.getElementById('sec-phases').open=false;
            const a=c.querySelector('.alt-section');if(a)a.open=true;
            c.querySelectorAll('.task-sec').forEach(s=>s.open=true);
            document.querySelectorAll('.task-card').forEach(x=>{if(x!==c)x.style.display='none'});}""")
    wait(1200)
    try:
        shot('02-decision-card.png', d.find_element('css selector',
             '.task-card[data-id="v3-ade-6"]'))
    except Exception as e:
        print('  (decision card shot skipped:', e, ')')

    d.refresh(); wait(2500)
    js("setPhase('Standalone: Service Enumeration');setPage('checklist')"); wait(1800)
    shot('03-service-aware-nav.png')

    js("""document.querySelector('.page-btn[data-page="findings"]').click()"""); wait(1600)
    js("document.querySelectorAll('.find-bucket').forEach(b=>b.open=true)"); wait(700)
    shot('04-findings-dashboard.png')

    js("setPage('checklist');setPhase('AD Set: Assume-Breach Workflow')"); wait(1300)
    js("if(atlasMode()!=='exam')document.getElementById('mode-toggle').click()"); wait(1400)
    shot('05-exam-mode.png')
    js("if(atlasMode()==='exam')document.getElementById('mode-toggle').click()"); wait(1000)

finally:
    try:
        js("state=JSON.parse(window.__real);delete window.__real;"
           "indexTaskScope();save();fields();renderAll();")
        time.sleep(2)
        left = js("return state.workspaces.filter(w=>w.name.indexOf('__demo__')===0).length")
        print(f'  [cleanup] real state restored, demo workspaces remaining: {left}')
    except Exception as e:
        print('  [cleanup] FAILED:', e)
    d.quit()

print(f'\n{len(shots)} screenshots written to {OUT}')
print('All values are fake (demo.lab / svc_demo / 10.0.0.x) - safe to commit.')
