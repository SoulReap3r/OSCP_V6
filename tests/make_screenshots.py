#!/usr/bin/env python3
"""Generate documentation screenshots from a SANITISED throwaway instance.

Never screenshot the real lab state: a rendered command substitutes the active
credential in clear text, so a shot of a real workspace leaks a password even
though the Loot table masks it.

This runs against a local, empty instance so the demo state can be saved
normally and survives a page reload. Pointing it at the shared dev instance
would be wrong twice over: a reload there reloads the REAL state from the
server (which silently tainted an earlier run), and saving would overwrite it.

Start the throwaway instance first:

    cd ~/oscp-atlas
    rm -rf /tmp/atlas-shotdata && mkdir -p /tmp/atlas-shotdata
    python3 -I server.py --bind 127.0.0.1 --port 8899 --data /tmp/atlas-shotdata &
    python3 -I tests/make_screenshots.py
"""
import os, sys, time, json, io
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service

URL = os.environ.get('ATLAS_URL', 'http://127.0.0.1:8899/')
OUT = os.path.abspath(os.environ.get(
    'ATLAS_SHOTS',
    os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'docs', 'screenshots')))
os.makedirs(OUT, exist_ok=True)

FAKE = {'web': '10.0.0.21', 'dc': '10.0.0.10', 'attacker': '10.0.0.2',
        'domain': 'demo.lab', 'user': 'svc_demo', 'secret': 'Demo_Password_1'}
# Strings that must never appear in a documentation screenshot. Kept OUT of
# this file: a marker list naming your real domain, user and subnet would put
# that lab data in the repo, which is the very thing the check exists to stop.
# Supply them per-run, or drop one per line in tests/real-markers.local
# (gitignored). The generic defaults below always apply.
def _markers():
    out = ['proof.txt', 'local.txt']
    out += [m for m in os.environ.get('ATLAS_REAL_MARKERS', '').split(',') if m.strip()]
    local = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'real-markers.local')
    if os.path.exists(local):
        out += [l.strip() for l in io.open(local, encoding='utf-8') if l.strip()
                and not l.startswith('#')]
    return [m.strip() for m in out if m.strip()]

if 'localhost' not in URL and '127.0.0.1' not in URL:
    sys.exit(f'refusing to run against {URL} - use the local throwaway instance')

o = Options()
for a in ('--headless=new', '--ignore-certificate-errors', '--no-sandbox',
          '--window-size=1600,1250', '--force-device-scale-factor=1'):
    o.add_argument(a)
d = webdriver.Chrome(service=Service('/usr/bin/chromedriver'), options=o)
js = d.execute_script
wait = lambda ms=900: time.sleep(ms / 1000)
shots = []


def shot(name, el=None):
    # WebDriver exposes save_screenshot(); only WebElement has screenshot().
    p = os.path.join(OUT, name)
    el.screenshot(p) if el is not None else d.save_screenshot(p)
    shots.append(name)
    print('  wrote', name)


def seed():
    credkey = json.dumps(FAKE['user'] + '\u0000' + FAKE['secret'])
    js(f"""
      state={{version:2,active:1,workspaces:[
        {{...fresh('DC01'),target:{FAKE['dc']!r},attacker:{FAKE['attacker']!r},
          domain:{FAKE['domain']!r},role:'dc',os:'windows',
          ports:[{{port:'53',open:true}},{{port:'88',open:true}},{{port:'389',open:true}},
                 {{port:'445',open:true}},{{port:'3268',open:true}}]}},
        {{...fresh('WEB01'),target:{FAKE['web']!r},attacker:{FAKE['attacker']!r},
          domain:{FAKE['domain']!r},role:'member',os:'windows',
          ports:[{{port:'80',open:true}},{{port:'445',open:true}},{{port:'5985',open:true}}]}}],
        loot:{{creds:[
          {{user:{FAKE['user']!r},secret:{FAKE['secret']!r},kind:'password',
            machine:'WEB01',active:true}},
          {{user:'demo_admin',secret:'0123456789abcdef0123456789abcdef',kind:'ntlm',
            machine:'WEB01'}}],flags:[]}},
        domainChecks:{{}},credVal:{{}}}};
      indexTaskScope();
      const w=state.workspaces[1];
      const ids=data.filter(i=>i.kind==='check').slice(0,16).map(i=>i.id);
      const sts=['done_find','done_none','done_find','review','done_none','blocked',
                 'done_find','na','done_none','working','done_find','done_none',
                 'done_find','review','done_none','done_find'];
      ids.forEach((id,n)=>putChk(w,id,{{...chk(w,id),status:sts[n%sts.length],
        note:n%4===0?'Recorded during the demo run.':''}}));
      state.credVal={{{credkey}:{{'WEB01':{{s:'valid',t:new Date().toISOString()}},
                                 'DC01':{{s:'invalid',t:new Date().toISOString()}}}}}};
      save();fields();renderAll();
    """)


try:
    d.get(URL); wait(2500)
    seed(); wait(2000)

    js("setPhase('AD Set: Assume-Breach Workflow');setPage('checklist')"); wait(1600)
    shot('01-ad-workflow.png')

    js("""const c=document.querySelector('.task-card[data-id="v3-ade-6"]');
          if(c){document.getElementById('sec-phases').open=false;
            c.querySelectorAll('details.task-sec').forEach(s=>s.open=true);
            const a=c.querySelector('.alt-section');if(a)a.open=true;
            document.querySelectorAll('.task-card').forEach(x=>{if(x!==c)x.remove()});
            window.scrollTo(0,0);}""")
    wait(1500)
    try:
        el = d.find_element('css selector', '.task-card[data-id="v3-ade-6"]')
        h = el.size['height']
        d.set_window_size(1600, min(h + 320, 10000)); wait(900)
        shot('02-decision-card.png', d.find_element(
            'css selector', '.task-card[data-id="v3-ade-6"]'))
        d.set_window_size(1600, 1250); wait(600)
    except Exception as e:
        print('  (decision card skipped:', e, ')')

    js("setPhase('Standalone: Recon & Scanning');setPage('checklist')"); wait(1800)
    shot('03-recon-workflow.png')

    js("setPhase('Standalone: Service Enumeration');setPage('checklist')"); wait(1800)
    shot('04-service-aware-nav.png')

    js("""document.querySelector('.page-btn[data-page="findings"]').click()"""); wait(1700)
    js("document.querySelectorAll('.find-bucket').forEach(b=>b.open=true)"); wait(800)
    shot('05-findings-dashboard.png')

    js("setPage('checklist');setPhase('AD Set: Assume-Breach Workflow')"); wait(1400)
    js("if(atlasMode()!=='exam')document.getElementById('mode-toggle').click()"); wait(1500)
    shot('06-exam-mode.png')

    # last line of defence: fail loudly if any real marker reached the page
    page = js("return document.body.innerText")
    leaked = [m for m in _markers() if m in page]
    if leaked:
        sys.exit(f'ABORT: real lab data visible in the page: {leaked}')
finally:
    d.quit()

print(f'\n{len(shots)} screenshots written to {OUT}')
print('Values are fake (demo.lab / svc_demo / 10.0.0.x) and the instance is throwaway.')
