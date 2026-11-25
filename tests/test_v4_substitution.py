#!/usr/bin/env python3
"""Targeted re-verification of the six checks whose expectations were wrong."""
import sys, os, time
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service

URL = 'https://10.10.10.187:8444/'
SHOTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'shots')
results = []
def check(n, ok, d=''):
    results.append((n, bool(ok), d)); print(('  PASS  ' if ok else '  FAIL  ')+n+(' :: '+str(d) if d else ''))

o = Options()
for a in ('--headless=new','--ignore-certificate-errors','--window-size=1600,1100','--no-sandbox'):
    o.add_argument(a)
o.set_capability('goog:loggingPrefs', {'browser':'ALL'})
d = webdriver.Chrome(service=Service('/usr/bin/chromedriver'), options=o)
js = d.execute_script
wait = lambda ms=800: time.sleep(ms/1000)

try:
    d.get(URL); wait(2600)

    # 1. item counts: built-ins vs the user's merged custom methodology
    built = js("return window.__CURRICULUM__.length")
    total = js("return data.length")
    custom = js("return data.filter(i=>!window.__CURRICULUM__.some(c=>c.id===i.id)).length")
    check('261 built-in curriculum items', built == 261, built)
    check('custom-methodology merges on top', total == built + custom and custom > 0,
          f'{built} built-in + {custom} custom = {total}')
    check('all tasks render in All view',
          (js("setPhase('All');setPage('checklist')"), wait(2600),
           js("return document.querySelectorAll('.task-card').length"))[2] == total, total)

    # 2. substitution, with a domain we control (restored afterwards)
    orig = js("return current().domain")
    js("current().domain='oscp.corp';save();renderAll()"); wait(900)
    up = js("""return sub("MATCH (m:Group {name:'DOMAIN ADMINS@DOMAIN.LOCAL'}) RETURN m")""")
    lo = js("""return sub("nxc ldap $DC_IP -u user -p 'password' -d domain.local")""")
    dn = js("""return sub("ldapsearch -b 'DC=domain,DC=local'")""")
    check('uppercase DOMAIN.LOCAL -> upper-cased real domain',
          'OSCP.CORP' in up and 'DOMAIN.LOCAL' not in up, up)
    check('lowercase domain.local -> real domain', 'oscp.corp' in lo, lo[:78])
    check('base DN built from real domain', 'DC=oscp,DC=corp' in dn, dn)
    # the regression this fixes: before V4, uppercase was left as the literal example
    check('this is a real fix (uppercase was previously left verbatim)',
          'DOMAIN.LOCAL' not in up)
    js(f"current().domain={orig!r};save();renderAll()"); wait(700)
    check('domain restored after test', js("return current().domain") == orig, orig)

    # 3. dashboard content, with every ledger bucket expanded
    js("""document.querySelector('.page-btn[data-page="findings"]').click()"""); wait(1300)
    js("document.querySelectorAll('.find-bucket').forEach(b=>b.open=true)"); wait(600)
    txt = js("return document.getElementById('findings-body').innerText")
    check('dashboard shows the real lab domain', (orig or '').lower() in txt.lower(), orig)
    check('dashboard shows recorded evidence', 'GetUserSPNs' in txt)
    check('dashboard lists machines', 'Machines identified' in txt)
    check('dashboard reports credential validation', 'Validated' in txt)
    d.save_screenshot(f'{SHOTS}/05-findings-expanded.png')

    logs = [l['message'] for l in d.get_log('browser') if l['level']=='SEVERE']
    real = [l for l in logs if not any(x in l for x in ('favicon','fonts.g','ERR_CERT'))]
    check('no JavaScript errors', not real, real[:3])
finally:
    d.quit()

print()
p = sum(1 for _,ok,_ in results if ok)
print(f'{p}/{len(results)} checks passed')
for n,ok,det in results:
    if not ok: print(f'  FAILED: {n}: {det}')
sys.exit(0 if p == len(results) else 1)
