#!/usr/bin/env python3
"""Real browser acceptance test for OSCP Atlas V4, against the dev instance."""
import sys, os, time
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service

URL = 'https://10.10.10.187:8444/'
SHOTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'shots')
os.makedirs(SHOTS, exist_ok=True)

results = []
def check(name, ok, detail=''):
    results.append((name, bool(ok), detail))
    print(('  PASS  ' if ok else '  FAIL  ') + name + (' :: ' + str(detail) if detail else ''))

o = Options()
o.add_argument('--headless=new')
o.add_argument('--ignore-certificate-errors')
o.add_argument('--allow-insecure-localhost')
o.add_argument('--window-size=1600,1100')
o.add_argument('--no-sandbox')
o.set_capability('goog:loggingPrefs', {'browser': 'ALL'})

d = webdriver.Chrome(service=Service('/usr/bin/chromedriver'), options=o)
js = d.execute_script
def wait(ms=800): time.sleep(ms / 1000)

try:
    d.get(URL); wait(2500)

    n = js('return typeof data!=="undefined" ? data.length : 0')
    custom = js("return data.filter(i=>i.custom).length")
    builtin = js("return window.__CURRICULUM__.length")
    check('curriculum loads in browser', n - custom == builtin,
          f'{n} rendered = {builtin} built-in + {custom} custom')

    # a lab context, so substitution has real values to work with
    js("document.getElementById('toggle-config').click()"); wait(400)
    orig_domain = js('return current().domain')
    js("current().domain='oscp.corp';save();renderAll()")
    wait(900)

    phases = js('return [...new Set(window.__CURRICULUM__.map(i=>i.phase))]')
    check('V4 workflow phase present', 'AD Set: Assume-Breach Workflow' in phases)
    check('unauth fallback is its own phase', 'AD Set: Unauthenticated Fallback' in phases)
    check('old linear phase removed', 'AD Set: Initial Enumeration' not in phases)

    js("setPhase('AD Set: Assume-Breach Workflow');setPage('checklist')"); wait(1200)

    cnt = lambda sel: js(f"return document.querySelectorAll('{sel}').length")

    # derived, so adding a workflow step does not fail the suite
    want_steps = js("""return new Set(window.__CURRICULUM__
        .filter(i=>i.phase==='AD Set: Assume-Breach Workflow'&&i.step).map(i=>i.step)).size""")
    steps = cnt('.wf-step')
    check('workflow map renders one marker per numbered step',
          steps == want_steps, f'{steps} of {want_steps}')
    check('current-task indicator present', cnt('.wf-step.current') == 1)
    want_cards = js("""return window.__CURRICULUM__
        .filter(i=>i.phase==='AD Set: Assume-Breach Workflow').length""")
    check('workflow tasks render', cnt('.task-card') == want_cards,
          f'{cnt(".task-card")} of {want_cards}')

    check('objective sections render', cnt('.task-sec.sec-objective') >= 13, cnt('.task-sec.sec-objective'))
    check('prerequisites render', cnt('.prereq-list') >= 10, cnt('.prereq-list'))
    check('interpretation renders', cnt('.task-sec.sec-interpretation') >= 13, cnt('.task-sec.sec-interpretation'))
    check('expected-output renders', cnt('.task-sec.sec-expected-output') >= 13, cnt('.task-sec.sec-expected-output'))
    check('decision buttons render', cnt('.decision-btn') >= 30, cnt('.decision-btn'))
    check('alternatives collapsed by default',
          cnt('.alt-section') >= 12 and cnt('.alt-section[open]') == 0,
          f'{cnt(".alt-section")} sections / {cnt(".alt-section[open]")} open')

    maxcmd = js("""return Math.max(...window.__CURRICULUM__
        .filter(i=>i.phase==='AD Set: Assume-Breach Workflow').map(i=>i.commands.length))""")
    check('no task shows more than 3 primary commands', maxcmd <= 3, f'max {maxcmd}')

    # prerequisite ticks are driven by real state, not decoration
    check('prerequisite indicators reflect lab state', cnt('.prereq.met') > 0, f'{cnt(".prereq.met")} met')

    leaked = js(r"""const out=[];
      document.querySelectorAll('.cmd-code,.alt-cmd').forEach(n=>{
        if(/DOMAIN\.LOCAL/.test(n.textContent))out.push(n.textContent.slice(0,70))});
      return out""")
    check('no DOMAIN.LOCAL leaks into rendered commands', len(leaked) == 0, leaked[:2])
    sub_up = js("""return sub("MATCH (m:Group {name:'DOMAIN ADMINS@DOMAIN.LOCAL'}) RETURN m")""")
    check('uppercase example domain substitutes',
          'OSCP.CORP' in sub_up and 'DOMAIN.LOCAL' not in sub_up, sub_up[:72])
    sub_lo = js("""return sub("nxc ldap $DC_IP -u user -p 'password' -d domain.local")""")
    check('lowercase domain substitutes', 'oscp.corp' in sub_lo, sub_lo[:72])

    d.save_screenshot(f'{SHOTS}/01-workflow-map-and-cards.png')

    # ── a negative finding is a completed check ─────────────────────────────
    js("gotoTaskById('v3-ade-6')"); wait(1000)
    js("""document.querySelector('.task-card[data-id="v3-ade-6"] .decision-btn.st-done_none').click()""")
    wait(1100)
    st = js("return chk(current(),'v3-ade-6').status")
    check('negative finding marks complete (done_none)', st == 'done_none', st)
    pill = js("""return document.querySelector('.task-card[data-id="v3-ade-6"] .status-pill').textContent""")
    check('status pill shows no-findings label', pill == 'Complete — no findings', pill)

    js("""const w=current();putChk(w,'v3-ade-6',{...chk(w,'v3-ade-6'),
           note:'GetUserSPNs ran clean: 0 user SPNs in this domain.'});save()""")
    wait(2000)
    d.refresh(); wait(2800)
    check('status persists across reload', js("return chk(current(),'v3-ade-6').status") == 'done_none')
    note = js("return chk(current(),'v3-ade-6').note") or ''
    check('evidence persists across reload', 'GetUserSPNs' in note, note[:50])

    check('refined complete states count as done',
          js("return isDone('done_none')&&isDone('done_find')&&!isDone('na')&&isClosed('na')"))

    cond = js("""return window.__CURRICULUM__
        .filter(i=>i.phase==='AD Set: Assume-Breach Workflow'&&i.conditional).length""")
    check('conditional tasks flagged in data', cond >= 4, f'{cond}')
    js("setPhase('AD Set: Assume-Breach Workflow');setPage('checklist')"); wait(1100)
    check('conditional badges shown on cards', cnt('.badge-cond') == cond,
          f'{cnt(".badge-cond")} badges vs {cond} in data')

    # ── findings dashboard ──────────────────────────────────────────────────
    js("""document.querySelector('.page-btn[data-page="findings"]').click()"""); wait(1200)
    # assert the blocks that must exist by NAME, not a brittle count
    _bt = js("return [...document.querySelectorAll('.find-h')].map(n=>n.textContent)")
    for _want in ['Machines identified', 'Domain and domain controller',
                  'Credential validation', 'Evidence by machine', 'AD check ledger']:
        check(f'findings page has "{_want}"', _want in _bt, _bt)
    check('check ledger lists buckets', cnt('.find-bucket') >= 2, cnt('.find-bucket'))
    js("document.querySelectorAll('.find-bucket').forEach(b=>b.open=true)"); wait(500)
    txt = js("return document.getElementById('findings-body').innerText")
    check('ledger separates no-findings from findings', 'Completed, no findings' in txt)
    check('dashboard shows the live domain', 'oscp.corp' in txt)
    check('dashboard reports credential validation',
          'CREDENTIAL VALIDATION' in txt.upper() and cnt('.cv-btn') > 0)
    check('dashboard shows recorded evidence', 'GetUserSPNs' in txt)
    check('dashboard separates confirmed from unverified', 'Confirmed vs unverified' in txt)
    d.save_screenshot(f'{SHOTS}/02-findings-dashboard.png')

    js("document.querySelector('.find-task-link').click()"); wait(1100)
    check('finding links back to its methodology task', js('return page') == 'checklist')

    # ── exam mode ───────────────────────────────────────────────────────────
    js("setPhase('AD Set: Assume-Breach Workflow');setPage('checklist')"); wait(900)
    js("document.getElementById('mode-toggle').click()"); wait(1100)
    check('exam mode engages', js("return document.body.classList.contains('mode-exam')"))
    # exam mode COLLAPSES alternatives rather than hiding them - the moment a
    # preferred command fails is exactly when you need the fallback
    check('exam mode collapses alternatives rather than removing them',
          cnt('.alt-section') > 0 and cnt('.alt-section[open]') == 0,
          f"{cnt('.alt-section')} present / {cnt('.alt-section[open]')} open")
    ctxvis = js("""return [...document.querySelectorAll('p.sec-context')]
                   .filter(n=>n.offsetParent!==null).length""")
    check('exam mode hides background context', ctxvis == 0, f'{ctxvis} visible')
    # exam mode renders the compact card, where the status chooser is a radio
    # list rather than the decision buttons used in reference mode
    check('a status chooser stays visible in exam mode',
          cnt('.exam-radio') > 0 or cnt('.decision-btn') > 0,
          f"{cnt('.exam-radio')} radios / {cnt('.decision-btn')} decision buttons")
    d.save_screenshot(f'{SHOTS}/03-exam-mode.png')
    js("document.getElementById('mode-toggle').click()"); wait(1000)
    check('reference mode restores everything',
          not js("return document.body.classList.contains('mode-exam')")
          and js("""return [...document.querySelectorAll('.alt-section')]
                     .filter(n=>n.offsetParent!==null).length""") >= 12)

    # ── no regressions ──────────────────────────────────────────────────────
    for nm in ['checklist', 'findings', 'summary', 'workbook', 'loot']:
        js(f"""document.querySelector('.page-btn[data-page="{nm}"]').click()"""); wait(700)
        check(f'page "{nm}" opens', js(f"return !document.getElementById('page-{nm}').hidden"))

    js("setPhase('All');setPage('checklist')"); wait(2500)
    check('every task renders in All view', cnt('.task-card') == n, f'{cnt(".task-card")} of {n}')

    js("setPhase('Standalone: Web Attacks');setPage('checklist')"); wait(1200)
    check('a v3 phase still renders unchanged', cnt('.task-card') == 61, cnt('.task-card'))
    # Every task is converted now, so the old "untouched v3 card" assertion is
    # inverted: the whole curriculum should carry the decision-card treatment.
    check('every card in a v3 phase now carries V4 chrome',
          cnt('.task-card.v4-card') == cnt('.task-card'),
          f"{cnt('.task-card.v4-card')} of {cnt('.task-card')}")
    check('v3 phase shows no workflow map', cnt('.wf-map') == 0)
    d.save_screenshot(f'{SHOTS}/04-v3-phase-intact.png')

    # ── console clean ───────────────────────────────────────────────────────
    logs = [l['message'] for l in d.get_log('browser') if l['level'] == 'SEVERE']
    real = [l for l in logs if not any(x in l for x in
            ('favicon', 'fonts.googleapis', 'fonts.gstatic', 'ERR_CERT', 'net::ERR_NAME'))]
    check('no JavaScript errors in console', len(real) == 0, real[:3])

    js("current().domain=%s;save()" % repr(orig_domain)); wait(1200)
    check('lab domain restored after test', js('return current().domain') == orig_domain,
          orig_domain)
finally:
    d.quit()

print()
passed = sum(1 for _, ok, _ in results if ok)
print(f'{passed}/{len(results)} checks passed')
if passed != len(results):
    print('\nFAILURES:')
    for nm, ok, det in results:
        if not ok: print(f'  - {nm}: {det}')
sys.exit(0 if passed == len(results) else 1)
