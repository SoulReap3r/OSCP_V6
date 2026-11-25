#!/usr/bin/env python3
"""OSCP Atlas V4 phase-2 acceptance tests (spec section 7).

Covers standalone workflows, multi-host workspaces, domain-wide vs host-specific
progress, service-aware navigation, credential context switching, exam/reference
modes, legacy state migration, custom task preservation, and backup/restore.

Runs against the V4 dev instance. It creates its own workspaces and deletes
them again; run tests/run_phase2.sh to also snapshot and restore server state.
"""
import sys, os, time, json
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service

URL = os.environ.get('ATLAS_URL', 'https://10.10.10.187:8444/')
SHOTS = os.environ.get('ATLAS_SHOTS', '/tmp/atlas-shots')
os.makedirs(SHOTS, exist_ok=True)

results = []
def check(n, ok, d=''):
    results.append((n, bool(ok), d))
    print(('  PASS  ' if ok else '  FAIL  ') + n + (' :: ' + str(d) if d else ''))

o = Options()
for a in ('--headless=new', '--ignore-certificate-errors', '--no-sandbox',
          '--window-size=1600,1200'):
    o.add_argument(a)
o.set_capability('goog:loggingPrefs', {'browser': 'ALL'})
d = webdriver.Chrome(service=Service('/usr/bin/chromedriver'), options=o)
js = d.execute_script
wait = lambda ms=800: time.sleep(ms / 1000)
cnt = lambda sel: js(f"return document.querySelectorAll('{sel}').length")

TESTWS = '__v4test__'

try:
    d.get(URL); wait(3000)
    original_active = js('return state.active')

    # ── curriculum coverage ────────────────────────────────────────────────
    cov = js("""return (()=>{const b=window.__CURRICULUM__;
        return {total:b.length,
                conv:b.filter(i=>i.objective).length,
                check:b.filter(i=>i.kind==='check').length,
                ref:b.filter(i=>i.kind==='reference').length,
                dom:b.filter(i=>i.scope==='domain').length,
                gated:b.filter(i=>i.ports&&i.ports.length).length,
                cond:b.filter(i=>i.conditional).length};})()""")
    print(f'  [coverage] {cov}')
    # Conversion is incremental, so assert CONSISTENCY rather than 100% coverage;
    # the remaining sections are reported as a coverage figure, not a failure.
    print(f"  [coverage] {cov['conv']}/{cov['total']} tasks converted "
          f"({100*cov['conv']//cov['total']}%)")
    check('every converted task is classified check or reference',
          cov['check'] + cov['ref'] == cov['conv'], f"{cov['check']}c+{cov['ref']}r vs {cov['conv']}")
    check('no task is half-converted',
          js("""return window.__CURRICULUM__.filter(i=>i.objective&&!i.kind).length""") == 0)
    check('domain-wide tasks exist', cov['dom'] > 0, cov['dom'])
    check('service-gated tasks exist', cov['gated'] > 0, cov['gated'])

    # every check task must carry the full decision-card shape
    bad = js("""return window.__CURRICULUM__.filter(i=>i.kind==='check'&&i.objective&&
        (!i.objective||!i.expected||!i.interpretation||!(i.decision&&i.decision.length>=2)))
        .map(i=>i.id)""")
    check('every check task has a complete card', not bad, bad[:6])
    badenv = js("""return window.__CURRICULUM__.filter(i=>i.objective)
        .filter(i=>!['kali','windows','linux','either'].includes(i.env)).map(i=>i.id)""")
    check('every task declares a valid execution environment', not badenv, badenv[:6])
    manyc = js("""return window.__CURRICULUM__.filter(i=>i.objective&&i.commands.length>4).map(i=>i.id)""")
    check('no task shows more than 4 primary commands', not manyc, manyc[:6])

    # ── custom task preservation ───────────────────────────────────────────
    custom = js("return data.filter(i=>i.custom).length")
    check('custom methodology tasks preserved', custom > 0, f'{custom} custom tasks')
    check('global curriculum not mutated by the merge',
          js("return window.__CURRICULUM__.length") == cov['total'],
          f"global {js('return window.__CURRICULUM__.length')} vs data {js('return data.length')}")

    # ── create two test workspaces (multi-host) ────────────────────────────
    js(f"""state.workspaces.push({{...fresh('{TESTWS}A'),target:'10.0.0.10',
          domain:'lab.local',role:'dc'}});
          state.workspaces.push({{...fresh('{TESTWS}B'),target:'10.0.0.11',
          domain:'lab.local',role:'member'}});
          state.active=state.workspaces.length-2;save();fields();renderAll();""")
    wait(1200)
    check('multi-host workspace created',
          js("return state.workspaces.filter(w=>w.name.indexOf('__v4test__')===0).length") == 2)

    # ── domain-wide vs host-specific progress ──────────────────────────────
    domId = js("""return (window.__CURRICULUM__.find(i=>i.scope==='domain')||{}).id""")
    hostId = js("""return (window.__CURRICULUM__.find(i=>i.scope!=='domain'
                   &&i.kind==='check')||{}).id""")
    js(f"setStatus({domId!r},'done_find');setStatus({hostId!r},'done_find')"); wait(900)
    # switch to the second host
    js("state.active=state.workspaces.length-1;save();fields();renderAll()"); wait(1000)
    domOther = js(f"return chk(current(),{domId!r}).status")
    hostOther = js(f"return chk(current(),{hostId!r}).status")
    check('domain-wide progress is shared across hosts', domOther == 'done_find', domOther)
    check('host-specific progress is NOT shared across hosts', hostOther == 'todo', hostOther)
    check('domain progress stored once in state.domainChecks',
          js(f"return !!(state.domainChecks&&state.domainChecks[{domId!r}])"))

    # ── service-aware navigation ───────────────────────────────────────────
    js("setPage('checklist');setPhase('All')"); wait(1200)
    check('service nav renders', cnt('.svc-nav') == 1)
    before = cnt('.svc-rel-link')
    js("""[...document.querySelectorAll('.svc-chip')]
          .filter(c=>['445','80'].includes(c.querySelector('.svc-chip-p').textContent))
          .forEach(c=>c.click())""")
    wait(1600)
    after = cnt('.svc-rel-link')
    check('recording services surfaces matching guides', after > before,
          f'{before} -> {after} guide links')
    check('recorded ports persist in workspace state',
          js("return (current().ports||[]).filter(p=>p.open).length") >= 2)
    check('all other material still reachable (nothing removed)',
          js("return data.length") == cov['total'] + custom)
    d.save_screenshot(f'{SHOTS}/p2-01-service-nav.png')

    # ── credential context switching ───────────────────────────────────────
    js("""if(!state.loot)state.loot={creds:[],flags:[]};
          state.loot.creds.push({user:'svc_demo',secret:'Demo_Password_1',kind:'password',machine:'__v4test__B'});
          state.loot.creds.push({user:'demo_admin',secret:'A'.repeat(32),kind:'ntlm',machine:'__v4test__B'});
          save();populateCredSelect();renderAll();""")
    wait(900)
    n = js("return state.loot.creds.length")
    # the active credential is chosen by the `active` flag, not by index
    setcred = ("state.loot.creds.forEach(c=>c.active=false);"
               "state.loot.creds[%d].active=true;save();renderAll()")
    js(setcred % (n - 2)); wait(700)
    s1 = js("""return sub("nxc smb $IP -u user -p 'password' -d domain.local")""")
    js(setcred % (n - 1)); wait(700)
    s2 = js("""return sub("nxc smb $IP -u user -p 'password' -d domain.local")""")
    check('switching credential changes rendered commands', s1 != s2, f'{s1[:46]} | {s2[:46]}')
    check('password credential renders -p', "-p 'Demo_Password_1'" in s1, s1[:70])
    check('NTLM credential converts -p to -H', '-H ' in s2 and '-p ' not in s2, s2[:70])

    # explicit credential validation, recorded not inferred
    js("""document.querySelector('.page-btn[data-page="findings"]').click()"""); wait(1300)
    cells = cnt('.cv-btn')
    check('credential validation matrix renders', cells > 0, f'{cells} cells')
    js("document.querySelector('.cv-btn').click()"); wait(900)
    rec = js("return Object.keys(state.credVal||{}).length")
    check('validation is recorded explicitly in state.credVal', rec > 0, rec)
    check('validation survives independent of task status',
          js("""return JSON.stringify(state.credVal).indexOf('valid')>0"""))
    d.save_screenshot(f'{SHOTS}/p2-02-findings.png')

    # ── progression blocks ─────────────────────────────────────────────────
    txt = js("return document.getElementById('findings-body').innerText").upper()
    for label in ['WHERE YOU ARE', 'PROGRESS PER HOST', 'NEXT RELEVANT TASK',
                  'DOMAIN-WIDE TASKS', 'OUTSTANDING']:
        check(f'dashboard reports "{label.lower()}"', label in txt)
    js("document.querySelectorAll('.ledger-scope-btn')[1].click()"); wait(1200)
    check('ledger can cover the whole curriculum',
          'FULL CHECK LEDGER' in js("return document.getElementById('findings-body').innerText").upper())
    js("document.querySelectorAll('.ledger-scope-btn')[0].click()"); wait(900)

    # ── negative findings and conditional tasks ────────────────────────────
    js("setPage('checklist');setPhase('All')"); wait(1500)
    check('conditional tasks are badged, not mandatory', cnt('.badge-cond') > 0, cnt('.badge-cond'))
    check('domain-wide tasks are badged', cnt('.badge-scope') > 0, cnt('.badge-scope'))
    check('reference material is badged', cnt('.badge-ref') > 0, cnt('.badge-ref'))
    nodone = js("""return window.__CURRICULUM__.filter(i=>i.kind==='check'&&i.objective)
        .filter(i=>!(i.decision||[]).some(x=>x.set==='done_none')).length""")
    check('most checks offer a "no findings" outcome',
          nodone < cov['check'] * 0.35, f'{nodone} of {cov["check"]} lack done_none')

    # ── exam / reference mode ──────────────────────────────────────────────
    js("document.getElementById('mode-toggle').click()"); wait(1300)
    vis = js("""return [...document.querySelectorAll('.alt-section')]
                 .filter(n=>n.offsetParent!==null).length""")
    check('exam mode hides alternatives across the whole curriculum', vis == 0, vis)
    check('decisions remain visible in exam mode', cnt('.decision-btn') > 0)
    d.save_screenshot(f'{SHOTS}/p2-03-exam-mode.png')
    js("document.getElementById('mode-toggle').click()"); wait(1100)
    check('reference mode restores alternatives',
          js("""return [...document.querySelectorAll('.alt-section')]
                 .filter(n=>n.offsetParent!==null).length""") > 0)

    # ── persistence across reload ──────────────────────────────────────────
    js("""const w=state.workspaces.find(x=>x.name==='__v4test__B');
          state.active=state.workspaces.indexOf(w);
          putChk(w,'v3-ad-identify',{...chk(w,'v3-ad-identify'),status:'done_none',
            note:'phase2 persistence probe'});save()""")
    wait(2000)
    d.refresh(); wait(3000)
    js("""state.active=state.workspaces.findIndex(x=>x.name==='__v4test__B');
          fields();renderAll()"""); wait(1000)
    check('status persists across reload',
          js("return chk(current(),'v3-ad-identify').status") == 'done_none')
    check('evidence persists across reload',
          'phase2 persistence probe' in (js("return chk(current(),'v3-ad-identify').note") or ''))
    check('domain-wide progress persists across reload',
          js(f"return chk(current(),{domId!r}).status") == 'done_find')
    check('recorded services persist across reload',
          js("return (current().ports||[]).filter(p=>p.open).length") >= 2)

    # ── legacy (pre-V4) state migration ────────────────────────────────────
    legacy = js(f"""return (()=>{{
        const s={{version:2,active:0,
          workspaces:[{{...fresh('__v4test__legacy'),target:'10.0.0.90',
            checks:{{{json.dumps(domId)}:{{status:'done',note:'legacy note',flagged:false}}}}}}],
          loot:{{creds:[],flags:[]}}}};
        return valid(s);}})()""")
    check('a pre-V4 state object still validates', legacy is True, legacy)
    js(f"""const saveState=JSON.parse(JSON.stringify(state));
        window.__restore=saveState;
        state={{version:2,active:0,
          workspaces:[{{...fresh('__v4test__legacy'),target:'10.0.0.90',
            checks:{{{json.dumps(domId)}:{{status:'done',note:'legacy note',flagged:false}}}}}}],
          loot:{{creds:[],flags:[]}}}};
        indexTaskScope();migrateDomainChecks();""")
    wait(700)
    check('legacy per-workspace progress is promoted to domain scope',
          js(f"return (state.domainChecks||{{}})[{domId!r}] &&"
             f" state.domainChecks[{domId!r}].status==='done'"))
    check('legacy evidence survives migration',
          js(f"return ((state.domainChecks||{{}})[{domId!r}]||{{}}).note") == 'legacy note')
    check('legacy per-workspace copy is left intact, not deleted',
          js(f"return !!state.workspaces[0].checks[{domId!r}]"))
    js("state=window.__restore;delete window.__restore;indexTaskScope();save();fields();renderAll()")
    wait(1000)

    # ── backup and restore ─────────────────────────────────────────────────
    check('export button exists', js("return !!document.getElementById('export')"))
    check('import button exists', js("return !!document.getElementById('import')"))
    snap = js("return JSON.stringify(state)")
    check('exported payload carries V4 keys',
          'domainChecks' in snap and 'credVal' in snap)
    check('exported payload round-trips through valid()',
          js("return valid(JSON.parse(JSON.stringify(state)))") is True)
    # simulate a restore of that payload
    js("""const p=JSON.parse(window.__snap);state=p;indexTaskScope();
          migrateDomainChecks();save();fields();renderAll();""".replace(
        'window.__snap', json.dumps(snap)))
    wait(1200)
    check('restore rebuilds scope index and renders',
          js(f"return chk(current(),{domId!r}).status") == 'done_find')

    # ── no regressions ─────────────────────────────────────────────────────
    for nm in ['checklist', 'findings', 'summary', 'workbook', 'loot']:
        js(f"""document.querySelector('.page-btn[data-page="{nm}"]').click()"""); wait(600)
        check(f'page "{nm}" opens', js(f"return !document.getElementById('page-{nm}').hidden"))
    js("setPhase('All');setPage('checklist')"); wait(3000)
    check('all tasks render in All view', cnt('.task-card') == js("return data.length"),
          f"{cnt('.task-card')} of {js('return data.length')}")
    check('AD workflow map still renders',
          (js("setPhase('AD Set: Assume-Breach Workflow');setPage('checklist')"),
           wait(1200), cnt('.wf-step'))[2] == 13)

    logs = [l['message'] for l in d.get_log('browser') if l['level'] == 'SEVERE']
    real = [l for l in logs if not any(x in l for x in
            ('favicon', 'fonts.g', 'ERR_CERT', 'ERR_NAME'))]
    check('no JavaScript errors in console', not real, real[:3])

finally:
    # always remove the test workspaces and credentials
    try:
        js("""state.workspaces=state.workspaces.filter(w=>w.name.indexOf('__v4test__')!==0);
              if(!state.workspaces.length)state.workspaces=[fresh('Practice lab')];
              state.loot.creds=(state.loot.creds||[]).filter(c=>
                 c.user!=='svc_demo'&&c.user!=='demo_admin');
              Object.keys(state.credVal||{}).forEach(k=>{
                 if(k.indexOf('svc_demo')===0||k.indexOf('demo_admin')===0)delete state.credVal[k]});
              state.active=0;save();""")
        time.sleep(2)
        print('  [cleanup] test workspaces and credentials removed')
    except Exception as e:
        print('  [cleanup] FAILED:', e)
    d.quit()

print()
p = sum(1 for _, ok, _ in results if ok)
print(f'{p}/{len(results)} checks passed')
if p != len(results):
    print('\nFAILURES:')
    for n, ok, det in results:
        if not ok:
            print(f'  - {n}: {det}')
sys.exit(0 if p == len(results) else 1)
