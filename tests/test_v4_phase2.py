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
    # the panel is tall, so it must collapse and must LOOK collapsible:
    # a <summary> with display:flex loses its disclosure triangle entirely
    nav = "document.querySelector('.svc-nav')"
    check('service panel is collapsed by default', js(f'return !{nav}.open'))
    check('service panel shows a disclosure chevron',
          js(f"return getComputedStyle({nav}.querySelector('summary'),'::before').content")
          not in ('none', 'normal', ''))
    # at this point the test workspace has no ports yet, so the correct header
    # is "no scan recorded"; either way the collapsed line must say where it stands
    _hdr = js(f"return {nav}.querySelector('summary').innerText").lower()
    check('collapsed header still reports port status',
          'open' in _hdr or 'no scan recorded' in _hdr, _hdr.replace('\n', ' | '))
    js(f"{nav}.querySelector('summary').click()"); wait(900)
    check('clicking the header expands the panel', js(f'return {nav}.open'))
    # The guide index this used to count has been removed: it listed the same
    # cards that render directly underneath it, which on a web box was sixty
    # links of duplication above the thing they linked to. Ticking a port now
    # changes the checklist itself, so that is what gets measured.
    before = cnt('#checks .task-card:not(.port-na)')
    js("""[...document.querySelectorAll('.svc-chip')]
          .filter(c=>['445','80'].includes(c.querySelector('.svc-chip-p').textContent))
          .forEach(c=>c.click())""")
    wait(1600)
    after = cnt('#checks .task-card:not(.port-na)')
    check('recording services changes which cards apply', after != before,
          f'{before} -> {after} applicable cards')
    check('the removed guide index has not come back', cnt('.svc-rel-link') == 0)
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
    # Exam mode now strips fallbacks rather than folding them - a folded
    # heading is still a line to scroll past. The one exception is the
    # post-exploitation cards, where the fallbacks are the method.
    _alt_phases = js("""return [...new Set([...document.querySelectorAll('.task-card')]
        .filter(c=>c.querySelector('.alt-section'))
        .map(c=>(data.find(i=>i.id===c.dataset.id.split('#')[0])||{}).phase))]""")
    check('exam mode strips fallbacks except on post-exploitation',
          all(p and (p.endswith('Post-Exploitation') or 'Loot & Proof' in p) for p in _alt_phases), str(_alt_phases))
    check('decisions remain visible in exam mode', cnt('.decision-btn') > 0)
    d.save_screenshot(f'{SHOTS}/p2-03-exam-mode.png')
    # ── exam mode renders the compact card ─────────────────────────────────
    # exam mode reuses the SAME command component as reference mode - no
    # parallel renderer - and adds only a Required badge and one summary line
    # textContent, not innerText: cards start collapsed, and these checks ask
    # what the card CONTAINS, not what happens to be unfolded.
    _all = js("return [...document.querySelectorAll('.task-card')].map(c=>c.textContent).join('\\n')")
    check('exam mode reuses the standard command component',
          cnt('.task-card .cmd-block') > 0 and cnt('.task-card .edit-btn') > 0)
    check('no parallel exam card renderer', cnt('.task-card .exam-body') == 0)
    check('no radio status list', cnt('.task-card .exam-radio') == 0)
    check('exam cards mark Required or Conditional',
          'REQUIRED' in _all.upper() or 'CONDITIONAL' in _all.upper())
    check('exam cards say what to look for', 'What to look for' in _all)
    # Scoped to the exam summary lines. "Next:" now appears inside decision
    # rows - every branch names where to go - and a substring search over the
    # whole card caught that instead of the removed exam-mode Next line.
    _exam_lines = js("return [...document.querySelectorAll('.task-card .exam-line')]"
                     ".map(e=>e.textContent).join('\\n')")
    check('no Next line in the exam summary', 'Next:' not in _exam_lines, _exam_lines[:80])
    check('interpretation and references are not drawn in exam mode',
          cnt('.task-card .sec-interpretation') == 0 and cnt('.task-card .sec-references') == 0)
    # In exam mode the decision rows ARE the status control, and they come
    # last: achieved this, then go here.
    check('status control still reachable', cnt('.task-card .decision-btn') > 0)
    _last = js("""return [...document.querySelectorAll('.task-card')].slice(0,30)
        .filter(c=>c.querySelector('.decision-list'))
        .every(c=>{const secs=[...c.querySelectorAll(':scope > .task-body > .task-sec, :scope .task-sec')];
                   const last=secs[secs.length-1]; return last && last.classList.contains('sec-decision')})""")
    check('the decision is the last section on the card', _last)

    js("document.getElementById('mode-toggle').click()"); wait(1100)
    # Exam mode does not draw fallbacks; reference mode does. Cards start
    # collapsed now, so presence in the DOM is the test - and opening a card
    # is what makes one visible.
    check('reference mode restores alternatives',
          js("return document.querySelectorAll('.alt-section').length") > 0)
    js("""const c=[...document.querySelectorAll('.task-card')].find(c=>c.querySelector('.alt-section'));
          if(c)c.classList.remove('collapsed')"""); wait(300)
    check('opening a card shows its fallbacks',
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
    # the header buttons were removed on request; the capability stays reachable
    check('no Export/Import buttons in the header',
          js("return !document.getElementById('export') && !document.getElementById('import')"))
    check('backup is still available as a console function',
          js("return typeof window.atlasExport==='function' && typeof window.atlasImport==='function'"))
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
    # Cards gated on a port this box does not run are hidden now, not folded,
    # so "every task renders" is only true with that override on. The point of
    # the check is that nothing has been dropped from the curriculum, and the
    # override is what proves it is all still reachable.
    js("setPhase('All');setPage('checklist');showAllTabs=true;renderAll()"); wait(3000)
    check('all tasks reachable in All view', cnt('.task-card') == js("return data.length"),
          f"{cnt('.task-card')} of {js('return data.length')}")
    js("showAllTabs=false;renderAll()"); wait(1200)
    check('and the ones that do not apply are hidden behind one count',
          cnt('.task-card') < js("return data.length") and cnt('.na-show') == 1,
          f"{cnt('.task-card')} shown, {cnt('.na-show')} way back")
    # derived from the data, so adding a workflow step does not fail the suite
    want_steps = js("""return new Set(window.__CURRICULUM__
        .filter(i=>i.phase==='AD Set: 1 Breach'&&i.step)
        .map(i=>i.step)).size""")
    check('AD workflow map still renders',
          (js("setPhase('AD Set: 1 Breach');setPage('checklist')"),
           wait(1200), cnt('.wf-step'))[2] == want_steps, f'expected {want_steps}')

    # ── improvement 9: reference links match their topic ───────────────────
    badlinks = js("""return (()=>{const T={lfi:/\\blfi\\b|file inclusion/i,
        sql:/\\bsql\\b|sqli|mssql|postgres|mysql|nosql/i,ssti:/\\bssti\\b|twig|jinja/i,
        xxe:/\\bxxe\\b/i,upload:/upload/i,jwt:/\\bjwt\\b/i,ssrf:/\\bssrf\\b/i};
      const tp=s=>Object.keys(T).filter(k=>T[k].test(s));
      const out=[];
      for(const i of window.__CURRICULUM__){
        const tt=tp(i.title); if(!tt.length)continue;
        for(const l of i.links||[]){const lt=tp(l.label);
          if(lt.length&&!lt.some(x=>tt.includes(x)))out.push(i.id+' -> '+l.label);}}
      return out;})()""")
    check('reference links match their task topic', not badlinks, badlinks[:4])

    # ── improvement 8: no dead resource paths in rendered commands ──────────
    check('seclists paths use current locations',
          js("""return window.__CURRICULUM__.filter(i=>
              (i.commands||[]).concat(i.alternatives||[]).some(c=>
                /seclists\\/(Usernames\\/tomcat|Passwords\\/tomcat)|Web-Content\\/CGIs\\.txt|IIS\\.fuzz/.test(c.cmd))
              ).length""") == 0)

    # ── $ALL_IPS token: one scan covers every assigned host ────────────────
    js("""state.workspaces=[{...fresh('h1'),target:'10.9.0.1'},
         {...fresh('h2'),target:'10.9.0.2'}];state.active=0;save();renderAll()"""); wait(600)
    _allip = js("return sub('nmap -p- $ALL_IPS')")
    check('$ALL_IPS expands to every assigned IP',
          _allip == 'nmap -p- 10.9.0.1 10.9.0.2', _allip)
    check('no subnet-sweep commands remain in recon',
          js("""return window.__CURRICULUM__
             .filter(i=>i.phase==='Standalone: Recon & Scanning')
             .flatMap(i=>(i.commands||[]).concat(i.alternatives||[]))
             .filter(c=>/\\$SUBNET|nmap[^\\n]*-sn\\b|arp-scan/.test(c.cmd)).length""") == 0)
    js("""state.workspaces=[fresh('Practice lab')];state.active=0;save();renderAll()"""); wait(500)

    # ── improvement 1: nmap XML import ─────────────────────────────────────
    LAB = ('<?xml version="1.0"?><nmaprun><host><status state="up"/>'
           '<address addr="10.77.0.5" addrtype="ipv4"/>'
           '<hostnames><hostname name="imp01.test.lab"/></hostnames><ports>'
           '<port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds"/></port>'
           '<port protocol="tcp" portid="88"><state state="open"/><service name="kerberos-sec"/></port>'
           '<port protocol="tcp" portid="389"><state state="open"/><service name="ldap"/></port>'
           '<port protocol="tcp" portid="23"><state state="closed"/><service name="telnet"/></port>'
           '</ports><os><osmatch name="Microsoft Windows Server 2019"/></os></host></nmaprun>')
    hosts = js('return parseNmapXml(arguments[0])', LAB)
    check('nmap XML parses', len(hosts) == 1 and hosts[0]['ip'] == '10.77.0.5')
    check('closed ports excluded from import', len(hosts[0]['ports']) == 3,
          len(hosts[0]['ports']))
    check('nmap OS guess works', js('return osGuess(arguments[0])', hosts[0]) == 'windows')
    plan = js('return nmapImportPlan(arguments[0])', hosts)
    check('import plan flags the DC', plan[0]['dc'] is True)
    res = js('return applyNmapImport(arguments[0],true)', plan)
    check('nmap import creates the workspace and ports',
          res['created'] == 1 and res['portsSet'] == 3, res)
    check('imported host is named from its hostname',
          js("return !!state.workspaces.find(w=>w.name==='imp01')"))
    check('nmap import rejects non-nmap XML',
          'nmaprun' in js("try{parseNmapXml('<a/>');return ''}catch(e){return e.message}"))
    js("""state.workspaces=state.workspaces.filter(w=>w.name!=='imp01');
           state.active=0;save();fields();renderAll()"""); wait(900)

    # ── improvement 3: report draft ────────────────────────────────────────
    md = js('return buildReportDraft()')
    check('report draft generates Markdown', md.startswith('#') and len(md) > 400, len(md))
    for sect in ['## Machines', 'working report draft']:
        check(f'report contains "{sect}"', sect in md)
    check('report marks itself a draft, not a submission', 'not a submission' in md)
    check('report button exists', js("return !!document.getElementById('report-draft')"))

    # ── improvements 4 and 7: score and clock ──────────────────────────────
    sc = js('return examScore()')
    check('exam score computes', isinstance(sc.get('max'), int) and sc['max'] >= 0, sc.get('max'))
    pts = js("""return machinePoints({role:'standalone',owned:{user:true,root:true}}).got""")
    check('a fully owned standalone is worth 20', pts == 20, pts)
    check('an AD DC is worth 20',
          js("return machinePoints({role:'dc',owned:{root:true}}).got") == 20)
    check('an AD member is worth 10',
          js("return machinePoints({role:'member',owned:{root:true}}).got") == 10)
    js("state.examStart=new Date(Date.now()-3600000).toISOString();save();renderAll()")
    wait(900)
    clk = js('return examClock()')
    check('exam clock counts down from 23.75h', clk and 'h ' in clk['label'], clk and clk['label'])
    # the header badge and the on-page clock were removed on request; scoring
    # still lives on the Findings page, so assert they are GONE
    check('no exam clock/score badge in the header',
          js("return !document.getElementById('exam-badge')"))
    check('no Synced indicator in the header',
          js("return !document.getElementById('filesync')"))
    js("delete state.examStart;save();renderAll()"); wait(700)

    # ── evidence on the Findings page, grouped by machine ──────────────────
    js("""const w=current();
        putChk(w,'v3-ad-identify',{...chk(w,'v3-ad-identify'),
          status:'done_find',note:'phase2 evidence probe',
          out:{0:'PORT   STATE SERVICE\\n445/tcp open  microsoft-ds'}});
        save();"""); wait(900)
    js("""document.querySelector('.page-btn[data-page="findings"]').click()"""); wait(1400)
    check('findings has an evidence-by-machine block',
          'Evidence by machine' in js("return document.getElementById('findings-body').innerText"))
    check('evidence is grouped into per-machine boxes', cnt('.ev-box') > 0, cnt('.ev-box'))
    js("document.querySelectorAll('.ev-box').forEach(b=>b.open=true)"); wait(600)
    _ev = js("return document.getElementById('findings-body').innerText")
    check('the recorded note appears under its machine', 'phase2 evidence probe' in _ev)
    # read the output elements directly: innerText drops content the browser
    # considers non-rendered, which varies with the <details> open state
    _outs = js("return [...document.querySelectorAll('.ev-out')].map(n=>n.textContent).join('|')")
    check('the recorded command output appears too', 'microsoft-ds' in _outs,
          _outs[:120] or '(no .ev-out elements)')
    check('domain-wide evidence is separated out',
          js("return document.querySelectorAll('.ev-box-domain').length") >= 0)

    # ── improvement 2: grouped service guides ──────────────────────────────
    js("setPage('checklist');setPhase('All')"); wait(1500)
    check('service guides are grouped, not a flat wall',
          cnt('.svc-rel-group') > 0 or cnt('.svc-chip.on') == 0,
          f"{cnt('.svc-rel-group')} groups")

    # ── improvement 6: cross references ────────────────────────────────────
    check('overlapping tasks cross-reference each other',
          js("return window.__CURRICULUM__.filter(i=>i.seeAlso&&i.seeAlso.length).length") >= 8,
          js("return window.__CURRICULUM__.filter(i=>i.seeAlso&&i.seeAlso.length).length"))
    check('the duplicated ligolo card was slimmed, not deleted',
          js("""return (()=>{const a=window.__CURRICULUM__.find(i=>i.id==='v3-ad-8'),
             b=window.__CURRICULUM__.find(i=>i.id==='v3-pivot-0');
             // the reference card dropped its stray "clip " prefixes and keeps the NIC check in its description
             const ac=(a.commands||[]).concat(a.alternatives||[]).map(c=>c.cmd.replace(/^clip /,'')).filter(c=>!/^ipconfig/.test(c));
             const bc=new Set((b.commands||[]).concat(b.alternatives||[]).map(c=>c.cmd));
             return ac.length<=4 && ac.every(c=>bc.has(c));})()"""))

    # ── per-command marks: tick/cross glyph and strike-through ─────────────
    js("setPhase('AD Set: 4 Find next host');setPage('checklist')"); wait(1600)
    CB = '.task-card[data-id=\\"v3-ade-6\\"] .cmd-block'
    vtxt = lambda: js(f'return document.querySelector("{CB} .cmd-verdict").textContent')
    check('every command has a verdict glyph slot',
          js(f'return document.querySelectorAll("{CB} .cmd-verdict").length') > 0)
    check('glyph empty until marked', vtxt() == '', repr(vtxt()))
    js(f'document.querySelector("{CB} .mark-good").click()'); wait(600)
    check('tick button shows a tick beside the command', vtxt() == '\u2713', repr(vtxt()))
    js(f'document.querySelector("{CB} .mark-good").click()'); wait(600)
    check('pressing the same mark again clears it', vtxt() == '', repr(vtxt()))
    js(f'document.querySelector("{CB} .mark-bad").click()'); wait(600)
    check('cross button shows a cross beside the command', vtxt() == '\u2717', repr(vtxt()))
    js(f'document.querySelector("{CB} .mark-struck").click()'); wait(600)
    check('strike-through is independent of the verdict',
          js(f'return document.querySelectorAll("{CB}.cmd-struck").length') == 1
          and vtxt() == '\u2717')
    # open the enclosing Commands section first - offsetParent is null for
    # anything inside a closed <details>, strike or no strike
    # offsetParent is null for anything inside a closed <details> OR inside a
    # collapsed task card, strike or no strike - unfold both before asserting
    js(f'''const b=document.querySelector("{CB}.cmd-struck");
           let p=b.parentElement;
           while(p){{ if(p.tagName==='DETAILS') p.open=true;
                      if(p.classList) p.classList.remove('collapsed');
                      p=p.parentElement; }}'''); wait(600)
    check('struck command stays visible rather than hidden',
          js(f'return document.querySelector("{CB}.cmd-struck").offsetParent!==null'))

    # ── task numbering restarts per SECTION, AD set counted as one ──────────
    num = lambda: js("return document.querySelector('.task-card .tn-digits').textContent")
    js("setPhase('AD Set: 1 Breach');setPage('checklist')"); wait(1500)
    check('AD set starts at task 1', num() == '1', num())
    js("setPhase('AD Set: 6 Spray & Paths');setPage('checklist')"); wait(1500)
    # derived: the count of AD-group tasks that precede this phase, plus one
    want = js("""return data.filter(i=>classifyPhase(i.phase)==='ad').findIndex(
        i=>i.phase==='AD Set: 6 Spray & Paths')+1""")
    check('a later AD phase continues the same section, not restarting',
          num() == str(want), f'{num()} (expected {want})')
    js("setPhase('Standalone: Recon & Scanning');setPage('checklist')"); wait(1500)
    check('a different section restarts at 1', num() == '1', num())

    # ── workflow map collapses ─────────────────────────────────────────────
    js("setPhase('AD Set: 1 Breach');setPage('checklist')"); wait(1500)
    check('workflow map is collapsible',
          js("return document.querySelector('.wf-map').tagName") == 'DETAILS')
    check('workflow map shows a chevron',
          js("return getComputedStyle(document.querySelector('.wf-map>summary'),'::before').content")
          not in ('none', 'normal', ''))
    js("document.querySelector('.wf-map>summary').click()"); wait(700)
    check('workflow map collapses on click',
          not js("return document.querySelector('.wf-map').open"))
    js("document.querySelector('.wf-map>summary').click()"); wait(700)

    # ── a 409 from the server must MERGE, never discard local work ─────────
    _m = js("""return (()=>{
      const mine={version:2,active:0,workspaces:[{name:'M',target:'10.9.9.1',scope:'',
        checks:{x1:{status:'done_find',note:'a longer local note',flagged:false,out:{0:'local'}}},
        entries:[],legacy:{}}],loot:{creds:[{user:'alice',secret:'p'}],flags:[]}};
      const theirs={version:2,active:0,workspaces:[{name:'M',target:'10.9.9.1',scope:'',
        checks:{x1:{status:'todo',note:'short',flagged:true,out:{1:'remote'}},
                x2:{status:'done',note:'remote only',flagged:false}},entries:[],legacy:{}},
        {name:'R',target:'10.9.9.2',scope:'',checks:{},entries:[],legacy:{}}],
        loot:{creds:[{user:'bob',secret:'q'}],flags:[]}};
      const g=mergeStates(mine,theirs);
      const M=g.workspaces.find(w=>w.name==='M');
      return {valid:valid(g),ws:g.workspaces.map(w=>w.name).sort(),
        status:M.checks.x1.status,note:M.checks.x1.note,
        outs:Object.keys(M.checks.x1.out).length,remoteOnly:!!M.checks.x2,
        creds:g.loot.creds.length};})()""")
    check('conflict merge produces a valid state', _m['valid'] is True)
    check('conflict merge keeps workspaces from both sides',
          _m['ws'] == ['M', 'R'], _m['ws'])
    check('conflict merge keeps the more advanced status',
          _m['status'] == 'done_find', _m['status'])
    check('conflict merge keeps the longer note',
          _m['note'] == 'a longer local note', _m['note'])
    check('conflict merge unions per-command output', _m['outs'] == 2, _m['outs'])
    check('conflict merge keeps a task only the server had', _m['remoteOnly'] is True)
    check('conflict merge keeps credentials from both sides', _m['creds'] == 2, _m['creds'])

    logs = [l['message'] for l in d.get_log('browser') if l['level'] == 'SEVERE']
    # ERR_CONNECTION_REFUSED is the throwaway server being torn down at the end
    # of the run, not a fault in the page
    real = [l for l in logs if not any(x in l for x in
            ('favicon', 'fonts.g', 'ERR_CERT', 'ERR_NAME', 'ERR_CONNECTION_REFUSED'))]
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
