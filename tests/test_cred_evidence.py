#!/usr/bin/env python3
"""The Credential evidence panel on Credential Trail, 5 Find next host,
6 Spray & Paths and 8 Move to next host: one table per credential that keeps
reachable / login accepted / access reported / host proof as separate facts, reads
every way Loot records a login, and edits the source in one place."""
from pw import atlas, Checks

check = Checks()
TABS = ['Reference: Credential Trail', 'AD Set: 5 Find next host', 'AD Set: 6 Spray & Paths', 'AD Set: 8 Move to next host']
SPRAY = TABS[2]
# invented records only
CREDS = [
    {'user': 'eric.wallows', 'secret': 'Synthetic-Pass1', 'kind': 'password', 'scope': 'domain', 'machine': 'MS01', 'active': True,
     'probes': [{'host': '10.0.0.11', 'hostname': 'MS01', 'proto': 'winrm', 'result': 'login'},
                {'host': '10.0.0.11', 'hostname': 'MS01', 'proto': 'smb', 'result': 'login'},
                {'host': '10.0.0.12', 'hostname': 'MS02', 'proto': 'smb', 'result': 'fail'}]},
    {'user': 'sql_svc', 'secret': 'Synthetic-Pass2', 'kind': 'password', 'scope': 'domain', 'machine': 'MS01', 'origin': 'svc-account',
     'probes': [{'host': '10.0.0.12', 'hostname': 'MS02', 'proto': 'mssql', 'result': 'admin'}]},
    {'user': 'Administrator', 'secret': '31d6cfe0d16ae931b73c59d7e0c089c0', 'kind': 'ntlm', 'scope': 'local', 'machine': 'MS01'},
    {'user': 'old.record', 'secret': 'Synthetic-Pass3', 'kind': 'password', 'scope': 'domain', 'machine': 'MS02',
     'evidenceOrigin': 'File or share', 'works': 'MS02', 'via': 'WinRM 5985'},
]
SETUP = """state={version:2,active:0,workspaces:[
  {...fresh('MS01'),role:'member',target:'10.0.0.11',domain:'lab.local',attacker:'10.0.0.1',
     ports:[{port:'445',open:true},{port:'5985',open:true}],owned:{user:true,root:false}},
  {...fresh('MS02'),role:'member',target:'10.0.0.12',domain:'lab.local',attacker:'10.0.0.1'},
  {...fresh('DC01'),role:'dc',target:'10.0.0.10',domain:'lab.local',attacker:'10.0.0.1'}],
  loot:{creds:arguments[0][0],flags:[]},domainChecks:{},credVal:{}};
  indexTaskScope();save();fields();setPhase(arguments[0][1]);setPage('checklist');renderAll()"""
ROWS = """return [...document.querySelectorAll('#phase-banner .cred-ev-row')].map(r=>
  [r.dataset.host,...[...r.querySelectorAll('td')].slice(1).map(td=>td.textContent)])"""
PICK = """state.loot.creds.forEach((c,i)=>c.active=(i===arguments[0]));save();fields();renderAll()"""


def rows(js):
    return {r[0]: r[1:] for r in js(ROWS)}


with atlas(960, 900, settle=700) as (page, js, qsa, texts, attrs, errors):
    # ── the panel is on all four tabs, and only one of them edits ──
    seen = {}
    for ph in TABS:
        js(SETUP, [CREDS, ph])
        page.wait_for_timeout(500)
        seen[ph] = (len(qsa('#phase-banner .cred-ev')), len(qsa('#phase-banner .cred-ev-origin')),
                    js("return ['.cred-ev-acct','.cred-ev-kind','.cred-ev-source'].map(s=>document.querySelector('#phase-banner '+s)?.textContent).concat(document.querySelector('#phase-banner .cred-ev-scope')?.value)"))
    check('the panel is on all four tabs', all(v[0] == 1 for v in seen.values()), str({k: v[0] for k, v in seen.items()}))
    check('only Spray & Paths edits the source', [seen[p][1] for p in TABS] == [0, 0, 1, 0], str([seen[p][1] for p in TABS]))
    check('the account line names user, scope, type and where it was found',
          all(v[2][0] == 'eric.wallows' and 'password' in v[2][1].lower() and v[2][2:] == ['Found on MS01', 'domain'] for v in seen.values()), str(seen[SPRAY][2]))

    # ── four separate facts per host ──
    js(SETUP, [CREDS, SPRAY])
    page.wait_for_timeout(500)
    # the table sits in a closed fold, so read textContent: innerText is empty there
    heads = js("return [...document.querySelectorAll('#phase-banner .cred-ev-table th')].map(e=>e.textContent)")
    check('columns run in the order the facts are proved',
          [h.lower() for h in heads] == ['host', 'reachable', 'login accepted', 'access reported', 'host proof'], str(heads))
    r = rows(js)
    check('DC first, then the members', list(r) == ['DC01', 'MS01', 'MS02'], str(list(r)))
    check('MS01: reachable, login accepted on two services, no elevated access reported, user proof',
          r['MS01'] == ['2 open ports', 'smb, winrm', 'not recorded', 'user proof'], str(r['MS01']))
    check('a login accepted never fills the access column as a yes',
          not r['MS01'][2].startswith(('smb', 'winrm')))
    check('MS02: the host answered and refused the login - rejected is not "not recorded"',
          r['MS02'] == ['service answered', 'rejected: smb', 'not recorded', 'not recorded'], str(r['MS02']))
    check('DC01: nothing recorded, in every column', r['DC01'] == ['not recorded'] * 4, str(r['DC01']))
    check('the current host row is marked', attrs('#phase-banner .cred-ev-row.is-current', 'data-host') == ['MS01'])

    # ── missing evidence is spelled out ──
    js("state.active=2;save();fields();renderAll()")
    page.wait_for_timeout(450)
    FOCUS = "return [...document.querySelectorAll('#phase-banner .cred-ev-focus > *')].map(e=>e.textContent)"
    none = js(FOCUS)
    check('selected host with no result says so, naming the host',
          none and none[0].startswith('DC01') and none[1:] == [f'{x}not recorded' for x in ('Reachable', 'Login', 'Access', 'Host proof')], str(none))
    js("state.active=0;save();fields();renderAll()")
    page.wait_for_timeout(400)
    check('...and a host with a result shows it', 'Loginsmb, winrm' in js(FOCUS), str(js(FOCUS)))

    # ── switching the credential updates the panel ──
    js(PICK, 1)
    page.wait_for_timeout(450)
    r = rows(js)
    check('sql_svc: admin reported on MSSQL also counts as a login accepted there',
          'sql_svc' in texts('#phase-banner .cred-ev-acct')[0] and r['MS02'][1:3] == ['mssql', 'MSSQL admin'], str(r['MS02']))
    check('sql_svc: an admin report is not a session', r['MS02'][3] == 'not recorded' and r['MS01'][1] == 'not recorded', str(r))
    check('sql_svc shows its own recorded source', js("return document.querySelector('#phase-banner .cred-ev-origin').value") == 'svc-account')

    # ── a hash: the type already in Loot implies the source, nothing to re-enter ──
    js(PICK, 2)
    page.wait_for_timeout(450)
    sel = js("const s=document.querySelector('#phase-banner .cred-ev-origin');return [s.value,s.selectedOptions[0].textContent]")
    check('an NT hash shows its source from its type', sel == ['nt-hash', 'NT hash (SAM / LSASS dump) (from its type)'], str(sel))
    check('...without writing a field on the record', js("return state.loot.creds[2].origin===undefined"))
    check('a credential with no result at all counts none recorded and offers Loot',
          '0 of 3 credential results recorded' in js("return document.querySelector('#phase-banner .cred-ev-more summary').textContent")
          and 'Open Loot' in js("return document.querySelector('#phase-banner .cred-ev').textContent"))

    # ── records from older builds are read, not lost ──
    js(PICK, 3)
    page.wait_for_timeout(450)
    r = rows(js)
    check('a Loot "Works on / Via" record shows as a login accepted', r['MS02'][1] == 'yes (WinRM 5985)', str(r['MS02']))
    check('an earlier free-text source maps to its entry',
          js("return document.querySelector('#phase-banner .cred-ev-origin').value") == 'found-pw')
    check('...and the old field is kept until the source is edited',
          js("return state.loot.creds[3].evidenceOrigin") == 'File or share')
    js("state.credVal={};const c=state.loot.creds[3];credVal()[credKey(c)]={DC01:{s:'valid',t:''}};save();renderAll()")
    page.wait_for_timeout(400)
    check('a validity-grid "valid" shows as a login accepted too', rows(js)['DC01'][1] == 'yes', str(rows(js)['DC01']))

    # ── editing one source leaves every other record alone ──
    before = js("return JSON.stringify(state.loot.creds.filter((c,i)=>i!==3))")
    js("""const s=document.querySelector('#phase-banner .cred-ev-origin');s.value='gpp-laps';s.dispatchEvent(new Event('change',{bubbles:true}))""")
    page.wait_for_timeout(450)
    after = js("return [state.loot.creds[3].origin,state.loot.creds[3].evidenceOrigin===undefined,state.loot.creds[3].works,state.loot.creds[3].via]")
    check('the edit lands on the selected credential and retires the old field', after == ['gpp-laps', True, 'MS02', 'WinRM 5985'], str(after))
    check('no other credential changed', js("return JSON.stringify(state.loot.creds.filter((c,i)=>i!==3))") == before)
    js(PICK, 0)
    page.wait_for_timeout(450)
    check('the first credential still has no source recorded',
          js("return document.querySelector('#phase-banner .cred-ev-origin').value") == '' and js("return state.loot.creds[0].origin===undefined"))

    # ── read-only tabs: say what is missing and where to set it ──
    js("setPhase(arguments[0]);renderAll()", TABS[1])
    page.wait_for_timeout(450)
    check('Find next host shows "not recorded" and a jump to set it',
          'not recorded' in page.locator('#phase-banner .pb-origin-row').text_content()
          and any('Set it on Spray & Paths' in t for t in texts('#phase-banner .pb-origin-row .pb-link')))
    js("[...document.querySelectorAll('#phase-banner .pb-origin-row .pb-link')].find(b=>b.textContent.includes('Set it on')).click()")
    page.wait_for_timeout(500)
    check('the jump lands on Spray & Paths with the editor', js("return phase") == SPRAY and len(qsa('#phase-banner .cred-ev-origin')) == 1)

    # ── navigation: the source leads to its Credential Trail table ──
    js("""const s=document.querySelector('#phase-banner .cred-ev-origin');s.value='briefing';s.dispatchEvent(new Event('change',{bubbles:true}))""")
    page.wait_for_timeout(450)
    js("document.querySelector('#phase-banner .cred-ev-trail').click()")
    page.wait_for_timeout(700)
    check('a given credential jumps to the Start card with Always first picked',
          js("return phase") == 'Reference: Credential Trail'
          and js("return localStorage.getItem('oscp-atlas-leadgroup-v10-ref-credtrail-start')") == 'Always first'
          and bool(js("return document.querySelector('.task-card[data-id=\"v10-ref-credtrail-start\"]')")))

    # ── Move to next host: the loop back and the login / session wording ──
    js("setPhase(arguments[0]);renderAll()", TABS[3])
    page.wait_for_timeout(450)
    banner = page.locator('#phase-banner').text_content()
    check('Move to next host keeps the loop back to Escalate', 'Back to' in banner and 'Escalate' in banner)
    check('...and says a login is not a session', 'is not a session' in banner)

    # ── no credential selected ──
    js("state.loot.creds=[];save();fields();renderAll()")
    page.wait_for_timeout(450)
    check('with no credential the panel says to pick one, with no table',
          any('No credential selected' in t for t in texts('#phase-banner .cred-ev-miss')) and not qsa('#phase-banner .cred-ev-table'))

    check('no JS errors', not errors, str(errors))

check.finish()
