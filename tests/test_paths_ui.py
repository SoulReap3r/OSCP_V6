#!/usr/bin/env python3
"""Atlas Paths UI: the switch shows the tab, the code loads only then,
a BloodHound zip imports through the file picker and is stored by the server
(/api/paths), Owned comes from domain Loot creds (never a local one), the 13
queries render with their one-line summary, a path step opens its Atlas card,
Mark Owned persists in state, the empty-session banner shows on a collection
with no sessions, and the page fits 960px. Fixture: tests/fixtures/paths-*.zip
(invented corp.local lab)."""
import io, json, os, sys, zipfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pw import atlas, Checks

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, 'fixtures', 'paths-ce.zip')
SCRATCH = os.environ.get('TMPDIR', '/tmp')


def no_sessions_zip():
    """the fixture with every session and local group removed - a low-priv collection"""
    out = os.path.join(SCRATCH, 'paths-nosessions.zip')
    with zipfile.ZipFile(FIX) as zin, zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as zout:
        for n in zin.namelist():
            d = json.loads(zin.read(n).decode('utf-8-sig'))
            if d['meta']['type'] == 'computers':
                for c in d['data']:
                    c['Sessions'] = {'Results': []}
                    c['LocalGroups'] = []
            zout.writestr(n, json.dumps(d))
    return out


def missing_sessions_zip():
    """A collection where computer session fields are absent entirely."""
    out = os.path.join(SCRATCH, 'paths-missing-sessions.zip')
    with zipfile.ZipFile(FIX) as zin, zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as zout:
        for n in zin.namelist():
            d = json.loads(zin.read(n).decode('utf-8-sig'))
            if d['meta']['type'] == 'computers':
                for c in d['data']:
                    for key in ('Sessions', 'PrivilegedSessions', 'RegistrySessions'):
                        c.pop(key, None)
            zout.writestr(n, json.dumps(d))
    return out


chk = Checks()
with atlas(960, 1400) as (page, js, qsa, texts, attrs, errors):
    js("""state={version:2,active:0,workspaces:[{...fresh('MS01'),target:'10.0.0.5',domain:'corp.local',role:'member'}],
          loot:{creds:[{user:'celia.almeda',secret:'31d6cfe0d16ae931b73c59d7e0c089c0',kind:'ntlm',scope:'domain',domain:'CORP',machine:'MS01',probes:[{host:'fixture-ok',proto:'SMB',result:'login',src:'fixture',t:'2025-01-01T00:00:00Z'},{host:'fixture-refused',result:'fail'}]},
                       {user:'Administrator',secret:'aad3b435b51404eeaad3b435b51404ee',kind:'ntlm',scope:'local',machine:'MS01'}],flags:[]},
          domainChecks:{},credVal:{}};save();fields();setPage('checklist')""")
    page.wait_for_timeout(500)
    js("fetch('api/paths',{method:'DELETE',headers:apiHeaders()})")
    page.wait_for_timeout(300)

    # ── the switch ─────────────────────────────────────────────────────────────
    chk('Paths is off by default: no tab', js("return document.querySelector('.page-btn[data-page=\"paths\"]').hidden"))
    chk('nothing of Paths is loaded before it is switched on',
        not js("return !!window.AtlasPaths||!!window.cytoscape||!!window.JSZip"))
    js("document.getElementById('cfg-paths').checked=true;document.getElementById('cfg-paths').dispatchEvent(new Event('change'))")
    page.wait_for_timeout(300)
    chk('the switch shows the tab and is kept in state',
        not js("return document.querySelector('.page-btn[data-page=\"paths\"]').hidden") and js("return state.paths.enabled") is True)
    js("document.querySelector('.page-btn[data-page=\"paths\"]').click()")
    page.wait_for_function("document.querySelector('#paths-body .paths-import')", timeout=10000)
    chk('opening the tab loads JSZip, Cytoscape and the four Paths files',
        js("return !!(window.JSZip&&window.cytoscape&&AtlasPaths.parser&&AtlasPaths.graph&&AtlasPaths.queries&&AtlasPaths.ui)"))
    chk('empty state explains how to collect', 'bloodhound-python' in js("return document.getElementById('paths-body').textContent"))
    chk('the Paths viewer omits the reference card', not qsa('.paths-read-card'))
    chk('the BloodHound checklist card carries four signal hints',
        js("return data.find(c=>c.id==='v3-ad-1').leads.filter(l=>l.see.startsWith('BloodHound hint')).length") == 4)

    # ── import through the file picker ─────────────────────────────────────────
    page.set_input_files('#paths-body input[type=file]', FIX)
    page.wait_for_function("document.querySelector('.paths-results')", timeout=10000)
    head = js("return document.querySelector('.paths-head').textContent")
    chk('import summary: users, computers, relationships', '13 users, 3 computers, 90 relationships' in head, head)
    chk('the import names the file and its time', 'paths-ce.zip' in head)
    chk('the notice reports the import', '13 users, 3 computers, 90 relationships imported' in js("return document.getElementById('notice').textContent"))
    stored = js("return fetch('api/paths',{headers:apiHeaders()}).then(r=>r.json()).then(j=>j.paths&&j.paths.counts.edges)")
    chk('the server stores the graph (/api/paths), not state.json', stored == 90 and not js("return 'nodes' in (state.paths||{})"), str(stored))
    chk('a full collection shows no session banner', not js("return !!document.querySelector('.paths-session-banner')"))
    chk('four signal counts are visible above the graph',
        js("return [...document.querySelectorAll('.paths-signal-count')].map(x=>x.textContent)") == ['1', '2', '1', '21'])
    chk('findings come before the canvas and Next moves follows the analysis',
        js("return document.querySelector('.paths-results').getBoundingClientRect().top < document.querySelector('#paths-cy').getBoundingClientRect().top")
        and js("return document.querySelector('.next-moves').getBoundingClientRect().top > document.querySelector('.paths-grid').getBoundingClientRect().top"))
    chk('the details sidebar appears only after a node is selected', not qsa('.paths-info'))
    chk('the query list starts with the four signal classes',
        js("return [...document.querySelectorAll('.paths-q')].slice(0,4).map(x=>x.dataset.q)") ==
        ['outbound-control', 'kerberoastable', 'asrep', 'non-default-groups'])
    js("document.querySelector('.paths-q[data-q=\"owned-to-target\"]').click()")
    chk('an empty result uses a short, explained canvas',
        js("return document.querySelector('#paths-cy').classList.contains('paths-canvas-empty')")
        and js("return document.querySelector('#paths-cy').getBoundingClientRect().height") < 150)
    js("document.querySelector('.paths-q[data-q=\"owned-to-da\"]').click()")

    page.locator('.paths-directory > summary').click()
    page.wait_for_function("document.querySelectorAll('.paths-directory tbody tr[data-user]').length === 13")
    directory = page.locator('.paths-directory')
    chk('domain directory contains the 13 imported users including disabled accounts',
        directory.locator('tbody tr[data-user]').count() == 13 and 'Disabled' in directory.inner_text())
    cred_filter = directory.get_by_label('Filter by saved credentials')
    cred_filter.select_option('saved')
    chk('saved credential filter shows the domain account before an active cred is selected',
        directory.locator('tbody tr[data-user]').count() == 1 and 'celia.almeda' in directory.locator('tbody').inner_text()
        and 'Saved in Loot' in directory.locator('tbody').inner_text())
    chk('domain user shows commands matched to her saved credential',
        directory.locator('.paths-dir-actions summary').count() == 1)
    directory.get_by_text('Verified on host', exact=True).click()
    chk('only successful host evidence is displayed', 'fixture-ok' in directory.inner_text() and 'fixture-refused' not in directory.inner_text())
    directory.locator('input').fill('administrator')
    chk('local namesake does not count as a saved domain credential', 'No matching users.' in directory.inner_text())
    cred_filter.select_option('missing')
    chk('missing credential filter combines with the name search', directory.locator('tbody tr[data-user]').count() == 1
        and 'None saved' in directory.locator('tbody').inner_text())
    directory.locator('input').fill('')
    cred_filter.select_option('saved')
    page.select_option('#cfg-cred', '0')
    page.wait_for_function("document.querySelector('.paths-directory summary .paths-dir-active')")
    chk('selected domain credential matches the imported user', 'celia.almeda' in directory.locator(':scope > summary').inner_text()
        and 'Active credential' in directory.locator('tbody tr[data-user]').first.inner_text())
    chk('credential filter survives an active account change', cred_filter.input_value() == 'saved')
    cred_filter.select_option('all')
    directory.locator('input').fill('administrator')
    page.select_option('#cfg-cred', '1')
    page.wait_for_function("!document.querySelector('.paths-directory .paths-dir-active')")
    chk('a local credential does not highlight the domain Administrator',
        directory.locator('tbody tr[data-user]').count() == 1 and 'CORP.LOCAL' in directory.locator('tbody tr[data-user]').inner_text())
    chk('a local credential adds no commands to the domain namesake', directory.locator('.paths-dir-actions').count() == 0)
    directory.locator('input').fill('')
    page.select_option('#cfg-cred', '')
    directory.locator(':scope > summary').click()

    # ── owned: domain cred yes, local Administrator no ─────────────────────────
    chk('1 owned: celia from Loot, the local Administrator owns nothing', '1 owned' in head, head)
    chk('owned set is celia only', js("return [...AtlasPaths.ui.owned().set].map(i=>AtlasPaths.ui.graph().label(i))") == ['celia.almeda'])
    js("document.querySelector('.paths-q[data-q=\"outbound-control\"]').click()")
    chk('owned object-control query highlights the inherited reset right',
        'ForceChangePassword' in js("return document.querySelector('.paths-results').textContent")
        and js("return AtlasPaths.ui.cy().nodes('.signal-control').length") > 0)
    js("document.querySelector('.paths-q[data-q=\"non-default-groups\"]').click()")
    chk('non-default membership query highlights group members',
        'BACKUP OPERATORS' in js("return document.querySelector('.paths-results').textContent")
        and js("return AtlasPaths.ui.cy().nodes('.signal-membership').length") > 0)
    chk('large membership results keep rows scrollable and nodes readable',
        js("return getComputedStyle(document.querySelector('.paths-rows')).overflowY") == 'auto'
        and js("return AtlasPaths.ui.cy().zoom()") >= 0.8)
    js("document.querySelector('.paths-q[data-q=\"asrep\"]').click()")
    chk('AS-REP query marks the account on the graph', js("return AtlasPaths.ui.cy().nodes('.signal-asrep').length") > 0)
    js("document.querySelector('.paths-q[data-q=\"owned-to-da\"]').click()")

    # ── the default query: Owned -> DA ─────────────────────────────────────────
    summ = js("return document.querySelector('.paths-summary').textContent")
    chk('Owned -> DA is the first query and its one-line summary shows', summ.startswith('1 of 1 Owned account can reach Domain Admin'), summ)
    chain = js("return document.querySelector('.paths-chain').textContent")
    chk('the path renders hop by hop', chain.startswith('celia.almeda→ MemberOf →IT SUPPORT@CORP.LOCAL→ AdminTo →ms01$→ HasSession →administrator'), chain)
    chk('the graph draws the path: 5 nodes, 4 edges', js("return AtlasPaths.ui.drawn()") == {'nodes': 5, 'edges': 4}, str(js("return AtlasPaths.ui.drawn()")))
    nodes_ = js("return AtlasPaths.ui.nodeClasses()")
    nc = {x['label']: x for x in nodes_}
    chk('icons: Owned carries the tick badge (not colour alone), users are 36px',
        'owned' in nc['celia.almeda']['classes'] and nc['celia.almeda']['size'] == 36, str(nc.get('celia.almeda')))
    chk('icons: Domain Admins is a 44px protected group with the crown, short name on the canvas, full name on hover',
        'crown' in nc['DOMAIN ADMINS']['classes'] and nc['DOMAIN ADMINS']['size'] == 44 and nc['DOMAIN ADMINS']['full'].startswith('DOMAIN ADMINS@CORP.LOCAL'), str(nc.get('DOMAIN ADMINS')))
    chk('icons: a Domain Admin member wears the crown; computers are 40px',
        'crown' in nc['administrator']['classes'] and nc['ms01$']['size'] == 40, str([nc.get('administrator'), nc.get('ms01$')]))
    ec = js("return AtlasPaths.ui.edgeClasses()")
    cat = {e['kind']: e['classes'] for e in ec}
    chk('edges coloured by category: MemberOf grey (struct), AdminTo and HasSession orange (admin)',
        'struct' in cat['MemberOf'] and 'admin' in cat['AdminTo'] and 'admin' in cat['HasSession'], str(cat))
    js("const cy=AtlasPaths.ui.cy();cy.edges()[1].emit('mouseover')")
    lit = js("const cy=AtlasPaths.ui.cy();return [cy.edges('.hl').length,cy.elements('.dim').length]")
    chk('hovering an edge lights its whole path (4 edges), nothing else to dim here', lit == [4, 0], str(lit))
    js("AtlasPaths.ui.cy().edges()[1].emit('mouseout')")
    js("document.querySelector('.paths-q[data-q=\"kerberoastable\"]').click()"); page.wait_for_timeout(250)
    dc = {x['label']: x for x in js("return AtlasPaths.ui.nodeClasses()")}
    chk('a DC is 48px with the server-and-crown icon and a two-line label', 'dc01$\nDomain Controller' in dc and dc['dc01$\nDomain Controller']['size'] == 48
        and 'dc' in dc['dc01$\nDomain Controller']['classes'], str(list(dc)))
    chk('a kerberoastable user carries the key badge', 'roast' in dc.get('sql_svc', {}).get('classes', []), str(dc.get('sql_svc')))
    js("document.getElementById('cfg-paths-hc').click()"); page.wait_for_timeout(400)
    hc = js("return [document.querySelector('#paths-cy').classList.contains('paths-hc'), getComputedStyle(document.querySelector('#paths-cy')).backgroundColor, AtlasPaths.ui.edgeClasses()[0].color]")
    chk('Paths contrast (⚙): black canvas, bright edges', hc[0] and hc[1] == 'rgb(0, 0, 0)' and hc[2] in ('rgb(208,208,208)', 'rgb(255,82,82)', 'rgb(255,171,64)', 'rgb(213,140,255)'), str(hc))
    js("document.getElementById('cfg-paths-hc').click()"); page.wait_for_timeout(300)
    js("document.querySelector('.paths-q[data-q=\"owned-to-da\"]').click()"); page.wait_for_timeout(250)
    md = js("return AtlasPaths.ui.markdown()")
    chk('Copy as markdown: title, summary, rows and the path',
        md.startswith('### Shortest paths from Owned to Domain Admins\n\n1 of 1 Owned account can reach Domain Admin')
        and '- **celia.almeda** - 4 hops\n  - `celia.almeda -MemberOf-> IT SUPPORT@CORP.LOCAL -AdminTo-> ms01$ -HasSession-> administrator -MemberOf-> DOMAIN ADMINS@CORP.LOCAL`' in md, md)
    chk('the markdown button sits by the result heading', bool(js("return document.querySelector('.paths-res-head .paths-md')")))
    chk('"Hide default routes" shows on a path query', bool(js("return document.querySelector('.paths-hide input')")))
    js("document.querySelector('.paths-hide input').click()"); page.wait_for_timeout(200)
    chk('ticking it reruns the query with default routes hidden', js("return document.querySelector('.paths-summary').textContent").endswith('(default-group routes hidden)'))
    js("document.querySelector('.paths-hide input').click()"); page.wait_for_timeout(200)
    chk('at 960px the queries are a dropdown and the graph gets the width',
        js("return getComputedStyle(document.querySelector('.paths-queries')).display") == 'none'
        and js("return getComputedStyle(document.querySelector('.paths-qselect')).display") == 'block'
        and js("return document.querySelector('#paths-cy').getBoundingClientRect().width") > 550, str(js("return document.querySelector('#paths-cy').getBoundingClientRect().width")))
    js("const s=document.querySelector('.paths-qselect');s.value='kerberoastable';s.dispatchEvent(new Event('change'))"); page.wait_for_timeout(200)
    chk('the dropdown switches the query', js("return document.querySelector('.paths-res-head .paths-label').textContent").startswith('Kerberoastable'))
    js("const s=document.querySelector('.paths-qselect');s.value='owned-to-da';s.dispatchEvent(new Event('change'))"); page.wait_for_timeout(200)
    cards = js("return [...document.querySelectorAll('.paths-results .paths-card')].map(b=>b.dataset.card)")
    chk('path steps offer their cards: PsExec, then dump the logged-on user', cards[:2] == ['v3-ad-7', 'v3-sa-postwin'], str(cards))

    code = js("return [...document.querySelectorAll('.paths-stepcode')].map(c=>c.textContent)")
    chk('a copy-ready command under the AdminTo step: celia\'s NT hash from Loot, MS01\'s IP from the workbook',
        code == ["impacket-psexec -hashes :31d6cfe0d16ae931b73c59d7e0c089c0 'corp.local'/'celia.almeda'@10.0.0.5"], str(code))
    chk('each command has a Copy button', js("return document.querySelectorAll('.paths-stepcmd .paths-copy').length") == len(code))

    # ── all 15 queries render ──────────────────────────────────────────────────
    ids = js("return [...document.querySelectorAll('.paths-q')].map(b=>b.dataset.q)")
    chk('15 queries in the sidebar', len(ids) == 15, str(ids))
    bad = []
    guides = set()
    for q in ids:
        js("document.querySelector('.paths-q[data-q=\"'+arguments[0]+'\"]').click()", q)
        page.wait_for_timeout(120)
        s = js("return (document.querySelector('.paths-summary')||{}).textContent||''")
        on = js("return (document.querySelector('.paths-q.on')||{}).dataset.q")
        guide = page.locator('.paths-query-guide p').inner_text()
        guides.add(guide)
        if q == 'pwnotreqd':
            chk('password flag has an account policy review label and explains its limit',
                'unknown' in guide and 'Account policy review' in page.locator('.paths-query-guide').inner_text())
        if not s or on != q:
            bad.append(q)
    chk('every query has a distinct explanation', len(guides) == len(ids) and '' not in guides)
    chk('every query renders a one-line summary when clicked', not bad, str(bad))
    js("document.querySelector('.paths-q[data-q=\"high-value\"]').click()"); page.wait_for_timeout(150)
    hv_edges = js("return AtlasPaths.ui.edgeClasses().map(e=>e.kind)")
    chk('high-value graph shows member-to-group relationships',
        len(hv_edges) > 0 and set(hv_edges) == {'MemberOf'}, str(hv_edges))
    js("document.querySelector('.paths-q[data-q=\"dcsync\"]').click()"); page.wait_for_timeout(150)
    chk('Who can DCSync lists the non-default holders',
        js("return document.querySelector('.paths-summary').textContent").startswith('3 non-default DCSync holders'))
    who = js("""return [...document.querySelectorAll('.paths-row')].map(r=>({head:r.querySelector('b').textContent,
        lines:[...r.querySelectorAll('.paths-memberline')].map(m=>({who:(m.querySelector('.paths-who b')||{}).textContent||'',code:m.querySelector('.paths-stepcode').textContent,warn:(m.querySelector('.paths-warnline')||{}).textContent||''})),
        again:(r.querySelector('.paths-again')||{}).textContent||''}))""")
    byhead = {x['head']: x for x in who}
    da = byhead['DOMAIN ADMINS@CORP.LOCAL']
    chk('a group holder gets one labelled line per member, never the group as the user',
        [l['who'] for l in da['lines']] == ['administrator', 'tom.admin'] and not any('DOMAIN ADMINS' in l['code'] for x in who for l in x['lines']), str(da))
    chk('a member already listed is not repeated in a later row', byhead['ENTERPRISE ADMINS@CORP.LOCAL']['again'] == 'administrator - listed above', str(byhead['ENTERPRISE ADMINS@CORP.LOCAL']))
    chk('a machine-account holder carries the chicken-and-egg warning',
        byhead['DOMAIN CONTROLLERS@CORP.LOCAL']['lines'][0]['warn'].startswith('⚠ Needs dc01$ machine-account hash'), str(byhead['DOMAIN CONTROLLERS@CORP.LOCAL']))

    # ── node panel, Mark Owned, path from here ────────────────────────────────
    js("document.querySelector('.paths-q[data-q=\"kerberoastable\"]').click()"); page.wait_for_timeout(150)
    js("[...document.querySelectorAll('.paths-row')].find(r=>r.textContent.startsWith('web_svc')).click()"); page.wait_for_timeout(200)
    info = js("return document.querySelector('.paths-info').textContent")
    chk('clicking a row opens the node panel', 'web_svc' in info and 'Kerberoastable' in info and 'WEB ADMINS@CORP.LOCAL' in info, info[:160])
    chk('the panel lists local admin rights through groups', 'ms01$' in info)
    js("document.querySelector('.paths-owned input').click()"); page.wait_for_timeout(250)
    web_id = js("return AtlasPaths.ui.graph().nodes[AtlasPaths.ui.graph().find('web_svc')].id")
    chk('Mark Owned is stored in state.paths.manual', js("return state.paths.manual[arguments[0]]", web_id) is True)
    chk('and the owned count follows', '2 owned' in js("return document.querySelector('.paths-head').textContent"))
    js("document.querySelector('.paths-owned input').click()"); page.wait_for_timeout(250)
    chk('un-marking removes the mark again', js("return Object.keys(state.paths.manual).length") == 0)
    js("document.querySelector('.paths-run-here').click()"); page.wait_for_timeout(200)
    chk('"Paths from this node to Domain Admins" runs from the clicked node',
        js("return document.querySelector('.paths-summary').textContent") == 'web_svc reaches Domain Admin in 4 hops')
    chk('... and switches the active query heading and the target input to that node',
        js("return document.querySelector('.paths-res-head .paths-label').textContent") == 'Paths from web_svc to Domain Admins'
        and js("return document.querySelector('.paths-search').value") == 'web_svc'
        and js("return document.querySelector('.paths-qselect').value") == '', js("return document.querySelector('.paths-res-head .paths-label').textContent"))

    # ── target picker ─────────────────────────────────────────────────────────
    js("const i=document.querySelector('.paths-search');i.value='ms02$';i.dispatchEvent(new Event('change'))"); page.wait_for_timeout(200)
    chk('a picked target runs Owned -> target', js("return document.querySelector('.paths-summary').textContent").startswith('1 of 1 Owned account can reach ms02$'))

    # ── a card button opens the card ──────────────────────────────────────────
    js("document.querySelector('.paths-q[data-q=\"owned-to-da\"]').click()"); page.wait_for_timeout(150)
    js("document.querySelector('.paths-card[data-card=\"v3-ad-7\"]').click()"); page.wait_for_timeout(500)
    chk('a step card button jumps to that Atlas card', js("return page") == 'checklist' and js("return phase") == 'AD Set: 8 Move to next host', js("return phase"))

    # ── Loot <-> Paths ───────────────────────────────────────────────────────
    js("""state.loot.creds.push({user:'web_svc',secret:'$DCC2$10240#web_svc#abc',kind:'dcc2',scope:'domain',domain:'CORP'},
          {user:'mary.williams',secret:'Pw1',kind:'password',scope:'local',machine:'MS01'},
          {user:'tom.admin',secret:'TomPw1',kind:'password',scope:'domain',domain:'CORP'},
          {user:'svc_adsync',secret:'SyncPw1',kind:'password',scope:'domain',domain:'CORP'});save();setPage('loot')""")
    page.wait_for_function("document.querySelector('.loot-paths-leaf')", timeout=10000)
    rows = js("""return [...document.querySelectorAll('#loot-body tr[data-acct]')].filter(r=>r.querySelector('.loot-user-name')).map(r=>({
        user:r.querySelector('.loot-user-name').textContent, leaf:(r.querySelector('.loot-paths-leaf')||{}).title||'',
        btn:!!r.querySelector('.loot-paths-btn')}))""")
    by = {r['user']: r for r in rows}
    chk('Loot: a leaf on celia - her account has a path to DA', by.get('celia.almeda', {}).get('leaf', '').startswith('Paths: a path to Domain Admin in 4 hops'), str(by.get('celia.almeda')))
    marks = js("""return Object.fromEntries([...document.querySelectorAll('#loot-body tr[data-acct]')].filter(r=>r.querySelector('.loot-paths-leaf'))
        .map(r=>[r.querySelector('.loot-user-name').textContent,r.querySelector('.loot-paths-leaf').textContent]))""")
    chk('Loot: a route to DA is a 🎯 (celia, 4 hops)', marks.get('celia.almeda') == '🎯', str(marks))
    chk('Loot: a Domain Admins member wears the 👑', marks.get('tom.admin') == '👑' and 'member of Domain Admins' in by.get('tom.admin', {}).get('leaf', ''), str(by.get('tom.admin')))
    chk('Loot: a DCSync holder wears the 👑', marks.get('svc_adsync') == '👑' and 'DCSync' in by.get('svc_adsync', {}).get('leaf', ''), str(by.get('svc_adsync')))
    js("state.loot.creds=state.loot.creds.filter(c=>!['tom.admin','svc_adsync'].includes(c.user));save();renderAll()"); page.wait_for_timeout(300)
    chk('Loot: a DCC2 row gets the leaf with "crack this hash first"', 'crack this hash first' in by.get('web_svc', {}).get('leaf', ''), str(by.get('web_svc')))
    chk('Loot: local accounts get no leaf and no Paths button',
        not by['Administrator']['leaf'] and not by['Administrator']['btn'] and not by['mary.williams']['btn'], str([by['Administrator'], by['mary.williams']]))
    chk('Loot: domain creds get a Paths button', by['celia.almeda']['btn'] and by['web_svc']['btn'])
    js("[...document.querySelectorAll('#loot-body tr[data-acct]')].find(r=>(r.querySelector('.loot-user-name')||{}).textContent==='celia.almeda').querySelector('.loot-paths-btn').click()")
    page.wait_for_function("document.querySelector('.paths-results')", timeout=10000)
    chk('Paths -> opens the tab on that account and runs its path to DA',
        js("return page") == 'paths' and js("return document.querySelector('.paths-summary').textContent") == 'celia.almeda reaches Domain Admin in 4 hops'
        and 'celia.almeda' in js("return document.querySelector('.paths-info .paths-node-name').textContent"))
    # a new usable cred lands in Loot: Owned follows without a reload
    before = js("return document.querySelector('.paths-owned-count').textContent")
    js("state.loot.creds.push({user:'web_svc',secret:'Summer2026!',kind:'password',scope:'domain',domain:'CORP'});save();renderAll()")
    page.wait_for_timeout(300)
    after = js("return document.querySelector('.paths-owned-count').textContent")
    chk('a cracked cred added to Loot is Owned at once (no reload)', before == '1 owned' and after == '2 owned', f'{before} -> {after}')
    js("state.loot.creds=state.loot.creds.filter(c=>!(c.user==='web_svc'&&c.kind==='password'));save();renderAll()")

    # ── a box with its proof captured owns its computer node ──────────────────
    js("state.workspaces[0].owned={user:true,root:true};save();setPage('paths')")
    page.wait_for_function("document.querySelector('.paths-results')", timeout=10000)
    js("document.querySelector('.paths-q[data-q=\"owned-to-da\"]').click()"); page.wait_for_timeout(200)
    s2 = js("return document.querySelector('.paths-summary').textContent")
    chk('proof captured on MS01: ms01$ is Owned and is the shortest way in (2 hops)',
        '2 owned' in js("return document.querySelector('.paths-head').textContent") and s2.endswith('shortest: ms01$ in 2 hops'), s2)
    js("state.workspaces[0].owned={user:false,root:false};save();renderAll()")

    # ── reload: the graph comes back from the server ──────────────────────────
    page.reload(); page.wait_for_timeout(2500)
    js("setPage('paths')")
    page.wait_for_function("document.querySelector('.paths-results')", timeout=10000)
    chk('after a reload the graph is fetched from the server', '90 relationships' in js("return document.querySelector('.paths-head').textContent"))

    # ── a named save carries the graph; loading one restores it ───────────────
    api = "(m,u,b)=>fetch(u,{method:m,headers:apiHeaders(),body:b?JSON.stringify(b):undefined}).then(r=>r.json())"
    js(f"const f={api};return f('PUT','api/saves',{{name:'paths ui test'}})")
    js(f"const f={api};return f('DELETE','api/paths')")
    gone = js("return fetch('api/paths',{headers:apiHeaders()}).then(r=>r.json()).then(j=>j.paths)")
    js(f"const f={api};return f('PUT','api/saves/load',{{slug:'paths_ui_test'}})")
    back = js("return fetch('api/paths',{headers:apiHeaders()}).then(r=>r.json()).then(j=>j.paths&&j.paths.counts.edges)")
    js(f"const f={api};return f('DELETE','api/saves',{{slug:'paths_ui_test'}})")
    chk('a named save keeps the graph and loading it puts it back', gone is None and back == 90, f'{gone} -> {back}')
    js("AtlasPaths.ui.reset();setPage('paths')")
    page.wait_for_function("document.querySelector('.paths-results')", timeout=10000)

    # ── merge: the same domain again adds, never loses ───────────────────────
    page.set_input_files('#paths-body input[type=file]', no_sessions_zip()); page.wait_for_timeout(1500)
    note = js("return document.getElementById('notice').textContent")
    chk('a second zip of the same domain merges: "added 0 users, 0 computers, 0 edges"',
        'merged paths-nosessions.zip with paths-ce.zip (added 0 users, 0 computers, 0 edges)' in note, note)
    chk('the merged graph keeps the first zip\'s sessions - no banner',
        '90 relationships' in js("return document.querySelector('.paths-head').textContent")
        and not js("return !!document.querySelector('.paths-session-banner')"))
    chk('the head names both zips', 'merged: paths-ce.zip + paths-nosessions.zip' in js("return document.querySelector('.paths-head').textContent"))

    # ── a collection without sessions, imported fresh: the banner, the diagnosis ─
    js("document.querySelector('.paths-fresh').click()")   # sets fresh mode and opens the picker; the file is fed below
    page.set_input_files('#paths-body input[type=file]', no_sessions_zip())
    page.wait_for_function("!!document.querySelector('.paths-session-banner')", timeout=10000)
    ban = js("return [...document.querySelectorAll('.paths-banner')].map(b=>b.textContent).join('|')")
    chk('0 collected sessions: the banner says no repeat is needed without expected logons',
        'Session collection completed but found no logged-on users' in ban and 'No repeat is needed' in ban)
    chk('"Clear and import fresh" replaced the graph', 'paths-nosessions.zip' in js("return document.querySelector('.paths-head').textContent")
        and 'merged:' not in js("return document.querySelector('.paths-head').textContent"))
    chk('the import still works - results show under the banner', bool(js("return document.querySelector('.paths-summary').textContent")))
    js("document.querySelector('.paths-fresh').click()")
    page.set_input_files('#paths-body input[type=file]', missing_sessions_zip())
    page.wait_for_function("document.querySelector('.paths-head')?.textContent.includes('paths-missing-sessions.zip') && !!document.querySelector('.paths-session-banner')", timeout=10000)
    ban = js("return document.querySelector('.paths-session-banner').textContent")
    chk('missing session collection warns how to fill the gap',
        'missing or failed' in ban and 'bloodhound-python -c Session' in ban, ban)
    js("document.querySelector('.paths-session-banner .paths-x').click()"); page.wait_for_timeout(200)
    js("document.querySelector('.paths-q[data-q=\"dcsync\"]').click()"); page.wait_for_timeout(200)
    chk('× closes the banner and it stays closed across queries', not js("return !!document.querySelector('.paths-session-banner')"))
    page.reload(); page.wait_for_timeout(2500); js("setPage('paths')")
    page.wait_for_function("document.querySelector('.paths-results')", timeout=10000)
    chk('... and after a reload, for this import', not js("return !!document.querySelector('.paths-session-banner')"))

    # ── switch off ────────────────────────────────────────────────────────────
    js("setPage('loot')")
    js("document.getElementById('cfg-paths').checked=false;document.getElementById('cfg-paths').dispatchEvent(new Event('change'))"); page.wait_for_timeout(200)
    chk('switching off hides the tab again', js("return document.querySelector('.page-btn[data-page=\"paths\"]').hidden"))
    js("renderLoot()"); page.wait_for_timeout(200)
    chk('with Paths off, Loot shows no Paths buttons or leaves', js("return document.querySelectorAll('.loot-paths-btn,.loot-paths-leaf').length") == 0)
    js("state.paths.enabled=true;applyPathsFlag();setPage('paths')"); page.wait_for_timeout(600)
    chk('page fits 960px without sideways scroll', js("return document.documentElement.scrollWidth<=document.documentElement.clientWidth"))
    js("fetch('api/paths',{method:'DELETE',headers:apiHeaders()});state.paths={};save()")
    page.wait_for_timeout(300)
    real = [e for e in errors if 'fonts.g' not in e]
    chk('no JS errors', not real, str(real[:3]))
chk.finish()
