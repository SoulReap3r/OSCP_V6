#!/usr/bin/env python3
"""Next Moves on the Paths page: one action above the graph, ranked leads
folded below it, LOW behind a button, 3 per tier until "Show all",
commands substituted by Atlas's own sub() with the rule's cred (and never
rewritten to the spray lists), Open card / Why? / Show in graph work, Hide
holds until a new import or a new Loot cred. Fixture: the invented corp.local
lab (tests/fixtures/paths-ce.zip)."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pw import atlas, Checks

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, 'fixtures', 'paths-ce.zip')
NT = '31d6cfe0d16ae931b73c59d7e0c089c0'

chk = Checks()
with atlas(960, 1500) as (page, js, qsa, texts, attrs, errors):
    js(f"""state={{version:2,active:0,workspaces:[
          {{...fresh('IP 1 - DC01'),target:'10.0.0.1',domain:'corp.local',role:'dc',ports:[{{port:'445',open:true}}]}},
          {{...fresh('IP 2 - MS01'),target:'192.168.50.11',domain:'corp.local',role:'member',owned:{{user:true,root:true}},ports:[{{port:'445',open:true}}]}},
          {{...fresh('IP 3 - MS02'),target:'10.0.0.12',domain:'corp.local',role:'member',ifaces:[{{name:'eth0',ip:'10.0.0.12'}},{{name:'eth1',ip:'10.1.0.12'}}],ports:[{{port:'1433',open:true}}]}}],
        loot:{{creds:[{{user:'celia.almeda',secret:'{NT}',kind:'ntlm',scope:'domain',domain:'CORP',machine:'IP 1 - DC01',
                       probes:[{{host:'IP 3 - MS02',proto:'mssql',result:'login',src:'nxc_plus import'}}]}}],flags:[]}},
        credVal:{{['celia.almeda\\u0000{NT}']:{{'IP 1 - DC01':{{s:'valid'}},'IP 2 - MS01':{{s:'invalid'}}}}}},
        domainChecks:{{}},paths:{{enabled:true}}}};save();fields();setPage('paths')""")
    page.wait_for_function("document.querySelector('#paths-body .paths-import')", timeout=30000)
    js("fetch('api/paths',{method:'DELETE',headers:apiHeaders()})"); page.wait_for_timeout(300)
    js("AtlasPaths.ui.reset();renderPaths()"); page.wait_for_timeout(800)
    chk('without a graph the section still shows, from Loot alone',
        bool(js("return document.querySelector('.next-moves')")) and 'BloodHound not imported' in js("return document.querySelector('.next-based').textContent"))

    page.set_input_files('#paths-body input[type=file]', FIX)
    page.wait_for_function("document.querySelector('.paths-results') && document.querySelector('.next-moves .next-row')", timeout=30000)
    order = js("return [...document.querySelectorAll('#paths-body > *')].map(e=>e.className)")
    chk('Next moves starts collapsed below the graph',
        order.index('paths-grid') < order.index('next-moves') and not js("return document.querySelector('.next-moves').open"), str(order))
    page.locator('.next-head').click()
    chk('section header', js("return document.querySelector('.next-head').textContent").startswith('Next moves'))
    chk('evidence counts', '1 Loot credential' in js("return document.querySelector('.next-based').textContent") and 'BloodHound imported' in js("return document.querySelector('.next-based').textContent"),
        js("return document.querySelector('.next-based').textContent"))
    evidence = js("return document.querySelector('.next-based').innerText")
    chk('source counts separate imported relationships from successful credential records',
        '90 imported relationships' in evidence and 'session link' in evidence
        and '1 credential with a recorded login' in evidence and 'refusals only' not in evidence, evidence)
    chk('graph-matched saved domain users are counted', '1 saved domain user matched to graph' in evidence)
    chk('one primary action and folded longer list',
        js("return document.querySelector('.next-primary .next-row').dataset.rule") == 'path-to-DA-exists'
        and not js("return document.querySelector('.next-all-leads').open"))
    signal = js("return document.querySelector('.next-graph-signal[data-rule=\"kerberoast-available\"]')?.querySelector('summary')?.textContent || ''")
    chk('roasting lead stays visible while a higher ranked action is primary and All leads is folded',
        '2 kerberoastable account(s)' in signal and 'web_svc' in signal and 'sql_svc' in signal,
        signal)
    js("document.querySelector('.next-graph-signal[data-rule=\"kerberoast-available\"]').open=true")
    chk('BloodHound lead expands to its actionable command',
        'impacket-GetUserSPNs' in js("return document.querySelector('.next-graph-signal[data-rule=\"kerberoast-available\"] .next-cmd').textContent"))
    tiers = js("return [...document.querySelectorAll('.next-tier')].map(d=>[d.className,d.open,d.querySelectorAll('.next-row').length])")
    chk('HIGH open with confirmed leads, MEDIUM folded', tiers[0][0].endswith('next-high') and tiers[0][1] and tiers[0][2] == 2
        and tiers[1][0].endswith('next-med') and not tiers[1][1], str(tiers))
    chk('LOW sits behind "Show heuristic suggestions"', not js("return !!document.querySelector('.next-low')") or js("return !!document.querySelector('.next-show-low')"))
    ids = js("return [...document.querySelectorAll('.next-row')].map(r=>r.dataset.rule)")
    chk('plain MSSQL login is medium; graph path and LAPS are high',
        js("return !!document.querySelector('.next-med .next-row[data-rule=\"mssql-login-to-xp-cmdshell\"]')")
        and js("return !!document.querySelector('.next-high .next-row[data-rule=\"bh-edge-ReadLAPSPassword\"]')"), str(ids))
    js("const s=document.querySelector('.next-row[data-rule=\"mssql-login-to-xp-cmdshell\"] .next-address select');s.value='10.1.0.12';s.dispatchEvent(new Event('change'))")
    chk('multi-interface target offers the internal address and updates the command',
        '10.1.0.12' in js("return document.querySelector('.next-row[data-rule=\"mssql-login-to-xp-cmdshell\"] .next-cmd').textContent"))
    js("const s=document.querySelector('.next-row[data-rule=\"mssql-login-to-xp-cmdshell\"] .next-address select');s.value='10.0.0.12';s.dispatchEvent(new Event('change'))")
    cmd = js("return document.querySelector('.next-row[data-rule=\"mssql-login-to-xp-cmdshell\"] .next-cmd').textContent")
    chk('pass 2 is Atlas\'s own sub(): celia\'s NT hash becomes -hashes, the box IP is MS02\'s',
        cmd == f"impacket-mssqlclient 'corp.local'/'celia.almeda'@10.0.0.12 -hashes :{NT} -windows-auth", cmd)
    js("document.querySelector('.next-row[data-rule=\"mssql-login-to-xp-cmdshell\"] .next-why').open=true")
    chk('Why? names the rule and the trigger in plain words',
        js("return document.querySelector('.next-row[data-rule=\"mssql-login-to-xp-cmdshell\"] .next-why p').textContent")
        == 'mssql-login-to-xp-cmdshell - fires because: celia.almeda logged in on MSSQL at IP 3 - MS02 (10.0.0.12) - from nxc_plus import.')

    # MEDIUM: open it, Show all
    js("document.querySelector('.next-med').open=true;document.querySelector('.next-med').dispatchEvent(new Event('toggle'))"); page.wait_for_timeout(150)
    med = js("return document.querySelectorAll('.next-med .next-row').length")
    js("document.querySelector('.next-med .next-all').click()"); page.wait_for_timeout(250)
    medAll = js("return document.querySelectorAll('.next-med .next-row').length")
    chk('MEDIUM shows 3, then all after "Show all"', med == 3 and medAll > med, f'{med} -> {medAll}')

    # spray list active: a suggestion's nxc line is never rewritten to the lists
    js("state.loot.spray='du-pw';save();renderPaths()"); page.wait_for_timeout(500)
    pth = js("return (document.querySelector('.next-row[data-rule=\"ntlm-hash-smb-pth\"] .next-cmd')||{}).textContent||''")
    chk('a spray pair in Active cred does not rewrite a suggestion, and the hash check covers all assigned IPs', pth == f"nxc smb 10.0.0.1 192.168.50.11 10.0.0.12 -u 'celia.almeda' -H '{NT}' -d 'corp.local' --continue-on-success", pth)
    js("state.loot.spray='';save();renderPaths()"); page.wait_for_timeout(400)

    # Hide: holds across renders and a reload, comes back on a new cred
    js("document.querySelector('.next-row[data-rule=\"mssql-login-to-xp-cmdshell\"] .next-hide').click()"); page.wait_for_timeout(250)
    gone = not js("return !!document.querySelector('.next-row[data-rule=\"mssql-login-to-xp-cmdshell\"]')")
    chk('Hide removes the suggestion and says how many are hidden', gone and js("return document.querySelector('.next-hidden').textContent") == '1 hidden - show')
    page.reload(); page.wait_for_timeout(2500); js("setPage('paths')")
    page.wait_for_function("document.querySelector('.next-moves .next-row')", timeout=30000)
    page.locator('.next-head').click()  # reload starts with Next moves collapsed
    chk('... and stays hidden after a reload', not js("return !!document.querySelector('.next-row[data-rule=\"mssql-login-to-xp-cmdshell\"]')"))
    js("state.loot.creds.push({user:'sql_svc',secret:'Summer2026!',kind:'password',scope:'domain',domain:'CORP',machine:'IP 1 - DC01'});save();renderPaths()"); page.wait_for_timeout(500)
    chk('a new Loot cred brings hidden suggestions back', bool(js("return document.querySelector('.next-row[data-rule=\"mssql-login-to-xp-cmdshell\"]')")))
    js("document.querySelector('.next-row[data-rule=\"mssql-login-to-xp-cmdshell\"] .next-hide').click()"); page.wait_for_timeout(250)
    js("document.querySelector('.paths-fresh').click()")
    page.set_input_files('#paths-body input[type=file]', FIX)
    page.wait_for_function("document.querySelector('.next-row[data-rule=\"mssql-login-to-xp-cmdshell\"]')", timeout=30000)
    chk('a new import brings them back too', True)

    # Open card, Show in graph
    js("document.querySelector('.next-row[data-rule=\"path-to-DA-exists\"] .next-graph').click()"); page.wait_for_timeout(400)
    chk('Show in graph puts the suggestion\'s path on the canvas',
        js("return document.querySelector('.paths-res-head .paths-label').textContent").startswith('Next move: ') and js("return AtlasPaths.ui.drawn().edges") >= 1)
    js("document.querySelector('.next-row[data-rule=\"mssql-login-to-xp-cmdshell\"] .next-card').click()"); page.wait_for_timeout(500)
    chk('Open card jumps to the MSSQL card\'s tab', js("return page") == 'checklist' and js("return phase") == js("return data.find(i=>i.id==='v6-exp-mssql').phase"), js("return phase"))
    js("state.active=2;save();fields();renderChecklist()")
    card = '.task-card[data-id="v6-exp-mssql"]'
    def mssql_visible():
        return js(f"return [...document.querySelectorAll('{card} .cmd-block')].filter(b=>!b.classList.contains('access-hide')).map(b=>b.querySelector('.cmd-code')?.textContent||'')")
    chk('MSSQL starts with the role check selected',
        js(f"return [...document.querySelectorAll('{card} .access-chip')].find(b=>b.textContent==='Check role')?.getAttribute('aria-pressed')") == 'true'
        and len(mssql_visible()) == 2, str(mssql_visible()))
    previous_host_route = js("return boxLastRoute()")
    js(f"[...document.querySelectorAll('{card} .access-chip')].find(b=>b.textContent==='1 · Sysadmin').click()")
    chk('sysadmin shows xp_cmdshell and hides impersonation',
        any('enable_xp_cmdshell' in c for c in mssql_visible()) and not any('enum_impersonate' in c for c in mssql_visible()), str(mssql_visible()))
    js(f"[...document.querySelectorAll('{card} .access-chip')].find(b=>b.textContent==='0 · Low privilege').click()")
    chk('low privilege shows impersonation, linked server and hash checks',
        any('enum_impersonate' in c for c in mssql_visible()) and any('enum_links' in c for c in mssql_visible())
        and any('xp_dirtree' in c for c in mssql_visible()) and not any('enable_xp_cmdshell' in c for c in mssql_visible()), str(mssql_visible()))
    js(f"[...document.querySelectorAll('{card} .access-chip')].find(b=>b.textContent==='No login').click()")
    chk('no login tests both scopes and offers the SQL-auth connection',
        len(mssql_visible()) == 3 and all('nxc mssql' in c for c in mssql_visible()[:2])
        and mssql_visible()[2].startswith('impacket-mssqlclient') and '-windows-auth' not in mssql_visible()[2], str(mssql_visible()))
    chk('SQL role selection does not overwrite the host shell route', js("return boxLastRoute()") == previous_host_route)

    # ── import an nxc_plus text log: probes land on Loot creds, rules fire, the section shows them ──
    log = os.path.join(os.environ.get('TMPDIR', '/tmp'), 'nxc_plus-sample.txt')
    open(log, 'w').write('\n'.join([
        '2026-12-13 12:46:20 | mssql.py:221 - INFO - MSSQL   10.0.0.12  1433   MS02   [+] corp.local\\sql_svc:Summer2026! ',
        '2026-12-13 12:47:01 | winrm.py:300 - INFO - WINRM   10.0.0.12  5985   MS02   [+] corp.local\\sql_svc:Summer2026! (Pwn3d!)',
        '2026-12-13 12:47:30 | smb.py:458 - INFO - SMB     10.0.0.1   445    DC01   [+] corp.local\\newbie:Welcome1 ',
        'SMB     10.0.0.12  445    MS02   [+] corp.local\\guest: (Guest)']))
    js("setPage('paths')"); page.wait_for_timeout(600)
    page.set_input_files('.next-import input[type=file]', log); page.wait_for_timeout(800)
    note = js("return document.getElementById('notice').textContent")
    chk('the import reports what it read and where it went',
        note == 'nxc_plus import (log): 3 login(s) read from nxc_plus-sample.txt - 3 new login(s) on 2 Loot cred(s), 1 new cred(s) added to Loot, 1 guest line(s) skipped', note)
    chk('a login whose cred was not in Loot adds it (domain scope, with its probe)',
        js("return state.loot.creds.filter(c=>c.user==='newbie').map(c=>[c.scope,c.kind,c.probes.length])") == [['domain', 'password', 1]])
    probes = js("return state.loot.creds.find(c=>c.user==='sql_svc').probes.map(p=>[p.host,p.hostname,p.proto,p.result])")
    chk('probes keep the IP and the hostname nxc printed', probes == [['10.0.0.12', 'MS02', 'mssql', 'login'], ['10.0.0.12', 'MS02', 'winrm', 'admin']], str(probes))
    ids = js("return [...document.querySelectorAll('.next-high .next-row')].map(r=>r.dataset.rule)")
    chk('the imported logins fire HIGH rules (WinRM shell, MSSQL)', 'winrm-login-to-shell' in ids or js("return document.querySelectorAll('.next-row[data-rule=\"winrm-login-to-shell\"]').length") > 0, str(ids))
    js("setPage('loot')"); page.wait_for_timeout(600)
    chips = js("return [...document.querySelectorAll('.loot-probe')].map(c=>c.firstChild.textContent)")
    chk('Loot shows the logins on the cred row', any(c.endswith('MS02 · mssql') for c in chips)
        and any(c.endswith('MS02 · winrm · Pwn3d!') for c in chips), str(chips))
    # ── paste nxc_plus's terminal output: LOGINS block + a refusal ──
    js("setPage('paths')"); page.wait_for_timeout(600)
    js("document.querySelector('.next-paste-btn').click()"); page.wait_for_timeout(200)
    chk('"Paste output" opens a text box', bool(js("return document.querySelector('.next-paste-text')")))
    console = '\n'.join([
        '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━',
        ' MS01  192.168.50.11  Windows 10 / Server 2019 Build 19041',
        '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━',
        '── LOGINS ·  password Summer2026! ──────────────────────',
        '  [+] SMB     445  corp.local\\sql_svc   Pwn3d!  LOCAL ADMIN · Pwn3d on smb/wmi is the real admin test',
        '  [-] sql_svc — no auth on winrm (STATUS_LOGON_FAILURE)',
        '── NEXT: USE THE CREDS ·  what the logins above let you run ───',
        "      impacket-psexec 'corp.local/sql_svc:Summer2026!@192.168.50.11'"])
    page.fill('.next-paste-text', console)
    js("document.querySelector('.next-paste-read').click()"); page.wait_for_timeout(500)
    note = js("return document.getElementById('notice').textContent")
    chk('the paste is read: one login, one refusal, on sql_svc',
        note == 'nxc_plus import (summary): 1 login(s) and 1 refusal(s) read from pasted text - 1 new login(s), 1 new refusal(s) on 1 Loot cred(s)', note)
    chk('... the box closes after a good read', not js("return !!document.querySelector('.next-paste-text')"))
    res = js("return document.querySelector('.next-import-result').innerText")
    chk('a result panel under the buttons says what the paste did, line by line',
        js("return document.querySelector('.next-import-result').className") == 'next-import-result is-ok'
        and 'Read 1 login(s) and 1 refusal(s) from pasted text (summary)' in res
        and 'sql_svc: MS01 smb ★' in res and 'sql_svc: MS01 winrm' in res and 'HIGH' in res, res)
    chk('... in view, not off screen like the top notice',
        js("const r=document.querySelector('.next-import-result').getBoundingClientRect();return r.top>=0&&r.bottom<=innerHeight"))
    chk('... and the SMB admin login fires the psexec suggestion', bool(js("return document.querySelector('.next-row[data-rule=\"smb-admin-to-psexec\"]')")))
    js("document.querySelector('.next-paste-btn').click()"); page.wait_for_timeout(200)
    page.fill('.next-paste-text', 'nothing useful here'); js("document.querySelector('.next-paste-read').click()"); page.wait_for_timeout(300)
    chk('a paste with no logins says so in the panel and keeps the box and its text',
        js("return document.getElementById('notice').textContent").startswith('nxc_plus import: Nothing read from pasted text')
        and js("return document.querySelector('.next-import-result').className") == 'next-import-result is-bad'
        and js("return document.querySelector('.next-paste-text').value") == 'nothing useful here')
    # the same paste again: the panel says nothing new
    page.fill('.next-paste-text', console); js("document.querySelector('.next-paste-read').click()"); page.wait_for_timeout(400)
    chk('pasting the same run again: "all already in Loot, nothing new"',
        js("return document.querySelector('.next-import-result').className") == 'next-import-result is-same'
        and 'nothing new' in js("return document.querySelector('.next-import-result strong').textContent"))
    js("document.querySelector('.next-import-result-x').click()"); page.wait_for_timeout(200)
    chk('× closes the panel', not js("return !!document.querySelector('.next-import-result')"))
    js("document.querySelector('.next-paste-btn').click()"); page.wait_for_timeout(200)
    js("document.querySelector('.next-paste-cancel').click()"); page.wait_for_timeout(200)
    js("setPage('loot')"); page.wait_for_timeout(600)
    fails = js("return [...document.querySelectorAll('.loot-probe.is-fail')].map(c=>c.firstChild.textContent)")
    chk('Loot shows the refusal as one chip per box', 'MS01 ✗ winrm' in fails, str(fails))

    # manual "+ login"
    js("[...document.querySelectorAll('.loot-cred-table tbody tr')].find(r=>(r.querySelector('.loot-user-name')||{}).textContent==='newbie').querySelector('.loot-probe-add').click()")
    js("""const f=document.querySelector('.loot-probe-form');f.querySelectorAll('select')[0].value='IP 3 - MS02';
          f.querySelectorAll('select')[1].value='smb';f.querySelector('input[type=checkbox]').checked=true;f.querySelector('button').click()""")
    page.wait_for_timeout(400)
    chk('"+ login" records a login by hand (box, protocol, admin)',
        js("return state.loot.creds.find(c=>c.user==='newbie').probes.some(p=>p.host==='IP 3 - MS02'&&p.proto==='smb'&&p.result==='admin'&&p.src==='manual')"))
    js("setPage('paths')"); page.wait_for_timeout(700)
    chk('... and the SMB-admin rule fires from it', bool(js("return document.querySelector('.next-row[data-rule=\"smb-admin-to-psexec\"]')")))

    # ── the top HIGH suggestion as one ⚡ line in the card tabs' loose-ends strip ──
    page.reload(); page.wait_for_timeout(2500); js("setPage('checklist')")
    page.wait_for_function("document.querySelector('#loose-ends .loose-end-next')", timeout=30000)
    top = js("return AtlasPaths.ui.topNext()")
    line = js("return document.querySelector('#loose-ends li:first-child .loose-end-btn')")
    first = js("return document.querySelector('#loose-ends li:first-child .loose-end-btn').textContent")
    chk('a cold start on a card tab loads Paths by itself and puts the top HIGH move first in the strip',
        first == '⚡ ' + top['short'] + ' (Paths)' and top['confidence'] == 'high'
        and js("return document.querySelector('#loose-ends li:first-child .loose-end-btn').classList.contains('loose-end-next')"), first)
    chk('the line is the short form, with real names', first == '⚡ sql_svc → Domain Admin in 1 hop (Paths)', first)
    js("document.querySelector('#loose-ends .loose-end-next').click()")
    page.wait_for_function("document.querySelector('.next-row.next-flash')", timeout=5000)
    chk('clicking it opens Paths on that suggestion (flashed, in view)',
        js("return page") == 'paths' and js("return document.querySelector('.next-row.next-flash').dataset.key") == top['key']
        and js("const r=document.querySelector('.next-row.next-flash').getBoundingClientRect();return r.top>=0&&r.bottom<=innerHeight"))
    js("document.querySelector('.next-row.next-flash .next-hide').click()"); page.wait_for_timeout(250)
    js("setPage('checklist')"); page.wait_for_timeout(300)
    after = js("return (document.querySelector('#loose-ends .loose-end-next')||{}).textContent||''")
    chk('Hide on the Paths page moves the strip to the next HIGH move', after.startswith('⚡ ') and after != first, after)
    js("state.paths.enabled=false;save();renderAll()"); page.wait_for_timeout(300)
    chk('Paths switched off: no ⚡ line', not js("return !!document.querySelector('#loose-ends .loose-end-next')"))
    js("state.paths.enabled=true;save();renderAll()"); page.wait_for_timeout(300)

    # crack state (2026-12-15): Loot's per-hash crack field demotes / drops the DCC2 crack move
    def dcc2_row(crack):
        js("""state.loot.creds=state.loot.creds.filter(c=>c.user!=='web_svc');
              state.loot.creds.push(Object.assign({user:'web_svc',secret:'$DCC2$10240#web_svc#5f1c',kind:'dcc2',scope:'domain',domain:'CORP',machine:'IP 2 - MS01'},
                arguments[0]?{crack:arguments[0]}:{}));save();setPage('paths');renderPaths()""", crack)
        page.wait_for_timeout(700)
        if js("return !!document.querySelector('.next-show-low')"):
            js("document.querySelector('.next-show-low').click()"); page.wait_for_timeout(300)
        js("document.querySelectorAll('.next-tier').forEach(d=>d.open=true);document.querySelectorAll('.next-all').forEach(b=>b.click())"); page.wait_for_timeout(300)
        return js("""const r=document.querySelector('.next-row[data-rule="dcc2-on-path"]');if(!r)return null;
            return {tier:(r.closest('.next-tier')||{}).className||'',cmd:(r.querySelector('.next-cmd')||{}).textContent||'',text:r.textContent}""")
    r = dcc2_row(None)
    chk('DCC2 on a path, never laddered: MEDIUM "crack it first" with one rockyou run (the rules live on the ladder card)',
        r and r['tier'].endswith('next-med') and r['cmd'].endswith('/usr/share/wordlists/rockyou.txt') and '||' not in r['cmd'], str(r))
    r = dcc2_row('exhausted')
    chk('ladder exhausted on that hash: demoted to LOW, no command, says it is likely not the intended route',
        r and r['tier'].endswith('next-low') and not r['cmd'] and 'not the intended route' in r['text'], str(r))
    r = dcc2_row('cracked')
    chk('cracked: the crack move is gone', r is None, str(r))
    js("state.loot.creds=state.loot.creds.filter(c=>c.user!=='web_svc');save()")

    js("setPage('paths')"); page.wait_for_timeout(600)
    chk('page fits 960px', js("return document.documentElement.scrollWidth<=document.documentElement.clientWidth"))
    js("fetch('api/paths',{method:'DELETE',headers:apiHeaders()});state.paths={};save()"); page.wait_for_timeout(300)
    real = [e for e in errors if 'fonts.g' not in e]
    chk('no JS errors', not real, str(real[:3]))
chk.finish()
