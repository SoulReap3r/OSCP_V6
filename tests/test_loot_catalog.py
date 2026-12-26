#!/usr/bin/env python3
"""Loot catalog: the vault as sections (Pwn3d! wins, accounts,
crack-only, unresolved, bulk lists), one row per account with its
secrets and probe chips folded, a filter bar, a By-box view, NEW badges,
compact ⚡ ⛓ ✎ actions and a bulk bar for ticked rows."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pw import atlas, Checks

chk = Checks()
OLD = '2026-12-01T10:00:00.000Z'
with atlas(960, 1500) as (page, js, qsa, texts, attrs, errors):
    page.on('dialog', lambda d: d.accept('reuse') if d.type == 'prompt' else d.accept())
    js("""const old=arguments[0],now=new Date().toISOString();
      const pr=(host,proto,result)=>({host,hostname:host,proto,result,src:'test',t:old});
      state={version:2,active:0,workspaces:[
          {...fresh('DC01'),target:'10.0.0.1',role:'dc',domain:'corp.local'},
          {...fresh('MS01'),target:'10.0.0.2',role:'member',domain:'corp.local'},
          {...fresh('MS02'),target:'10.0.0.3',role:'member',domain:'corp.local'}],
        loot:{creds:[
          {user:'Administrator',secret:'11111111111111111111111111111111',kind:'ntlm',scope:'local',machine:'MS01',time:old,
            probes:[pr('MS01','smb','admin'),pr('MS01','wmi','admin'),pr('MS01','winrm','admin'),pr('MS02','smb','login')]},
          {user:'web_svc',secret:'Diamond1',kind:'password',scope:'domain',domain:'CORP',machine:'DC01',time:old,
            probes:[pr('MS01','smb','login'),pr('MS02','mssql','login'),pr('DC01','ldap','login'),pr('MS01','winrm','fail')]},
          {user:'web_svc',secret:'$DCC2$10240#web_svc#aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',kind:'dcc2',scope:'domain',domain:'CORP',machine:'MS01',time:old},
          {user:'celia',secret:'$DCC2$10240#celia#bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',kind:'dcc2',scope:'domain',domain:'CORP',machine:'MS01',time:old},
          {user:'cloudbase-init',secret:'22222222222222222222222222222222',kind:'ntlm',scope:'local',machine:'MS01',time:old},
          {user:'cloudbase-init',secret:'HboUH9pw',kind:'password',scope:'local',machine:'MS01',time:old},
          {user:'? (autologon)',secret:'7k8Xpw',kind:'password',scope:'local',machine:'MS01',time:old,note:'find the owner'},
          {user:'eric',secret:'EricPw1',kind:'password',scope:'domain',domain:'CORP',machine:'MS02',time:now},
          {user:'MS01$',secret:'33333333333333333333333333333333',kind:'ntlm',scope:'machine',machine:'MS01',time:old}],
          flags:[]},domainChecks:{},credVal:{},paths:{enabled:true}};
        try{localStorage.removeItem('oscp-atlas-loot-view');localStorage.removeItem('oscp-atlas-loot-open')}catch(e){}
        LOOT_UI.view=null;save();fields();setPage('loot');renderAll()""", OLD)
    page.wait_for_timeout(900)

    def secs():
        return js("return [...document.querySelectorAll('#loot-body .loot-list>.loot-cat')].map(d=>d.querySelector('summary').textContent)")
    def users(sel):
        return js("return [...document.querySelectorAll(arguments[0]+' tr[data-acct] .loot-user-name')].map(e=>e.textContent)", sel)
    def row(user, scope):
        return f"[...document.querySelectorAll('#loot-body tr[data-acct]')].find(r=>r.querySelector('.loot-user-name').textContent==='{user}'&&r.dataset.scope==='{scope}')"

    # ── sections ───────────────────────────────────────────────────────────────
    s = secs()
    chk('category view has one Accounts section between results and crack-only',
        [x.split(' ')[0] for x in s] == ['Pwn3d!', '🔑', '🔥', '❓', '📋'], str(s))
    chk('section titles count results, accounts, crack-only and unresolved entries',
        [x.rsplit(' ', 1)[-1] for x in s[:4]] == ['(1)', '(5)', '(2)', '(1)'], str(s))
    accounts = sorted(users('.loot-cat-accounts'))
    chk('Accounts includes local, domain and machine accounts once each',
        accounts == ['Administrator', 'MS01$', 'cloudbase-init', 'eric', 'web_svc'], str(accounts))
    def marked_accounts(badge):
        return js("""return [...document.querySelectorAll('.loot-cat-accounts tr[data-acct]')]
            .filter(r=>r.querySelector(arguments[0])).map(r=>r.querySelector('.loot-user-name').textContent)
            .sort()""", badge)
    chk('only domain accounts have the Domain badge', marked_accounts('.loot-domain-badge') == ['eric', 'web_svc'])
    chk('the service account also has the Service badge', marked_accounts('.loot-service-badge') == ['web_svc'])
    chk('crack-only section: both DCC2 hashes', sorted(users('.loot-cat-crack')) == ['celia', 'web_svc'], str(users('.loot-cat-crack')))
    chk('unresolved section holds the autologon row', users('.loot-cat-unres') == ['? (autologon)'])
    chk('bulk lists keep the AD set spray lists', js("return !!document.querySelector('.loot-cat-bulk .loot-group-ad .spray-block')"))

    # ── wins ───────────────────────────────────────────────────────────────────
    win = js("return [...document.querySelectorAll('.loot-win')].map(w=>w.textContent)")
    chk('wins: Administrator with where it is Pwn3d! and where it is only valid',
        len(win) == 1 and 'Administrator' in win[0] and 'MS01 · smb · wmi · winrm · Pwn3d!' in win[0] and 'MS02 · smb' in win[0]
        and 'MS02 · smb · Pwn3d!' not in win[0], str(win))
    js("document.querySelector('.loot-cat-accounts').open=false;document.querySelector('.loot-win-user').click()")
    page.wait_for_timeout(200)
    chk('clicking a win opens its section and flashes the full row',
        js("return document.querySelector('.loot-cat-accounts').open") and js(f"return {row('Administrator','local')}.classList.contains('loot-flash')"))

    # ── one row per account, secrets folded ────────────────────────────────────
    chk('web_svc password + DCC2 = one account row in Accounts', len([u for u in users('.loot-cat-accounts') if u == 'web_svc']) == 1)
    lines = js(f"return [...{row('web_svc','domain')}.querySelectorAll('.loot-sline')].map(l=>[l.hidden,l.querySelector('.loot-secret').textContent])")
    # secrets are masked until Reveal is pressed (the page is on screen during a proctored exam)
    chk('the primary (proved) secret line shows masked, the DCC2 is folded', lines[0] == [False, '••••••'] and lines[1][0] is True, str(lines))
    shown = js(f"const l={row('web_svc','domain')}.querySelector('.loot-sline');const b=[...l.querySelectorAll('button')].find(x=>x.textContent==='Reveal');"
               "b.click();const t=l.querySelector('.loot-secret').textContent;b.click();return [t,l.querySelector('.loot-secret').textContent]")
    chk('Reveal shows the proved secret, Hide masks it again', shown == ['Diamond1', '••••••'], str(shown))
    more = f"{row('web_svc','domain')}.querySelector('.loot-more')"
    chk('a "2 secrets ▸" toggle sits under it', js(f"return {more}.textContent") == '2 secrets ▸')
    js(f"{more}.click()")
    chk('the toggle unfolds the rest', js(f"return [...{row('web_svc','domain')}.querySelectorAll('.loot-sline')].every(l=>!l.hidden)"))
    js(f"{more}.click()")

    # ── probe chips past three fold ────────────────────────────────────────────
    chips = js(f"return [...{row('Administrator','local')}.querySelectorAll('.loot-probe')].map(c=>c.hidden)")
    chk('Administrator: three chips show, the fourth folds', chips == [False, False, False, True], str(chips))
    chk('admin chips come first', js(f"return [...{row('Administrator','local')}.querySelectorAll('.loot-probe')].slice(0,3).every(c=>c.classList.contains('is-admin'))"))
    cm = f"{row('Administrator','local')}.querySelector('.loot-chips-more')"
    chk('"+ 1 more ▸" unfolds the rest', js(f"return {cm}.textContent") == '+ 1 more ▸')
    js(f"{cm}.click()")
    chk('after the click every chip shows', js(f"return [...{row('Administrator','local')}.querySelectorAll('.loot-probe')].every(c=>!c.hidden)"))

    # ── autologon hint behind (?) ──────────────────────────────────────────────
    chk('the Winlogon reg queries are folded, not a box in the list',
        js("return document.querySelector('.loot-hint-row').hidden") is True)
    js("document.querySelector('.loot-hint-btn').click()")
    chk('(?) on the autologon row shows the reg queries',
        js("return !document.querySelector('.loot-hint-row').hidden&&document.querySelector('.loot-hint-row').textContent.includes('DefaultUserName')"))

    # ── compact actions, NEW ───────────────────────────────────────────────────
    acts = js(f"return [...{row('web_svc','domain')}.querySelectorAll('.loot-acts button')].map(b=>b.textContent)")
    chk('row actions are the compact ⚡ ⛓ ✎', acts == ['⚡', '⛓', '✎'], str(acts))
    chk('local rows get no ⛓', js(f"return !{row('Administrator','local')}.querySelector('.loot-paths-btn')"))
    chk('NEW only on the cred added in the last 30 minutes',
        js("return [...document.querySelectorAll('#loot-body tr[data-acct]')].filter(r=>r.querySelector('.loot-new')).map(r=>r.querySelector('.loot-user-name').textContent)") == ['eric'])

    # ── crack-only ─────────────────────────────────────────────────────────────
    st = js("return [...document.querySelectorAll('.loot-crack-row')].map(r=>[r.querySelector('.loot-user-name').textContent,r.classList.contains('is-cracked'),r.querySelector('.loot-crack-status').textContent])")
    chk('web_svc DCC2 greyed: "cracked → Diamond1"; celia not cracked yet',
        ['web_svc', True, 'cracked → Diamond1'] in st and ['celia', False, 'not cracked yet'] in st, str(st))
    js("[...document.querySelectorAll('.loot-crack-row')].find(r=>r.querySelector('.loot-user-name').textContent==='celia').querySelector('.loot-spray-btn').click()")
    page.wait_for_timeout(150)
    chk('⚡ on a crack row opens the hashcat ladder, no nxc',
        'hashcat -m 2100' in js("return document.querySelector('.loot-spray-row').textContent")
        and not js("return [...document.querySelectorAll('.loot-spray-row .cmd-code')].some(c=>c.textContent.startsWith('nxc'))"))

    # ── filters ────────────────────────────────────────────────────────────────
    def setf(cls, v):
        js(f"const s=document.querySelector('.loot-f-{cls}');s.value=arguments[0];s.dispatchEvent(new Event('{'input' if cls == 'q' else 'change'}'))", v)
        page.wait_for_timeout(150)
    setf('q', 'diamond')
    chk('search matches a secret: only web_svc rows stay', set(users('#loot-body')) == {'web_svc'}, str(users('#loot-body')))
    chk('the search box keeps focus-safe: it is still in the page', js("return document.querySelector('.loot-f-q').value") == 'diamond')
    chk('a "Filtered" note offers Clear', 'Filtered' in js("return document.querySelector('.loot-filter-note').textContent"))
    setf('q', '')
    setf('status', 'pwn3d')
    chk('Status Pwn3d! leaves only Administrator', set(users('#loot-body')) == {'Administrator'}, str(users('#loot-body')))
    setf('status', 'untested')
    chk('Status untested: cloudbase-init, eric, MS01$ (+ untested crack rows)',
        {'cloudbase-init', 'eric', 'MS01$'} <= set(users('#loot-body')) and 'Administrator' not in users('#loot-body'), str(users('#loot-body')))
    setf('status', '')
    setf('scope', 'local')
    chk('Scope local: no domain rows', 'web_svc' not in users('#loot-body') and 'Administrator' in users('#loot-body'))
    setf('scope', '')
    setf('type', 'dcc2')
    chk('Type DCC2: the crack section keeps both, the Accounts section empties',
        sorted(users('.loot-cat-crack')) == ['celia', 'web_svc'] and users('.loot-cat-accounts') == [], str(users('#loot-body')))
    setf('type', '')
    setf('box', 'MS02')
    chk('Box MS02: accounts from it or with a login on it (eric, Administrator, web_svc)',
        {'eric', 'Administrator', 'web_svc'} <= set(users('#loot-body')) and 'cloudbase-init' not in users('#loot-body'), str(users('#loot-body')))
    js("document.querySelector('.loot-filter-clear').click()"); page.wait_for_timeout(200)
    chk('Clear filters brings every row back', 'cloudbase-init' in users('#loot-body') and not js("return document.querySelector('.loot-f-box').value"))
    setf('sort', 'added')
    chk('Sort newest: eric first in Accounts', users('.loot-cat-accounts')[:1] == ['eric'], str(users('.loot-cat-accounts')))
    setf('sort', 'pwn3d')

    # ── By box ─────────────────────────────────────────────────────────────────
    js("document.querySelector('.loot-view-btn[data-view=\"box\"]').click()"); page.wait_for_timeout(200)
    bx = js("return [...document.querySelectorAll('.loot-cat-box')].map(d=>d.dataset.box)")
    chk('By box: one section per source box, in workspace order', bx == ['DC01', 'MS01', 'MS02'], str(bx))
    chk('By box keeps the wins and the bulk lists',
        js("return !!document.querySelector('.loot-cat-wins')&&!!document.querySelector('.loot-cat-bulk')"))
    chk('MS01 section holds its local accounts and its DCC2 rows',
        {'Administrator', 'cloudbase-init', 'web_svc', 'celia'} <= set(users('.loot-cat-box[data-box="MS01"]')), str(users('.loot-cat-box[data-box="MS01"]')))
    js("renderAll()"); page.wait_for_timeout(200)
    chk('the view choice is kept across renders', js("return document.querySelectorAll('.loot-cat-box').length") == 3
        and js("return localStorage.getItem('oscp-atlas-loot-view')") == 'box')
    js("document.querySelector('.loot-view-btn[data-view=\"category\"]').click()"); page.wait_for_timeout(200)

    # ── bulk bar ───────────────────────────────────────────────────────────────
    chk('no bulk bar until a row is ticked', js("return document.querySelector('.loot-bulk-bar').hidden") is True)
    js(f"{row('web_svc','domain')}.querySelector('input.loot-sel').click()")
    js(f"{row('Administrator','local')}.querySelector('input.loot-sel').click()")
    page.wait_for_timeout(100)
    chk('ticking rows shows the bar with the count of secrets',
        not js("return document.querySelector('.loot-bulk-bar').hidden") and js("return document.querySelector('.loot-bulk-n').textContent") == '☑ 3 secrets selected')
    js("window.__copied=null;copyText=(t)=>{window.__copied=t};document.querySelector('.loot-bulk-export').click()")
    out = js("return window.__copied") or ''
    chk('Export: user:secret lines, DOMAIN\\user for a domain cred',
        'CORP\\web_svc:Diamond1' in out.split('\n') and 'Administrator:11111111111111111111111111111111' in out.split('\n'), out)
    js("document.querySelector('.loot-bulk-target').value='10.0.0.3';document.querySelector('.loot-bulk-spray').click()")
    page.wait_for_timeout(150)
    sp = js("return [...document.querySelectorAll('.loot-bulk-panel .cmd-code')].map(c=>c.textContent)")
    chk('Spray all against MS02: domain cred aims at MS02 with -d, local cred with --local-auth',
        any(c.startswith("nxc smb 10.0.0.3 -u 'web_svc' -p 'Diamond1' -d") for c in sp)
        and any(c.startswith("nxc smb 10.0.0.3 -u 'Administrator' -H") and '--local-auth' in c for c in sp), str(sp[:6]))
    chk('the ticked DCC2 shows its crack ladder in the bulk panel, never an nxc line with it',
        not any('$DCC2$' in c and c.startswith('nxc') for c in sp) and any('hashcat -m 2100' in c for c in sp))
    js("document.querySelector('.loot-bulk-tag').click()"); page.wait_for_timeout(200)
    chk('Tag… adds the tag to every ticked secret', js("return state.loot.creds.filter(c=>(c.tags||[]).includes('reuse')).length") == 3)
    chk('the tag shows as a chip on the row', 'reuse' in js(f"return {row('web_svc','domain')}.querySelector('.loot-tags').textContent"))
    setf('q', 'reuse')
    chk('search finds by tag', set(users('#loot-body')) == {'web_svc', 'Administrator'}, str(users('#loot-body')))
    setf('q', '')
    n0 = js("return state.loot.creds.length")
    js("document.querySelector('.loot-bulk-del').click()"); page.wait_for_timeout(200)
    chk('Delete removes the ticked secrets after the confirm', js("return state.loot.creds.length") == n0 - 3
        and not js("return state.loot.creds.some(c=>c.user==='web_svc')"))
    chk('the bar hides once nothing is ticked', js("return document.querySelector('.loot-bulk-bar').hidden") is True)

    chk('no JS errors', not errors, str(errors[:3]))
chk.finish()
