#!/usr/bin/env python3
"""Loot page (v9): standalone and AD set kept apart, creds carry an auto scope,
rows merge by user+scope, a dump importer parses mimikatz / secretsdump / nxc,
and the spray lists and nxc spray panel build themselves."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pw import atlas, Checks

chk = Checks()
NT = 'aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0'
SVC_NT = 'aad3b435b51404ee aad3b435b51404ee'.replace(' ', '') + ':5f4dcc3b5aa765d61d8327deb882cf99'
with atlas(960, 1500) as (page, js, qsa, texts, attrs, errors):
    js("""state={version:2,active:0,workspaces:[
          {...fresh('SA1'),target:'192.168.1.10'},
          {...fresh('DC01'),target:'10.10.1.1',role:'dc',domain:'corp.local'},
          {...fresh('MS01'),target:'10.10.1.2',role:'member',domain:'corp.local'}],
        loot:{creds:[
          {user:'eric',secret:'Pass1',kind:'password',machine:'MS01',works:'MS01',via:'WinRM 5985',domain:'corp'},
          {user:'eric',secret:arguments[0],kind:'ntlm',machine:'MS01',domain:'corp'},
          {user:'Administrator',secret:arguments[0],kind:'ntlm',machine:'SA1',works:'SA1'},
          {user:'MS01$',secret:arguments[0],kind:'ntlm',machine:'MS01'},
          {user:'loose',secret:'x',kind:'password',machine:'',works:''}],
          flags:[],enumUsers:['bob','DC01$']},domainChecks:{},
        credVal:{}};state.credVal['eric\\u0000Pass1']={DC01:{s:'valid'}};
        save();fields();setPage('loot');renderAll()""", NT)
    page.wait_for_timeout(800)

    # ── sections ────────────────────────────────────────────────────────────
    groups = js("return [...document.querySelectorAll('#loot-body .loot-group')].map(d=>d.dataset.group)")
    chk('two sections, standalone first when on a standalone box', groups == ['sa', 'ad'], str(groups))

    # ── scope auto-set ───────────────────────────────────────────────────────
    chk('machine account ($) gets machine scope', js("return lootScope(state.loot.creds.find(c=>c.user==='MS01$'))") == 'machine')
    chk("a cred whose domain matches the box domain's NETBIOS gets domain scope",
        js("return lootScope(state.loot.creds.find(c=>c.user==='eric'))") == 'domain')
    chk('a cred with no domain is local', js("return lootScope(state.loot.creds.find(c=>c.user==='Administrator'))") == 'local')

    # ── merged rows: eric's password + hash share one row ─────────────────────
    def ad_rows():
        return js("return [...document.querySelectorAll('.loot-group-ad .loot-cred-table tbody tr:not(.loot-box-row)')].length")
    chk('eric password+hash merge into one AD row (not two)',
        js("""return [...document.querySelectorAll('.loot-group-ad .loot-cred-table tbody tr:not(.loot-box-row)')]
               .filter(r=>r.querySelector('.loot-user').textContent.includes('eric')).length""") == 1)
    chk("eric's row stacks two secret lines (the password and the hash)",
        js("""const r=[...document.querySelectorAll('.loot-group-ad .loot-cred-table tbody tr:not(.loot-box-row)')]
               .find(r=>r.querySelector('.loot-user').textContent.includes('eric'));
               return r.querySelectorAll('.loot-sline').length""") == 2)

    # ── scope dropdown ─────────────────────────────────────────────────────────
    chk('every data row has a Scope dropdown', js("return document.querySelectorAll('.loot-cred-table .loot-scope-sel').length>0"))
    js("""const r=[...document.querySelectorAll('.loot-group-ad tr')].find(r=>r.querySelector&&r.querySelector('.loot-user')&&r.querySelector('.loot-user').textContent.includes('eric'));
          const s=r.querySelector('.loot-scope-sel');s.value='local';s.dispatchEvent(new Event('change'))""")
    page.wait_for_timeout(300)
    chk('changing the Scope dropdown writes scope to every secret in the row',
        js("return state.loot.creds.filter(c=>c.user==='eric').every(c=>c.scope==='local')"))
    js("""const r=[...document.querySelectorAll('.loot-group-ad tr')].find(r=>r.querySelector&&r.querySelector('.loot-user')&&r.querySelector('.loot-user').textContent.includes('eric'));
          const s=r.querySelector('.loot-scope-sel');s.value='domain';s.dispatchEvent(new Event('change'))""")
    page.wait_for_timeout(300)

    # ── spray lists ────────────────────────────────────────────────────────────
    def spray(g, name):
        return js("""const b=[...document.querySelectorAll('#loot-body .loot-group-'+arguments[0][0]+' .spray-block')]
            .find(x=>x.querySelector('.spray-name').textContent.startsWith(arguments[0][1]));
            return b?b.querySelector('pre').textContent.split('\\n').filter(x=>x):null""", [g, name])
    chk('AD domain_users.txt holds domain-scope users + enumerated, no machine accounts',
        spray('ad', 'domain_users.txt') == ['eric', 'bob'], str(spray('ad', 'domain_users.txt')))
    chk('AD local_users.txt holds local-scope users', spray('ad', 'local_users.txt') == ['loose'], str(spray('ad', 'local_users.txt')))
    chk('passwords.txt is every cleartext secret', 'Pass1' in (spray('ad', 'passwords.txt') or []))
    chk('hashes.txt holds the NT half, and drops machine accounts',
        spray('ad', 'hashes.txt') == ['31d6cfe0d16ae931b73c59d7e0c089c0'], str(spray('ad', 'hashes.txt')))
    chk('a standalone section has no domain_users list', spray('sa', 'domain_users.txt') is None)
    chk('standalone local_users holds the SA cred', 'Administrator' in (spray('sa', 'local_users.txt') or []))

    # ── spray panel: filled nxc commands ───────────────────────────────────────
    def panel(g):
        return js("return [...document.querySelectorAll('.loot-group-'+arguments[0]+' .spray-cmd .cmd-code')].map(c=>c.textContent)", g)
    ad_panel = panel('ad')
    chk('AD spray panel has a lockout check against the DC IP', any('--pass-pol' in c and '10.10.1.1' in c for c in ad_panel), str(ad_panel))
    chk('AD domain spray fills -d with the domain and uses domain_users.txt',
        any('domain_users.txt' in c and '-d corp.local' in c for c in ad_panel), str(ad_panel))
    chk('AD local spray uses local_users.txt with --local-auth', any('local_users.txt' in c and '--local-auth' in c for c in ad_panel))
    sa_panel = panel('sa')
    chk('standalone spray panel is local only (no domain spray, no DC)', not any('--pass-pol' in c or '-d ' in c for c in sa_panel), str(sa_panel))
    chk('standalone spray targets the other standalone IPs', any('192.168.1.10' in c for c in sa_panel), str(sa_panel))

    # ── the dump parser ────────────────────────────────────────────────────────
    DUMP = "\n".join([
        "SMB  10.10.1.2  445  MS01  Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::",
        "SMB  10.10.1.2  445  MS01  svc_backup:1001:aad3b435b51404eeaad3b435b51404ee:5f4dcc3b5aa765d61d8327deb882cf99:::",
        "SMB  10.10.1.2  445  MS01  Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::",
        "SMB  10.10.1.2  445  MS01  DWM-1:1002:aad3b435b51404eeaad3b435b51404ee:00112233445566778899aabbccddeeff:::",
        "\t * Username : jdoe",
        "\t * Domain   : CORP",
        "\t * NTLM     : 11112222333344445555666677778888",
        "\t * Username : jdoe",
        "\t * Domain   : CORP",
        "\t * Password : Summer2024!",
        r"Secret  : _SC_SQLSvc / service 'SQLSvc' with username : .\sqlsvc",
        "cur/text: P@ssSvc1",
        "Secret  : DefaultPassword",
        "cur/text: AutoLogon99",
        "CORP/jim:$DCC2$10240#jim#aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ])
    parsed = js("return lootParseDump(arguments[0]).map(c=>[c.user,c.kind,c.domain])", DUMP)
    pset = {tuple(x) for x in parsed}
    chk('SAM line with a real NT hash is parsed', ['svc_backup', 'ntlm', ''] in parsed, str(parsed))
    chk('the empty-password (31d6...) Administrator is dropped', not any(p[0] == 'Administrator' for p in parsed))
    chk('Guest, DWM-* and other noise accounts are skipped', not any(p[0] in ('Guest', 'DWM-1') for p in parsed), str(parsed))
    chk('mimikatz NTLM is parsed with its domain', ['jdoe', 'ntlm', 'CORP'] in parsed)
    chk('mimikatz cleartext password is parsed', ['jdoe', 'password', 'CORP'] in parsed)
    chk('a _SC_ service secret attaches to its account, never a service-named row', any(p[0] == 'sqlsvc' and p[1] == 'password' for p in parsed) and not any('(service)' in p[0] for p in parsed), str(parsed))
    chk('DefaultPassword becomes the autologon cred', any(p[0] == '? (autologon)' for p in parsed))
    chk('DCC2 line is parsed', ['jim', 'dcc2', 'CORP'] in parsed)

    # ── importing folds into the vault, scoped and deduped ─────────────────────
    before = js("return state.loot.creds.length")
    added = js("return lootApplyDump(arguments[0],'MS01')", DUMP)
    page.wait_for_timeout(400)
    chk('import adds the recognised creds', added > 0 and js("return state.loot.creds.length") == before + added)
    chk('re-importing the same dump adds nothing (dedupe)', js("return lootApplyDump(arguments[0],'MS01')", DUMP) == 0)
    chk('an imported CORP account is scoped domain',
        js("return lootScope(state.loot.creds.find(c=>c.user==='jdoe'))") == 'domain')
    chk('the autologon cred carries a note', js("return !!(state.loot.creds.find(c=>c.user==='? (autologon)')||{}).note"))

    # ── add form still records the service ─────────────────────────────────────
    js("""document.querySelector('.loot-add').open=true;
          document.querySelector('.loot-form input').value='zed';
          document.querySelectorAll('.loot-form input')[1].value='pw';
          document.querySelector('.loot-form .loot-via-in').value='SMB 445';
          document.querySelector('.loot-form>button').click()"""); page.wait_for_timeout(400)
    chk('the add form records the service', js("return state.loot.creds.slice(-1)[0].via") == 'SMB 445')

    chk('page fits 960px without sideways scroll', js("return document.documentElement.scrollWidth<=document.documentElement.clientWidth"))
    real = [e for e in errors if 'fonts.g' not in e]
    chk('no JS errors', not real, str(real[:3]))

    # ── v9 fix pass: real MS01 mimikatz output into a clean Loot ────────────────
    MS01 = "\n".join([
        "\t * Username : Eric.Wallows",
        "\t * Domain   : CORP",
        "\t * NTLM     : 1111111111111111aaaaaaaaaaaaaaaa",
        "\t * Username : Eric.Wallows",
        "\t * Domain   : CORP",
        "\t * Password : EricAutumn2025!",
        "\t * Username : celia.almeda",
        "\t * Domain   : CORP",
        "\t * NTLM     : 2222222222222222bbbbbbbbbbbbbbbb",
        "\t * Username : cloudbase-init",
        "\t * Domain   : MS01",
        "\t * Password : cloudbase-init",
        "\t * Username : MS01$",
        "\t * Domain   : CORP",
        "\t * NTLM     : 3333333333333333cccccccccccccccc",
        "\t kerberos :",
        "\t * Username : ms01$",
        "\t * Domain   : CORP.LOCAL",
        "\t * Password : 0a 53 d4 1f ab cd ef 01 23 45 67 89 ab cd ef 01 23 45 67 89",
        "RID  : 000001f4 (500)",
        "User : Administrator",
        "  Hash NTLM: 4444444444444444dddddddddddddddd",
        "RID  : 000003e8 (1000)",
        "User : cloudbase-init",
        "  Hash NTLM: 5555555555555555eeeeeeeeeeeeeeee",
        r"Secret  : _SC_SvcLocal / service 'SvcLocal' with username : .\svc_local",
        "cur/text: SvcLocalP@ss1",
        r"Secret  : _SC_SvcDom / service 'SvcDom' with username : CORP\svc_dom",
        "cur/text: SvcDomP@ss2",
        "old/text: SvcDomOldPass",
        "Secret  : _SC_NoAcct",
        "cur/text: ShouldBeSkipped",
        "Secret  : DefaultPassword",
        "cur/text: AutoLogonPw",
    ])
    js("""state={version:2,active:0,workspaces:[{...fresh('MS01'),target:'10.10.80.22',role:'member',domain:'corp.local'}],
          loot:{creds:[{user:'celia.almeda',secret:'CeliaManualPw',kind:'password',machine:'MS01',scope:'local'}],flags:[]},
          domainChecks:{},credVal:{}};save();fields();setPage('loot');renderAll()""")
    page.wait_for_timeout(300)
    n = js("return lootApplyDump(arguments[0],'MS01')", MS01)
    page.wait_for_timeout(300)
    rows = js("""const c=state.loot.creds;const by={};c.forEach(x=>{const k=x.user.toLowerCase().replace(/\\$$/,'')+'|'+lootScope(x);(by[k]=by[k]||[]).push(x)});
                 return Object.entries(by).map(([k,v])=>[k,v.map(x=>[x.kind,x.secret,x.scope,x.note||''])])""")
    users = js("return state.loot.creds.map(c=>c.user)")
    chk('no row is named after a service or _SC_', not any('(service)' in u or '_SC_' in u for u in users), str(users))
    def scope_of(user):
        return js("const c=state.loot.creds.find(c=>c.user.toLowerCase()===arguments[0]);return c?lootScope(c):null", user.lower())
    chk('Eric.Wallows is domain', scope_of('Eric.Wallows') == 'domain')
    chk('celia.almeda is domain and appears once (manual local merged up)',
        scope_of('celia.almeda') == 'domain' and len([r for r in rows if r[0].startswith('celia')]) == 1, str([r for r in rows if 'celia' in r[0]]))
    chk('MS01$ is machine with NTLM only (kerberos hex dropped)',
        scope_of('MS01$') == 'machine' and js("return state.loot.creds.filter(c=>c.user==='MS01$').every(c=>c.kind==='ntlm')")
        and not js("return state.loot.creds.some(c=>/^(?:[0-9a-f]{2} ){6,}/i.test(c.secret))"))
    chk('cloudbase-init keeps its NTLM but the secret==username cleartext is gone',
        js("return state.loot.creds.some(c=>c.user==='cloudbase-init'&&c.kind==='ntlm')")
        and not js("return state.loot.creds.some(c=>c.secret==='cloudbase-init')"))
    chk('svc_local attached as a local account, svc_dom as domain',
        scope_of('svc_local') == 'local' and scope_of('svc_dom') == 'domain', str([u for u in users if 'svc' in u]))
    chk('SAM accounts stay local even after a domain block (Administrator, cloudbase-init)',
        scope_of('Administrator') == 'local' and scope_of('cloudbase-init') == 'local')
    chk('the _SC_ with no usable account is skipped (ShouldBeSkipped not imported)',
        not js("return state.loot.creds.some(c=>c.secret==='ShouldBeSkipped')"))
    chk('the old/text password is kept and flagged old',
        js("return state.loot.creds.some(c=>c.secret==='SvcDomOldPass'&&/old/i.test(c.note||''))"))
    chk('a clean import yields roughly ten rows, no service rows', 7 <= len(rows) <= 12, str(len(rows)) + ' rows: ' + str([r[0] for r in rows]))
    real = [e for e in errors if 'fonts.g' not in e]
    chk('no JS errors after the MS01 import', not real, str(real[:3]))
chk.finish()
