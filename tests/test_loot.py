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
    chk('AD users_domain.txt holds domain-scope users + enumerated, no machine accounts',
        spray('ad', 'users_domain.txt') == ['eric', 'bob'], str(spray('ad', 'users_domain.txt')))
    chk('AD users_local.txt holds local-scope users', spray('ad', 'users_local.txt') == ['loose'], str(spray('ad', 'users_local.txt')))
    chk('passwords_domain.txt is every domain-scope cleartext', 'Pass1' in (spray('ad', 'passwords_domain.txt') or []))
    chk('hashes_domain.txt holds the NT half, and drops machine accounts',
        spray('ad', 'hashes_domain.txt') == ['31d6cfe0d16ae931b73c59d7e0c089c0'], str(spray('ad', 'hashes_domain.txt')))
    chk('a standalone section has no domain_users list', spray('sa', 'users_domain.txt') is None)
    chk('standalone local_users holds the SA cred', 'Administrator' in (spray('sa', 'users_local.txt') or []))

    # ── spray panel: nxc_plus + nxc fallback, aimed at the header Target IP ──────
    def panel(g):
        return js("return [...document.querySelectorAll('.loot-group-'+arguments[0]+' .loot-spray-panel .spray-cmd .cmd-code')].map(c=>c.textContent)", g)
    ad_panel = panel('ad')
    chk('spray panel has an nxc_plus line and a plain nxc fallback',
        any(c.startswith('nxc_plus') for c in ad_panel) and any(c.startswith('nxc smb') for c in ad_panel), str(ad_panel))
    chk('spray panel aims at the Target IP (current box), not a subnet',
        all('/24' not in c for c in ad_panel) and any('192.168.1.10' in c for c in ad_panel), str(ad_panel))
    chk('the spray panel offers a Download lists button', js("return document.querySelectorAll('.loot-spray-panel .spray-dl').length>=1"))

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
        "[NL$1 - 12/1/2026 10:00:00 AM]",
        "RID       : 000004a1 (1185)",
        "User      : CORP\\amy",
        "MsCacheV2 : bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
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
    chk('mimikatz lsadump::cache MsCacheV2 becomes a DCC2 cred with its domain', ['amy', 'dcc2', 'CORP'] in parsed, str(parsed))
    chk('the cache hash is stored in hashcat -m 2100 form', js("return lootParseDump(arguments[0]).find(c=>c.user==='amy').secret", DUMP) == '$DCC2$10240#amy#bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb')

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
    # autologon "Find the owner" hint
    hint = js("""const rows=[...document.querySelectorAll('#loot-body .loot-cred-table tbody tr')];
        const ar=rows.find(r=>r.querySelector&&r.querySelector('.loot-user')&&/autologon/.test(r.querySelector('.loot-user').textContent));
        const hr=ar&&ar.nextElementSibling;
        return hr&&hr.classList.contains('loot-hint-row')?[...hr.querySelectorAll('code.cmd-code')].map(c=>c.textContent):null""")
    chk('autologon row shows a Find-the-owner hint with the two Winlogon reg queries',
        hint and len(hint) == 2 and all('Winlogon' in c and 'reg query' in c for c in hint)
        and any('DefaultUserName' in c for c in hint) and any('DefaultDomainName' in c for c in hint), str(hint))
    chk('only autologon rows get the hint (one hint row on this import)',
        js("return document.querySelectorAll('#loot-body .loot-hint-row').length") == 1)
    real = [e for e in errors if 'fonts.g' not in e]
    chk('no JS errors after the MS01 import', not real, str(real[:3]))

    # ── v9: spray list pairs as the Active cred drive nxc/nxc_plus substitution ──
    js("""state={version:2,active:0,workspaces:[{...fresh('MS01'),target:'10.10.80.22',role:'member',domain:'corp.local'}],
          loot:{creds:[
            {user:'jdoe',secret:'Pw1',kind:'password',scope:'domain',machine:'MS01'},
            {user:'Administrator',secret:arguments[0],kind:'ntlm',scope:'local',machine:'MS01'},
            {user:'MS01$',secret:'ffffffffffffffffffffffffffffffff',kind:'ntlm',scope:'machine',machine:'MS01'}],
            flags:[],enumUsers:[]},domainChecks:{},credVal:{}};save();fields();renderAll()""", NT)
    page.wait_for_timeout(300)
    opts = js("return [...document.querySelectorAll('#cfg-cred optgroup[data-group=\"lists\"] option')].map(o=>o.value)")
    chk('Active cred has a Lists group with the four pairs', opts == ['L:du-pw', 'L:du-h', 'L:lu-h', 'L:lu-pw'], str(opts))
    js("const s=$('cfg-cred');s.value='L:du-pw';s.onchange()"); page.wait_for_timeout(200)
    chk('choosing a Lists pair stores it and clears the single active cred',
        js("return state.loot.spray") == 'du-pw' and js("return activeCred()") is None)
    out = js(r"""return sub("nxc smb $IP -u user -p '<PASS>'")""")
    chk('domain pair sprays the list files with -d <domain> and --continue-on-success',
        'users_domain.txt' in out and 'passwords_domain.txt' in out and 'corp.local' in out
        and '--continue-on-success' in out and '--local-auth' not in out, out)
    outp = js(r"""return sub("nxc_plus -t $IP -u user -p '<PASS>'")""")
    chk('nxc_plus lines are sprayed too, in nxc_plus syntax (-U/-P, --spray, no nxc-only flags)',
        outp.startswith('nxc_plus') and '-U users_domain.txt' in outp and '-P passwords_domain.txt' in outp
        and '--spray' in outp and '--continue-on-success' not in outp and '--local-auth' not in outp, outp)
    js("const s=$('cfg-cred');s.value='L:lu-h';s.onchange()"); page.wait_for_timeout(150)
    outpl = js(r"""return sub("nxc_plus -t $IP -u user -p '<PASS>' -d '<DOMAIN>'")""")
    chk('local+hash pair on nxc_plus: -U local_users, -H hashes_local, no -d, no --local-auth (it runs the local pass itself)',
        '-U users_local.txt' in outpl and '-H hashes_local.txt' in outpl and ' -d ' not in outpl
        and '--local-auth' not in outpl and '--spray' in outpl, outpl)
    js("const s=$('cfg-cred');s.value='L:du-pw';s.onchange()"); page.wait_for_timeout(150)
    js("const s=$('cfg-cred');s.value='L:lu-h';s.onchange()"); page.wait_for_timeout(200)
    outh = js(r"""return sub("nxc smb $IP -u user -p '<PASS>'")""")
    chk('local+hashes pair uses -H, local_users and --local-auth, no -d',
        'users_local.txt' in outh and '-H hashes_local.txt' in outh and '--local-auth' in outh and ' -d ' not in outh, outh)
    oute = js(r"""return sub("nxc smb $IP -u '' -p '' --shares")""")
    chk('a null-session enum line is left alone', 'users_' not in oute, oute)
    outx = js(r"""return sub("evil-winrm -i $IP -u '<USER>' -p '<PASS>'")""")
    chk('a non-nxc line is never sprayed', 'users_' not in outx, outx)
    lists = js("return buildSprayLists()")
    chk('Download lists builds the six scoped files, machine account excluded from hashes',
        'jdoe' in lists['users_domain.txt'] and 'Administrator' in lists['users_local.txt']
        and 'Pw1' in lists['passwords_domain.txt'] and lists['passwords_local.txt'] == []
        and len(lists['hashes_local.txt']) == 1 and lists['hashes_domain.txt'] == []
        and not any('ffff' in h for h in lists['hashes_local.txt'] + lists['hashes_domain.txt']), str(lists))
    js("setPage('loot');renderAll()"); page.wait_for_timeout(300)
    labs = js("return [...document.querySelectorAll('.loot-spray-panel .spray-cmd-lab')].map(e=>e.textContent)")
    chk('the spray panel is a collapsible with nxc_plus, an nxc fallback and a download button',
        js("return !!document.querySelector('.loot-spray-panel')") and 'nxc_plus' in labs
        and js("return !!document.querySelector('.loot-spray-panel .spray-dl')"), str(labs))
    js("const s=$('cfg-cred');s.value='';s.onchange()"); page.wait_for_timeout(200)
    chk('switching Active cred away from a list clears the spray pair', js("return state.loot.spray") == '')
    # a single hash cred: nxc_plus uses -H like nxc, not -p
    js("""state.loot.spray='';state.loot.creds=[{user:'celia',secret:arguments[0],kind:'ntlm',active:true,machine:'MS01'}];save();renderAll()""", NT)
    nxp = js(r"""return sub("nxc_plus -t $IP -u user -p '<PASS>'")""")
    chk('nxc_plus pass-the-hash: -H with the hash, no -p, for a single ntlm cred',
        '-H ' in nxp and '31d6cfe0d16ae931b73c59d7e0c089c0' in nxp and '-p ' not in nxp, nxp)
    nxc = js(r"""return sub("nxc smb $IP -u user -p '<PASS>'")""")
    chk('nxc and nxc_plus use the same hash flag', ('-H ' in nxc) and ('-H ' in nxp))
    js("setPage('loot');renderAll()"); page.wait_for_timeout(200)
    chk('with no list pair, the panel shows the single-cred hint',
        'Showing a single cred' in js("return document.querySelector('.loot-spray-panel p').textContent"))
    real = [e for e in errors if 'fonts.g' not in e]
    chk('no JS errors in the spray-list section', not real, str(real[:3]))

    # ── v9: Hash Formats pass-the-hash line never renders a password ─────────────
    HF = '.task-card[data-id="v3-ref-hashformats"]'
    def px():
        return js("""return [...document.querySelectorAll('""" + HF + """ code.cmd-code')].map(c=>c.textContent).find(t=>t.includes('impacket-psexec'))||''""")
    js("""state={version:2,active:0,workspaces:[{...fresh('MS01'),target:'10.0.0.9',domain:'corp.local',role:'member'}],
          loot:{creds:[{user:'celia',secret:arguments[0],kind:'ntlm',scope:'domain',machine:'MS01',active:true}],flags:[]},
          domainChecks:{},credVal:{}};save();fields();phase='Reference: Hash Formats';setPage('checklist');renderAll();
          document.querySelector('""" + HF + """').classList.remove('collapsed');renderAll()""", NT)
    page.wait_for_timeout(400)
    p = px()
    chk('psexec is the -hashes pass-the-hash form, no password', '-hashes :' in p and '31d6cfe0d16ae931b73c59d7e0c089c0' in p and 'password' not in p, p)
    cnt = js("""return [...document.querySelectorAll('""" + HF + """ summary')].map(s=>s.textContent).find(t=>t.startsWith('Commands'))""")
    chk('the Commands count is 3 (single-target psexec is not fanned out per cred)', cnt == 'Commands (3)', cnt)
    js("""state.loot.creds=[{user:'celia',secret:'Summer2025',kind:'password',scope:'domain',machine:'MS01',active:true}];save();renderAll();
          document.querySelector('""" + HF + """').classList.remove('collapsed');renderAll()""")
    page.wait_for_timeout(300)
    chk('a password cred leaves <NTHASH> visible, never a password', '<NTHASH>' in px() and 'Summer2025' not in px())
    js("""state.loot.creds=[{user:'celia',secret:arguments[0],kind:'ntlm',scope:'domain',machine:'MS01'}];state.loot.spray='du-h';save();renderAll();
          document.querySelector('""" + HF + """').classList.remove('collapsed');renderAll()""", NT)
    page.wait_for_timeout(300)
    chk('list pair active: psexec takes the first ntlm cred for the scope', '31d6cfe0d16ae931b73c59d7e0c089c0' in px() and 'celia' in px())
    js("""state.loot.creds=[];save();renderAll();document.querySelector('""" + HF + """').classList.remove('collapsed');renderAll()""")
    page.wait_for_timeout(300)
    chk('list pair, no matching cred: visible <USER>/<NTHASH> placeholders, never user:password', '<NTHASH>' in px() and '<USER>' in px() and 'user:password' not in px())
    # Exam mode hides the alternatives, keeps the 3 commands
    js("localStorage.setItem('oscp-atlas-mode','exam')"); page.reload(); page.wait_for_timeout(1200)
    js("""state={version:2,active:0,workspaces:[fresh('MS01')],loot:{creds:[],flags:[]}};save();
          phase='Reference: Hash Formats';setPage('checklist');renderAll();
          document.querySelector('""" + HF + """').classList.remove('collapsed');renderAll()""")
    page.wait_for_timeout(400)
    exam = js("""const c=document.querySelector('""" + HF + """');
        return {codes:c.querySelectorAll('code.cmd-code').length,
                alts:[...c.querySelectorAll('summary')].some(s=>/Alternative tools/.test(s.textContent))}""")
    chk('Exam mode: the 3 commands render and the alternatives are hidden (not lost)', exam['codes'] == 3 and not exam['alts'], str(exam))
    js("localStorage.setItem('oscp-atlas-mode','reference')"); page.reload(); page.wait_for_timeout(1000)
    ref = js("""state={version:2,active:0,workspaces:[fresh('MS01')],loot:{creds:[],flags:[]}};save();
        phase='Reference: Hash Formats';setPage('checklist');renderAll();
        const c=document.querySelector('""" + HF + """');c.classList.remove('collapsed');renderAll();
        return [...c.querySelectorAll('summary')].some(s=>/Alternative tools & fallbacks \\(17\\)/.test(s.textContent))""")
    chk('Reference mode brings the 17 alternatives back', ref)
    real = [e for e in errors if 'fonts.g' not in e]
    chk('no JS errors in the hash-formats section', not real, str(real[:3]))

    # ── v9: AD "Pass-the-hash & hash cracking" keeps user + hash from one cred ──
    PH = '.task-card[data-id="v3-ad-6"]'
    def ph_cmds():
        return js("""return [...document.querySelectorAll('""" + PH + """ code.cmd-code')].map(c=>c.textContent)""")
    js("""state={version:2,active:0,workspaces:[{...fresh('MS01'),target:'10.0.0.9',domain:'corp.local',role:'member'}],
          loot:{creds:[{user:'Administrator',secret:'Adm1nPw!',kind:'password',scope:'local',machine:'MS01'},
                       {user:'celia.almeda',secret:'aad3b435b51404eeaad3b435b51404ee:e728ecbadfb02f51ce8eed753f3ff3fd',kind:'ntlm',scope:'domain',machine:'MS01',active:true}],flags:[]},
          domainChecks:{},credVal:{}};save();fields();phase='AD Set: 6 Spray & Paths';setPage('checklist');renderAll();
          document.querySelector('""" + PH + """').classList.remove('collapsed');renderAll()""")
    page.wait_for_timeout(400)
    cmds = ph_cmds()
    pth = [c for c in cmds if 'e728ecbadfb02f51ce8eed753f3ff3fd' in c]
    chk('every line carrying celia\'s hash names celia, never Administrator',
        pth and all('celia.almeda' in c and 'Administrator' not in c for c in pth), str(pth))
    hc = [c for c in cmds if 'hashcat -m 1000 nt.txt' in c]
    chk('the crack line: both scoped hash lists through the whole ladder - rockyou || best66 -O || rockyou-30000 -O',
        len(hc) == 1 and hc[0].startswith('cat hashes_*.txt | sort -u > nt.txt && ( hashcat -m 1000 nt.txt /usr/share/wordlists/rockyou.txt || ')
        and '-r /usr/share/hashcat/rules/best66.rule -O ||' in hc[0] and hc[0].endswith('-r /usr/share/hashcat/rules/rockyou-30000.rule -O )'), str(hc))
    js("""state.loot.creds.forEach(c=>c.active=c.user==='Administrator');save();renderAll();
          document.querySelector('""" + PH + """').classList.remove('collapsed');renderAll()""")
    page.wait_for_timeout(300)
    ps = next((c for c in ph_cmds() if c.startswith('impacket-psexec -hashes')), '')
    chk('a password cred: psexec PtH shows <NTHASH>, never another cred\'s hash',
        '<NTHASH>' in ps and 'e728' not in ps, ps)
    chk('the card says a local hash only works on its own box',
        'LOCAL account hash only works on its own box' in js("""return document.querySelector('""" + PH + """').textContent"""))
    # ── v9: spray blocks lead with nxc_plus, plain nxc as fallback ───────────────
    PS = '.task-card[data-id="v3-ad-5"]'
    js("""state={version:2,active:0,workspaces:[{...fresh('DC01'),target:'10.0.0.1',domain:'corp.local',role:'dc'},
          {...fresh('MS01'),target:'10.0.0.2',domain:'corp.local',role:'member'}],
          loot:{creds:[{user:'celia.almeda',secret:'Cel1aPw!',kind:'password',scope:'domain',machine:'MS01',active:true}],flags:[]},
          domainChecks:{},credVal:{}};save();fields();phase='AD Set: 6 Spray & Paths';setPage('checklist');renderAll();
          document.querySelector('""" + PS + """').classList.remove('collapsed');renderAll()""")
    page.wait_for_timeout(400)
    sp = js("""return [...document.querySelectorAll('""" + PS + """ code.cmd-code')].map(c=>c.textContent)""")
    secs = js("""return [...document.querySelectorAll('""" + PS + """ .wf-section')].map(e=>e.textContent)""")
    chk('Password spraying: DOMAIN SPRAY, LOCAL SPRAY, then SPRAY PATTERNS sections', secs == ['DOMAIN SPRAY', 'LOCAL SPRAY', 'SPRAY PATTERNS'], str(secs))
    chk('SPRAY PATTERNS: users x one password, one user x passwords.txt, users x passwords - IP and values filled, list files literal',
        "nxc smb 10.0.0.1 -u users.txt -p 'Cel1aPw!' --continue-on-success" in sp
        and "nxc smb 10.0.0.1 -u 'celia.almeda' -p passwords.txt --continue-on-success" in sp
        and "nxc smb 10.0.0.1 -u users.txt -p passwords.txt --continue-on-success" in sp, str(sp[-3:]))
    dp = next((c for c in sp if c.startswith('nxc_plus -t 10.0.0.1')), '')
    dn = next((c for c in sp if c.startswith('nxc smb 10.0.0.1 -u users_domain.txt') and 'Password123' not in c), '')
    chk('Password spraying: nxc_plus is the domain spray, plain nxc folded under it',
        sp.index(dp) < sp.index(dn) and js("""return !!document.querySelector('""" + PS + """ .wf-fold code.cmd-code, """ + PS + """ details code.cmd-code')"""), str(sp[:4]))
    chk('the spray pairs the Active cred password (<PASS>), not a hardcoded guess',
        "'Cel1aPw!'" in dp and "'Cel1aPw!'" in dn, str([dp, dn]))
    kb = next((c for c in sp if c.startswith('kerbrute passwordspray')), '')
    chk('kerbrute sprays the Active cred password too', "'Cel1aPw!'" in kb and 'Password123' not in kb, kb)
    chk('spray lines name users_domain.txt where they run (no ~/loot/ path)',
        'users_domain.txt' in dp and 'users_domain.txt' in dn and not any('~/loot/' in c for c in sp), str([c for c in sp if '~/loot/' in c]))
    chk('one guess line survives, no repeats', sum("'Password123!'" in c for c in sp) == 1 and len(sp) == len(set(sp)), str(sp))
    chk('LOCAL SPRAY: lockout check, password spray and hash spray with --local-auth',
        any(c == "nxc smb 10.0.0.2 -u Administrator -p '' --local-auth" or c.startswith("nxc smb ") and "-u Administrator -p '' --local-auth" in c for c in sp)
        and any('-p passwords_local.txt --local-auth' in c for c in sp) and any('-H hashes_local.txt --local-auth' in c for c in sp), str(sp))
    js("state.loot.spray='du-pw';save();renderAll()"); page.wait_for_timeout(300)
    sp2 = js("""return [...document.querySelectorAll('""" + PS + """ code.cmd-code')].map(c=>c.textContent)""")
    chk('a domain list pair leaves the policy read and the LOCAL SPRAY lists alone',
        any(c.endswith('--pass-pol') and '~/loot' not in c for c in sp2) and any('-p passwords_local.txt --local-auth' in c for c in sp2)
        and any(c.startswith('nxc_plus -t 10.0.0.1 -U users_domain.txt -P passwords_domain.txt') for c in sp2), str(sp2))
    chk('a list pair leaves the SPRAY PATTERNS on their own users.txt / passwords.txt',
        "nxc smb 10.0.0.1 -u users.txt -p '<PASS>' --continue-on-success" in sp2
        and "nxc smb 10.0.0.1 -u '<USER>' -p passwords.txt --continue-on-success" in sp2
        and "nxc smb 10.0.0.1 -u users.txt -p passwords.txt --continue-on-success" in sp2, str(sp2[-3:]))
    js("state.loot.spray='';save();renderAll()")
    csv = js(r"""return sub('nxc_plus -t $ALL_IPS_CSV -u x -p y')""")
    chk('$ALL_IPS_CSV gives nxc_plus one comma-separated -t', '-t 10.0.0.1,10.0.0.2 ' in csv, csv)
    real = [e for e in errors if 'fonts.g' not in e]
    chk('no JS errors in the spray-block section', not real, str(real[:3]))
    # ── v9: Kerberoasting covers the whole technique ─────────────────────────────
    KR = '.task-card[data-id="v3-ad-3"]'
    js("""state={version:2,active:0,workspaces:[{...fresh('DC01'),target:'10.0.0.1',domain:'corp.local',role:'dc'}],
          loot:{creds:[{user:'eric',secret:'Pw1!',kind:'password',scope:'domain',machine:'DC01',active:true}],flags:[]},
          domainChecks:{},credVal:{}};save();fields();phase='AD Set: 6 Spray & Paths';setPage('checklist');renderAll();
          document.querySelector('""" + KR + """').classList.remove('collapsed');renderAll()""")
    page.wait_for_timeout(400)
    kr = js("""const c=document.querySelector('""" + KR + """');
        return {secs:[...c.querySelectorAll('.wf-section')].map(e=>e.textContent),
          all:[...c.querySelectorAll('.cmd-block')].map(b=>(b.querySelector('code.cmd-code')||{}).textContent||b.textContent),
          links:[...c.querySelectorAll('.step-links .rl-btn')].map(b=>b.textContent),
          callout:(c.querySelector('.cmd-callout')||{}).textContent||'', text:c.textContent}""")
    chk('Kerberoasting: REQUEST, CRACK, ONCE CRACKED, SERVICE ACCOUNT TYPES in order',
        kr['secs'] == ['REQUEST', 'CRACK', 'ONCE CRACKED', 'SERVICE ACCOUNT TYPES'], str(kr['secs']))
    ladder = [c for c in kr['all'] if c.startswith('hashcat -m 13100 kerberoast.txt /usr/share/wordlists/rockyou.txt')]
    chk('crack ladder: rockyou, best66 -O, rockyou-30000 -O - each its own line, in order, nothing past it',
        len(ladder) == 3 and '-r' not in ladder[0] and ladder[1].endswith('/usr/share/hashcat/rules/best66.rule -O')
        and ladder[2].endswith('/usr/share/hashcat/rules/rockyou-30000.rule -O'), str(ladder))
    chk('no OneRule download or run left on the card', not any('OneRule' in c or 'wget' in c for c in kr['all']))
    chk('the last rung carries the OffSec wrong-path note',
        "re-examine the attack path - this hash is likely not the intended route" in kr['text'])
    import re as _re, os as _os
    rules = [m for c in ladder for m in _re.findall(r'-r (\S+)', c)]
    chk('every rule file on the card exists on this Kali', rules and all(_os.path.exists(_os.path.expanduser(r)) for r in rules), str(rules))
    chk('the Exhausted + Recovered 1/2 note sits on the crack line', 'Recovered: 1/2' in kr['callout'], kr['callout'])
    chk('the request keeps the CCache-not-found and clock-skew notes',
        'CCache file is not found' in kr['text'] and 'KRB_AP_ERR_SKEW' in kr['text'])
    chk('once cracked: Loot, then an nxc_plus spray, then BloodHound',
        'add it to Loot as a domain cred' in kr['text'] and any(c.startswith('nxc_plus') for c in kr['all'])
        and 'BloodHound collection →' in kr['links'], str(kr['links']))
    chk('service-account types link to MSSQL exploitation and SeBackup, not a copy of their commands',
        'MSSQL exploitation (xp_cmdshell) →' in kr['links'] and 'SeBackupPrivilege exploitation →' in kr['links']
        and not any('xp_cmdshell' in c and c.startswith(('EXEC','enable_')) for c in kr['all']), str(kr['links']))
    js("""[...document.querySelectorAll('""" + KR + """ .step-links .rl-btn')].find(b=>b.textContent.startsWith('MSSQL exploitation')).click()""")
    page.wait_for_timeout(600)
    chk('the MSSQL link opens the MSSQL exploitation card', js("return phase") == 'Standalone: Service Exploitation', js("return phase"))
    real = [e for e in errors if 'fonts.g' not in e]
    chk('no JS errors on the Kerberoasting card', not real, str(real[:3]))
chk.finish()
