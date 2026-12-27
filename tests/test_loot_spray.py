#!/usr/bin/env python3
"""Loot spray (v9): scope-split lists, no "?" placeholders in user lists,
crack-only secrets (DCC2 / Kerberos) never become nxc lines, domain creds
spray the DC with -d and local creds sweep with --local-auth, a SAM
Administrator stays apart from the domain-cached one, and cloudbase-init
cleartexts carry a volatile warning. Data shaped like the MS01 run, fake values."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pw import atlas, Checks

chk = Checks()
LM = 'aad3b435b51404eeaad3b435b51404ee'
with atlas(960, 1500) as (page, js, qsa, texts, attrs, errors):
    js("""state={version:2,active:0,workspaces:[
          {...fresh('MS01'),target:'192.168.50.141',role:'member',domain:'oscp.exam'},
          {...fresh('DC01'),target:'10.10.50.140',role:'dc',domain:'oscp.exam'}],
        loot:{creds:[
          {user:'celia.almeda',secret:arguments[0]+':11111111111111111111111111111111',kind:'ntlm',domain:'OSCP',machine:'MS01'},
          {user:'Administrator',secret:arguments[0]+':22222222222222222222222222222222',kind:'ntlm',domain:'',scope:'domain',machine:'MS01'},
          {user:'Administrator',secret:'$DCC2$10240#Administrator#33333333333333333333333333333333',kind:'dcc2',domain:'OSCP',machine:'MS01'},
          {user:'web_svc',secret:'$DCC2$10240#web_svc#44444444444444444444444444444444',kind:'dcc2',domain:'OSCP',machine:'MS01'},
          {user:'sql_svc',secret:'$krb5tgs$23$*sql_svc$OSCP.EXAM$oscp.exam/sql_svc*$aa$bb',kind:'kerberoast',domain:'OSCP',machine:'MS01'},
          {user:'support',secret:arguments[0]+':55555555555555555555555555555555',kind:'ntlm',domain:'',machine:'MS01'},
          {user:'? (autologon)',secret:'AutoPw99',kind:'password',domain:'',machine:'MS01'},
          {user:'cloudbase-init',secret:'RandomCbiPw1',kind:'password',domain:'',machine:'MS01'},
          {user:'Mary.Williams',secret:'MaryPw1',kind:'password',domain:'',machine:'MS01'}],
          flags:[],enumUsers:['? (autologon)','bob']},domainChecks:{},credVal:{},
          };state.loot.sprayLists={'users_domain.txt':''};
        reconcileLootScopes();save();fields();setPage('loot');renderAll()""", LM)
    page.wait_for_timeout(800)

    # ── scope: SAM Administrator splits from the domain-cached one ─────────────
    sc = js("return state.loot.creds.filter(c=>c.user==='Administrator').map(c=>[c.kind,c.scope])")
    chk('a SAM Administrator hash (no domain, member box) is local; the DCC2 one stays domain',
        sorted(sc) == [['dcc2', 'domain'], ['ntlm', 'local']], str(sc))
    def row(user, scope):
        return js("""return [...document.querySelectorAll('#loot-body tr[data-acct]')]
          .filter(r=>{const u=r.querySelector('.loot-user-name');
            return u&&u.textContent.trim()===arguments[0][0]&&r.dataset.scope===arguments[0][1]}).length""", [user, scope])
    chk('Administrator renders as two rows: local SAM and domain cache',
        row('Administrator', 'local') == 1 and row('Administrator', 'domain') == 1)
    js("""const r=[...document.querySelectorAll('#loot-body tr[data-acct]')].find(r=>r.querySelector&&r.querySelector('.loot-user-name')&&r.querySelector('.loot-user-name').textContent.trim()==='support');
          const s=r.querySelector('.loot-scope-sel');s.value='domain';s.dispatchEvent(new Event('change'))""")
    page.wait_for_timeout(200)
    js("reconcileLootScopes()")
    chk('a scope set in the dropdown survives the reconcile pass',
        js("return state.loot.creds.find(c=>c.user==='support').scope") == 'domain')
    js("const c=state.loot.creds.find(c=>c.user==='support');c.scope='local';c.scopeHand=true;save();renderAll()")
    page.wait_for_timeout(200)

    # ── lists ──────────────────────────────────────────────────────────────────
    L = js("return buildSprayLists()")
    chk('no "?" placeholder in users_domain.txt or users_local.txt',
        not any(u.startswith('?') for u in L['users_domain.txt'] + L['users_local.txt']), str(L))
    chk('users_domain.txt rebuilds from scope=domain rows (+ enumerated)',
        L['users_domain.txt'] == ['celia.almeda', 'Administrator', 'web_svc', 'sql_svc', 'bob'], str(L['users_domain.txt']))
    chk('users_local.txt holds the local rows', set(L['users_local.txt']) == {'Administrator', 'support', 'cloudbase-init', 'Mary.Williams'}, str(L['users_local.txt']))
    chk('hashes split by scope: domain NT vs local NT, no DCC2/krb5',
        L['hashes_domain.txt'] == ['1' * 32] and set(L['hashes_local.txt']) == {'2' * 32, '5' * 32}, str(L))
    chk('passwords split by scope; a secret with no known owner goes in both lists',
        L['passwords_domain.txt'] == ['AutoPw99'] and 'AutoPw99' in L['passwords_local.txt'] and 'MaryPw1' in L['passwords_local.txt'], str(L))
    def spray(name):
        return js("""const b=[...document.querySelectorAll('#loot-body .loot-group-ad .spray-block')]
            .find(x=>x.querySelector('.spray-name').textContent.startsWith(arguments[0]+' '));
            return b?b.querySelector('pre').textContent.split('\\n').filter(x=>x):null""", name)
    chk('an empty hand-edit no longer blanks users_domain.txt on the Loot page',
        'celia.almeda' in (spray('users_domain.txt') or []) and 'users_domain.txt' not in js("return state.loot.sprayLists||{}"),
        str(spray('users_domain.txt')))
    chk('Loot page shows the scoped hash lists', spray('hashes_local.txt') is not None and spray('hashes_domain.txt') is not None)

    # ── spray panel ────────────────────────────────────────────────────────────
    def open_panel(user, scope):
        js("""document.querySelectorAll('.loot-spray-row').forEach(r=>r.remove());
          const r=[...document.querySelectorAll('#loot-body tr[data-acct]')]
          .find(r=>{const u=r.querySelector('.loot-user-name');
            return u&&u.textContent.trim()===arguments[0][0]&&r.dataset.scope===arguments[0][1]});
          r.querySelector('.loot-spray-btn').click()""", [user, scope])
        page.wait_for_timeout(150)
        return (js("return [...document.querySelectorAll('.loot-spray-row .cmd-code')].map(c=>c.textContent)"),
                js("return document.querySelector('.loot-spray-row').textContent"))
    cmds, txt = open_panel('web_svc', 'domain')
    RY = '/usr/share/wordlists/rockyou.txt'
    chk('DCC2: the one-way / crack-first message names plain rockyou, no nxc or nxc_plus line',
        "Crack first — the DCC2 hash is one-way; it can't authenticate. Try plain rockyou."
        in txt and not any(c.startswith('nxc') for c in cmds), txt[:300])
    hc = [c for c in cmds if 'hashcat -m 2100 ' in c]
    chk('DCC2: one command writes the hash and runs plain rockyou',
        len(hc) == 1 and "echo '$DCC2$10240#web_svc#" in hc[0] and hc[0].endswith(RY)
        and ' -r ' not in hc[0], str(cmds))
    chk('DCC2: the exhausted note and crack-state picker sit under the command',
        'check the hash format and other attack paths' in txt
        and js("return [...document.querySelectorAll('.loot-spray-row .loot-crack-sel option')].map(o=>o.value)") == ['not_attempted', 'exhausted', 'cracked'])
    js("const s=document.querySelector('.loot-spray-row .loot-crack-sel');s.value='exhausted';s.dispatchEvent(new Event('change'))")
    chk('picking "rockyou exhausted" stores crack:exhausted on that Loot row only',
        js("return state.loot.creds.filter(c=>c.crack).map(c=>c.user+'='+c.crack)") == ['web_svc=exhausted'],
        str(js("return state.loot.creds.map(c=>c.user+'='+(c.crack||''))")))
    js("const s=document.querySelector('.loot-spray-row .loot-crack-sel');s.value='not_attempted';s.dispatchEvent(new Event('change'))")
    chk('back to "not attempted" clears the field', js("return state.loot.creds.some(c=>c.crack)") is False)
    cmds, txt = open_panel('sql_svc', 'domain')
    chk('Kerberoast $krb5tgs$: crack first with -m 13100 and plain rockyou, no nxc line',
        'Crack first' in txt and len([c for c in cmds if 'hashcat -m 13100 ' in c]) == 1 and not any(c.startswith('nxc') for c in cmds), txt[:300])
    chk('AS-REP $krb5asrep$23 maps to -m 18200', js("return lootCrackMode({secret:'$krb5asrep$23$x@OSCP.EXAM:aa$bb'})") == '18200')
    cmds, txt = open_panel('celia.almeda', 'domain')
    smb = next((c for c in cmds if c.startswith('nxc smb')), '')
    chk('domain cred: target is the DC IP with -d <DOMAIN>, no --local-auth, -H NT half',
        smb.startswith('nxc smb 10.10.50.140 ') and "-d 'oscp.exam'" in smb and '--local-auth' not in smb
        and "-H '" + '1' * 32 + "'" in smb, smb)
    cmds, txt = open_panel('Administrator', 'local')
    smb = next((c for c in cmds if c.startswith('nxc smb')), '')
    chk('local cred: every box with --local-auth, no -d',
        smb.startswith('nxc smb 192.168.50.141 10.10.50.140 ') and '--local-auth' in smb and ' -d ' not in smb, smb)
    plus = next((c for c in cmds if c.startswith('nxc_plus')), '')
    chk('local cred: one nxc_plus matrix checks the recorded IPs and four login protocols',
        plus.startswith('nxc_plus -t 192.168.50.141,10.10.50.140 ')
        and '--matrix --protocols smb,winrm,rdp,mssql --no-enum --no-deleg --no-nmap' in plus, plus)
    chk('the matrix is first and individual nxc commands start folded',
        cmds[0].startswith('nxc_plus ')
        and not js("return document.querySelector('.loot-spray-row .loot-spray-fallbacks').open"))
    cmds, txt = open_panel('Administrator', 'domain')
    chk('domain-cache Administrator row: crack hint, no nxc', 'hashcat -m 2100' in txt and not any(c.startswith('nxc') for c in cmds))
    cmds, txt = open_panel('? (autologon)', 'local')
    chk('autologon row: no nxc line with a "?" username', not any('?' in c for c in cmds) and 'find the owner' in txt, str(cmds))

    # ── volatile ───────────────────────────────────────────────────────────────
    vol = js("""return [...document.querySelectorAll('.loot-cred-table tbody tr')].filter(r=>r.querySelector('.loot-volatile'))
               .map(r=>r.querySelector('.loot-user-name').textContent.trim())""")
    chk('cloudbase-init cleartext carries the volatile warning, and only that row', vol == ['cloudbase-init'], str(vol))
    chk('the warning reads "may rotate on reboot"',
        js("return (document.querySelector('.loot-volatile')||{}).textContent||''") == '⚠ may rotate on reboot')
    opts = js("return [...document.querySelectorAll('#cfg-cred optgroup[data-group=\"lists\"] option')].map(o=>o.textContent)")
    chk('Active cred list pairs use one naming convention (hashes_/passwords_ + scope)',
        opts == ['users_domain.txt + passwords_domain.txt', 'users_domain.txt + hashes_domain.txt',
                 'users_local.txt + hashes_local.txt', 'users_local.txt + passwords_local.txt'], str(opts))

    # A list pair may fill the Credential Trail matrix, but matrix and spray
    # are mutually exclusive CLI modes. Its preceding DC check must stay a
    # credential-free TCP probe even when the list pair is selected.
    js("setSprayPair('lu-pw')")
    chain_cmds = js("""const c=data.find(x=>x.id==='v10-ref-credtrail-chain');
      return [sub(c.commands[0].cmd),
              sub(c.alternatives.find(x=>x.cmd.includes('--matrix')).cmd)]""")
    chk('Credential Trail checks DC reachability without spraying the list',
        chain_cmds[0] == 'nc -vz -w 3 10.10.50.140 445', chain_cmds[0])
    chk('Credential Trail list pair keeps --matrix without incompatible --spray',
        '--matrix' in chain_cmds[1] and '--spray' not in chain_cmds[1]
        and '-U users_local.txt -P passwords_local.txt' in chain_cmds[1], chain_cmds[1])
    js("setSprayPair('')")

    # ── labels: a user who appears twice reads (scope, TYPE) ───────────────────
    labs = js("return [...document.querySelectorAll('#cfg-cred option')].map(o=>o.textContent.replace(/🟡 |🔵 /gu,''))")
    chk('picker: the two Administrators read (local, NTLM) and (domain, DCC2)',
        '2 · Administrator (local, NTLM)' in labs and '3 · Administrator (domain, DCC2)' in labs, str(labs))
    chk('picker: a user seen once keeps the bare name', '4 · web_svc' in labs and '1 · celia.almeda' in labs, str(labs))
    tags = js("""return [...document.querySelectorAll('#loot-body tr[data-acct]')].filter(r=>r.querySelector('.loot-user-name'))
              .map(r=>r.querySelector('.loot-user').textContent.trim())""")
    chk('Loot table: the same label on both Administrator rows',
        'Administrator (local, NTLM)' in tags and 'Administrator (domain, DCC2)' in tags, str(tags))
    js("""state.loot.creds.push({user:'celia.almeda',secret:'$DCC2$10240#celia.almeda#66666666666666666666666666666666',kind:'dcc2',domain:'OSCP',machine:'MS01'});
          state.loot.creds.find(c=>c.user==='celia.almeda'&&c.kind==='dcc2').active=true;save();renderAll()""")
    page.wait_for_timeout(200)
    tags = js("""return [...document.querySelectorAll('#loot-body tr[data-acct]')].filter(r=>r.querySelector('.loot-user-name'))
              .map(r=>r.querySelector('.loot-user').textContent.trim())""")
    chk('a merged row of one user lists both types and the Domain badge: celia (domain, NTLM + DCC2)',
        any(t.startswith('celia.almeda') and '◆ Domain' in t and t.endswith('(domain, NTLM + DCC2)') for t in tags), str(tags))
    out = js("""return sub("nxc smb $IP -u '<USER>' -p '<PASS>'")""")
    chk('a DCC2 Active cred never fills <PASS>', '$DCC2$' not in out and '<PASS>' in out, out)
    js("state.loot.creds.forEach(c=>c.active=false);state.loot.sprayLists={'domain_users.txt':'hand\\nedit'};reconcileLootScopes()")
    chk('a hand-edit saved under the old list name moves to the new one',
        js("return state.loot.sprayLists") == {'users_domain.txt': 'hand\nedit'}, str(js("return state.loot.sprayLists")))

    chk('page fits 960px without sideways scroll', js("return document.documentElement.scrollWidth<=document.documentElement.clientWidth"))
    real = [e for e in errors if 'fonts.g' not in e]
    chk('no JS errors', not real, str(real[:3]))
chk.finish()
