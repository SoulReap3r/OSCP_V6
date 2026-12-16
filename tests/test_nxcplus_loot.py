#!/usr/bin/env python3
"""nxc_plus paste -> Loot, sessions, pivots (2026-12-16). The Next Moves paste
box reads the whole nxc_plus run, not only the logins: SAM NT hashes, LSA and
GPP plaintexts land in Loot (merged with a row that already holds the same
secret), logged-on users and dual-homed subnets land on the box, the result
line says all of it, a second paste doubles nothing, and a truncated paste
reads what is there. The fixture is printed by nxc_plus's own functions with
invented values (tests/fixtures/make_nxcplus_fixture.py)."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pw import atlas, Checks

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = open(os.path.join(HERE, 'fixtures', 'nxcplus-loot.txt'), encoding='utf-8').read()
LM = 'aad3b435b51404eeaad3b435b51404ee'
ADM = '3c' * 16
chk = Checks()


def setup(js, page, creds):
    js("""state={version:2,active:0,workspaces:[
          {...fresh('IP 1 - DC01'),target:'10.10.50.140',domain:'oscp.exam',role:'dc',ports:[{port:'445',open:true}]},
          {...fresh('IP 2 - MS01'),target:'192.168.50.141',domain:'oscp.exam',role:'member',ports:[{port:'445',open:true}]}],
        loot:{creds:arguments[0],flags:[]},credVal:{},domainChecks:{},paths:{enabled:true}};save();fields();setPage('paths')""", creds)
    page.wait_for_function("document.querySelector('.next-moves')", timeout=10000)
    js("document.querySelector('.next-moves').open=true"); page.wait_for_timeout(150)


def paste(js, page, text):
    if not js("return !!document.querySelector('.next-paste-text')"):
        js("document.querySelector('.next-paste-btn').click()"); page.wait_for_timeout(200)
    page.fill('.next-paste-text', text)
    js("document.querySelector('.next-paste-read').click()"); page.wait_for_timeout(500)
    return js("return (document.querySelector('.next-import-result strong')||{}).textContent||''")


def loot(js):
    return js("return state.loot.creds.map(c=>({user:c.user,kind:c.kind,scope:c.scope,machine:c.machine,secret:c.secret,domain:c.domain||''}))")


with atlas(960, 1500) as (page, js, qsa, texts, attrs, errors):
    # the local Administrator hash is already in Loot: the PtH spray that got Pwn3d!
    setup(js, page, [{'user': 'Administrator', 'secret': ADM, 'kind': 'ntlm', 'scope': 'local', 'machine': 'MS01', 'domain': ''}])
    head = paste(js, page, FIX)
    chk('the result line lists everything, not only the logins (celia came in with her DC01 login, so her LSA plaintext merges)', head ==
        '✓ Read 4 login(s); dumped 8 NT hashes (7 new), 5 plaintext secrets (4 new); captured 2 user sessions on IP 2 - MS01; '
        'noted pivot subnet 10.10.50.0/24 via IP 2 - MS01 from pasted text (summary)', head)
    L = loot(js)
    nt = [c for c in L if c['kind'] == 'ntlm']
    chk('8 NT hashes in Loot: the 7 new SAM rows plus the Administrator row it merged into',
        len(nt) == 8 and sorted(c['user'] for c in nt) == sorted(['Administrator', 'WDAGUtilityAccount', 'Mary.Williams', 'support',
                                                                  'svc_backup', 'web_svc', 'helpdesk', 'labadmin']), str([c['user'] for c in nt]))
    adm = [c for c in nt if c['user'] == 'Administrator']
    chk('Administrator is one row, not two', len(adm) == 1, str(adm))
    chk('SAM rows are local NT hashes on IP 2 - MS01, LM:NT kept',
        all(c['scope'] == 'local' and c['machine'] == 'IP 2 - MS01' and c['secret'].startswith(LM + ':') for c in nt if c['user'] != 'Administrator'),
        str(nt[:2]))
    chk('Guest / DefaultAccount (empty-password hash) are skipped', not any(c['user'] in ('Guest', 'DefaultAccount') for c in L))
    pw = {c['user']: c for c in L if c['kind'] == 'password'}
    chk('the 3 LSA plaintexts are in Loot from IP 2 - MS01',
        all(u in pw and pw[u]['machine'] == 'IP 2 - MS01' for u in ('Mary.Williams', 'cloudbase-init', 'celia.almeda')), str(pw.keys()))
    chk('oscp.exam\\celia.almeda is a domain cred with its domain; cloudbase-init is local',
        pw['celia.almeda']['scope'] == 'domain' and pw['celia.almeda']['domain'] == 'oscp.exam' and pw['cloudbase-init']['scope'] == 'local',
        str((pw['celia.almeda'], pw['cloudbase-init'])))
    chk('the GPP password and the GPP autologin land from IP 1 - DC01',
        pw.get('svc_gpp', {}).get('machine') == 'IP 1 - DC01' and pw.get('autoadmin', {}).get('secret') == 'FakeAutoPw2'
        and pw.get('autoadmin', {}).get('scope') == 'domain', str((pw.get('svc_gpp'), pw.get('autoadmin'))))
    chk('no "Password" pseudo-user from the GPP echo in the end list', 'Password' not in pw and 'Passwords' not in pw)
    ses = js("return state.workspaces[1].sessions.map(s=>[s.domain,s.user,s.logonServer,s.isDomain,s.isMachine])")
    chk('IP 2 - MS01 stores its 3 logged-on users (machine account flagged)',
        ses == [['OSCP', 'celia.almeda', 'DC01', True, False], ['MS01', 'Mary.Williams', 'MS01', False, False], ['OSCP', 'MS01$', '', True, True]], str(ses))
    chk('IP 2 - MS01 stores its pivot subnet', js("return state.workspaces[1].pivots.map(p=>[p.subnet,p.via])") == [['10.10.50.0/24', '10.10.50.141']])
    chk('the DC has no sessions or pivots', not js("return (state.workspaces[0].sessions||[]).length+(state.workspaces[0].pivots||[]).length"))
    res = js("return document.querySelector('.next-import-result').textContent")
    chk('the result panel names the merge, the sessions and the pivot',
        '2 already in Loot, merged' in res and 'stored on IP 2 - MS01' in res and '10.10.50.0/24 via IP 2 - MS01' in res, res)

    # ── Next Moves fires on the stored sessions and pivot ──────────────────────
    rows = js("return [...document.querySelectorAll('.next-moves .next-row')].map(r=>r.textContent)")
    chk('Next Moves: the pivot rule fires (HIGH)', any('Pivot available via IP 2 - MS01: subnet 10.10.50.0/24 is reachable via Ligolo/Chisel' in r for r in rows), str(rows[:4]))
    js("[...document.querySelectorAll('.next-tier')].forEach(d=>d.open=true);const b=document.querySelector('.next-moves .next-all');if(b)b.click()"); page.wait_for_timeout(300)
    rows = js("return [...document.querySelectorAll('.next-moves .next-row')].map(r=>r.textContent)")
    chk('Next Moves: the Pass-the-Ticket rule fires for celia only',
        sum('is logged in with Kerberos TGT in LSASS' in r for r in rows) == 1 and any('Session on IP 2 - MS01: OSCP\\celia.almeda' in r for r in rows), str([r[:80] for r in rows]))

    # ── the same paste twice: nothing doubles ──────────────────────────────────
    n_before = js("return [state.loot.creds.length,state.workspaces[1].sessions.length,state.workspaces[1].pivots.length]")
    head2 = paste(js, page, FIX)
    chk('a second paste adds nothing', js("return [state.loot.creds.length,state.workspaces[1].sessions.length,state.workspaces[1].pivots.length]") == n_before, str(n_before))
    chk('... and says so', head2.startswith('= Read 4 login(s); dumped 8 NT hashes (0 new), 5 plaintext secrets (0 new)') and 'nothing new' in head2, head2)

    # ── a truncated paste: SAM block, no LSA / sessions / end list ─────────────
    setup(js, page, [])
    cut = FIX[:FIX.index('── LOOT: LSA SECRETS')]
    head3 = paste(js, page, cut)
    chk('truncated paste: the 8 hashes land (Administrator from its login, merged), no plaintext, no error',
        len([c for c in loot(js) if c['kind'] == 'ntlm']) == 8 and not [c for c in loot(js) if c['kind'] == 'password']
        and 'dumped 8 NT hashes (7 new)' in head3 and 'plaintext' not in head3, head3)
    chk('a loot-only paste (no login lines) is still read', paste(js, page, FIX[FIX.index('── LOOT: SAM HASHES'):FIX.index('── LOOT: LSA SECRETS')]).startswith('= Read 0 login(s); dumped 8 NT hashes (0 new)'))
    # leave Paths off on the server: the next suite on this server (test_paths_ui) checks nothing of Paths loads before it is switched on
    js("state.paths.enabled=false;save();renderAll()"); page.wait_for_timeout(1500)   # the server write is debounced 800 ms
    chk('no JS errors', not errors, str(errors))

chk.finish()
