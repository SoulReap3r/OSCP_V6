#!/usr/bin/env python3
"""Loot page: standalone and AD set kept apart, a flag grid that scores, and
creds that say which service they were proven on."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pw import atlas, Checks

chk = Checks()
NT = 'aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0'
with atlas(960, 1400) as (page, js, qsa, texts, attrs, errors):
    js("""state={version:2,active:0,workspaces:[
          {...fresh('SA1'),target:'192.168.1.10'},
          {...fresh('DC01'),target:'10.10.1.1',role:'dc',domain:'corp.local'},
          {...fresh('MS01'),target:'10.10.1.2',role:'member',domain:'corp.local'}],
        loot:{creds:[
          {user:'eric',secret:'Pass1',kind:'password',machine:'MS01',works:'MS01',via:'WinRM 5985'},
          {user:'Administrator',secret:arguments[0],kind:'ntlm',machine:'SA1',works:'SA1'},
          {user:'loose',secret:'x',kind:'password',machine:'',works:''}],
          flags:[],enumUsers:['bob','MS01$']},domainChecks:{},
        credVal:{}};state.credVal['eric\\u0000Pass1']={DC01:{s:'valid'}};
        save();fields();setPage('loot');renderAll()""", NT)
    page.wait_for_timeout(800)

    groups = js("return [...document.querySelectorAll('#loot-body .loot-group')].map(d=>d.dataset.group)")
    chk('two sections, standalone first when on a standalone box', groups == ['sa', 'ad'], str(groups))
    def users(g):
        return js("return [...document.querySelectorAll('#loot-body .loot-group-'+arguments[0]+' .loot-user')].map(t=>t.textContent)", g)
    chk('standalone section holds the standalone cred, not the AD one', 'Administrator' in users('sa') and 'eric' not in users('sa'), str(users('sa')))
    chk('AD section holds the AD cred, not the standalone one', 'eric' in users('ad') and 'Administrator' not in users('ad'), str(users('ad')))
    chk('a cred with no box shows in both', 'loose' in users('sa') and 'loose' in users('ad'))

    def spray(g, name):
        return js("""const b=[...document.querySelectorAll('#loot-body .loot-group-'+arguments[0][0]+' .spray-block')]
            .find(x=>x.querySelector('.spray-name').textContent.startsWith(arguments[0][1]));
            return b?b.querySelector('pre').textContent.split('\\n'):null""", [g, name])
    chk('standalone users.txt has no AD users', spray('sa', 'users.txt') == ['Administrator', 'loose'], str(spray('sa', 'users.txt')))
    chk('AD users.txt adds enumerated users, drops machine accounts', spray('ad', 'users.txt') == ['eric', 'loose', 'bob'], str(spray('ad', 'users.txt')))
    chk('empty hash lists are not shown', spray('ad', 'kerberoast-hashes.txt') is None)
    chk('NT list holds only the NT half', spray('sa', 'nt-hashes.txt') == ['31d6cfe0d16ae931b73c59d7e0c089c0'])
    chk('the username help has no unfilled $DC_IP', '$DC_IP' not in js("return document.querySelector('.loot-group-ad .spray-add').textContent"))

    sec = js("return document.querySelector('.loot-group-sa .loot-secret').textContent")
    chk('the secret column shows the NT half of an LM:NT pair', sec == '31d6cfe0d16ae931b73c59d7e0c089c0', sec)
    works = js("return [...document.querySelectorAll('.loot-group-ad tr')].find(r=>r.textContent.includes('eric')).querySelector('.loot-works').textContent")
    chk('works on names the service it was proven on', 'MS01 · WinRM 5985' in works, works)
    chk('and every host the validity grid marked valid', 'DC01' in works, works)
    chk('one table per section, so columns line up', js("return document.querySelectorAll('.loot-group-ad .loot-cred-table').length") == 1)

    rows = js("return [...document.querySelectorAll('.loot-group-ad .loot-flag-grid tbody tr')].map(r=>r.dataset.box)")
    chk('AD flag grid has a row per AD box', rows == ['DC01', 'MS01'], str(rows))
    js("""const i=document.querySelector('.loot-group-sa tr[data-box="SA1"] .loot-flag-in[data-type="proof.txt"]');
          i.value='deadbeef';i.dispatchEvent(new Event('change'))"""); page.wait_for_timeout(500)
    chk('a pasted proof.txt marks the box rooted', js("return state.workspaces[0].owned.root") is True)
    chk('and is stored as a flag with its points', js("return state.loot.flags.find(f=>f.machine==='SA1'&&f.type==='proof.txt').points") == 10)
    chk('the score updates', js("return document.querySelector('.loot-score b').textContent") == '10')
    js("""const i=document.querySelector('.loot-group-ad tr[data-box="DC01"] .loot-flag-in[data-type="proof.txt"]');
          i.value='cafe';i.dispatchEvent(new Event('change'))"""); page.wait_for_timeout(500)
    chk('DC proof.txt is worth 20', js("return document.querySelector('.loot-score b').textContent") == '30')
    js("""const i=document.querySelector('.loot-group-sa tr[data-box="SA1"] .loot-flag-in[data-type="proof.txt"]');
          i.value='';i.dispatchEvent(new Event('change'))"""); page.wait_for_timeout(500)
    chk('clearing a flag unmarks the box', js("return state.workspaces[0].owned.root") is False and js("return state.loot.flags.length") == 1)

    js("state.active=2;save();renderAll()"); page.wait_for_timeout(500)
    groups = js("return [...document.querySelectorAll('#loot-body .loot-group')].map(d=>d.dataset.group)")
    chk('on an AD box the AD section comes first', groups == ['ad', 'sa'], str(groups))
    js("""document.querySelector('.loot-form input').value='zed';
          document.querySelectorAll('.loot-form input')[1].value='pw';
          document.querySelector('.loot-form .loot-via-in').value='SMB 445';
          document.querySelector('.loot-form>button').click()"""); page.wait_for_timeout(400)
    chk('the add form records the service', js("return state.loot.creds.slice(-1)[0].via") == 'SMB 445')
    chk('page fits 960px without sideways scroll', js("return document.documentElement.scrollWidth<=document.documentElement.clientWidth"))
    real = [e for e in errors if 'fonts.g' not in e]
    # ── a credential works on more than one protocol ────────────────────────
    js("""const c=state.loot.creds.find(c=>c.user==='eric');c.via='WinRM 5985';save();renderAll()""")
    page.wait_for_timeout(400)
    js("""const row=[...document.querySelectorAll('.loot-cred-table tr')].find(r=>r.textContent.includes('eric'));
        const sel=row.querySelector('.loot-via-add');sel.value='SMB 445';sel.dispatchEvent(new Event('change'))""")
    page.wait_for_timeout(400)
    chk('picking a protocol from + appends it to via',
        js("return state.loot.creds.find(c=>c.user==='eric').via") == 'WinRM 5985, SMB 445')
    chips = js("""const row=[...document.querySelectorAll('.loot-cred-table tr')].find(r=>r.textContent.includes('eric'));
        return [...row.querySelectorAll('.loot-host-via')].map(e=>e.textContent.replace('×','').trim())""")
    chk('one chip per protocol on the works-on host', chips == ['MS01 · WinRM 5985', 'MS01 · SMB 445'], str(chips))
    js("""const row=[...document.querySelectorAll('.loot-cred-table tr')].find(r=>r.textContent.includes('eric'));
        row.querySelector('.loot-via-x').click()""")
    page.wait_for_timeout(400)
    chk('the × on a chip drops just that protocol',
        js("return state.loot.creds.find(c=>c.user==='eric').via") == 'SMB 445')

    chk('no JS errors', not real, str(real[:3]))
chk.finish()
