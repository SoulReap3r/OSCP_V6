"""Unattributed secretsdump passwords survive the Loot importer without a guessed user."""
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
from pw import Checks, atlas

chk = Checks()
DUMP = "\n".join([
    '[*] Dumping LSA Secrets',
    '[*] $MACHINE.ACC',
    'CORP\\MS02$:plain_password_hex:' + 'a1' * 80,
    '[*] DefaultPassword',
    '(Unknown User):AutoExample!42',
    '[*] _SC_cloudbase-init',
    '(Unknown User):ServiceExample!42',
    '[*] DPAPI_SYSTEM',
    'dpapi_machinekey:0x' + 'b2' * 20,
    '[*] NL$KM',
    'NL$KM:' + 'c3' * 64,
])

with atlas(960, 1000) as (page, js, _, __, ___, errors):
    parsed = js('return lootParseDump(arguments[0])', DUMP)
    by_user = {c['user']: c for c in parsed}
    chk('DefaultPassword is kept as an unattributed autologon password',
        by_user.get('? (autologon)', {}).get('secret') == 'AutoExample!42'
        and 'DefaultDomainName' in by_user['? (autologon)']['note'])
    chk('the _SC_ plaintext is kept without inventing a service account',
        by_user.get('? (service: cloudbase-init)', {}).get('secret') == 'ServiceExample!42'
        and 'account unknown' in by_user['? (service: cloudbase-init)']['note'])
    chk('machine, DPAPI and NL$KM key material is not imported as a password',
        len(parsed) == 2, str(parsed))

    js("""state={version:2,active:0,workspaces:[{...fresh('MS02'),target:'10.0.0.12',
          os:'windows',role:'member',domain:'corp.local'}],loot:{creds:[],flags:[]},
          domainChecks:{},credVal:{}};save();fields();setPage('loot');renderAll()""")
    added = js("return lootApplyDump(arguments[0],'MS02')", DUMP)
    chk('both passwords land in Loot with their source and notes',
        added == 2 and js("""return state.loot.creds.length===2 &&
          state.loot.creds.every(c=>c.machine==='MS02' && c.kind==='password' && c.note)"""))
    visible = page.locator('#loot-body').inner_text()
    chk('Loot shows both entries as unresolved secrets',
        'Unresolved · whose secret is this? (2)' in visible
        and '? (autologon)' in visible
        and '? (service: cloudbase-init)' in visible)
    page.screenshot(path='/tmp/atlas-lsa-unknown-loot.png', full_page=True)
    chk('unknown labels stay out of usernames and their passwords reach both spray scopes',
        js("""const s=sprayListsOf(state.loot.creds,false);
          return s['users_local.txt'].length===0 && s['users_domain.txt'].length===0 &&
            s['passwords_local.txt'].includes('AutoExample!42') &&
            s['passwords_local.txt'].includes('ServiceExample!42') &&
            s['passwords_domain.txt'].includes('AutoExample!42') &&
            s['passwords_domain.txt'].includes('ServiceExample!42')"""))
    js("state.loot.sprayLists={'passwords_local.txt':'ManualExample!42'};save();renderLoot()")
    chk('a saved password list also includes newly found Loot passwords',
        js("""const block=[...document.querySelectorAll('.loot-group-ad .spray-block')]
          .find(e=>e.querySelector('.spray-name').textContent.startsWith('passwords_local.txt'));
          const lines=block.querySelector('.spray-pre').textContent.split(String.fromCharCode(10));
          return ['ManualExample!42','AutoExample!42','ServiceExample!42'].every(s=>lines.includes(s))"""))
    chk('master lists include saved candidates without placeholder usernames',
        js("""const m=masterSprayLists();
          return m['passwords_mstr.txt'].includes('ManualExample!42') &&
            m['passwords_mstr.txt'].includes('AutoExample!42') &&
            m['passwords_mstr.txt'].includes('ServiceExample!42') &&
            m['user_mstr.txt'].every(u=>!u.startsWith('?')) &&
            document.querySelectorAll('.loot-master .loot-master-block').length===2"""))
    chk('dump importer is at the bottom of Loot',
        js("return document.querySelector('#loot-body').lastElementChild.classList.contains('loot-import')"))
    js("""for(const [name,value] of [['user_mstr.txt','ManualUser'],
                                    ['passwords_mstr.txt','ChosenPass!42']]){
          const block=[...document.querySelectorAll('.loot-master-block')]
            .find(b=>b.querySelector('.spray-name').textContent.startsWith(name));
          block.querySelector('button[title^="Edit"]').click();
          block.querySelector('.spray-edit').value=value;
          [...block.querySelectorAll('button')].find(b=>b.textContent.includes('Save')).click();
        }""")
    chk('both master lists accept saved edits',
        js("""const m=masterSprayLists();
          return m['user_mstr.txt'].includes('ManualUser') &&
            m['passwords_mstr.txt'].includes('ChosenPass!42') &&
            !m['passwords_mstr.txt'].includes('AutoExample!42')"""))
    js("""state.loot.creds=state.loot.creds.filter(c=>c.user!=='? (autologon)');
          state.loot.sprayLists['passwords_local.txt']='ManualExample!42';
          (state.loot.listEditBases??={}).ad={'passwords_local.txt':
            ['AutoExample!42','ServiceExample!42']};
          save();renderAll()""")
    chk('manual deletions stay absent before a new paste',
        js("""return !state.loot.creds.some(c=>c.user==='? (autologon)') &&
          !masterSprayLists()['passwords_mstr.txt'].includes('AutoExample!42') &&
          ![...document.querySelectorAll('.loot-group-ad .spray-block')]
            .find(b=>b.querySelector('.spray-name').textContent.startsWith('passwords_local.txt'))
            .querySelector('.spray-pre').textContent.includes('AutoExample!42')"""))
    chk('re-pasting restores the deleted credential row',
        js("return lootApplyDump(arguments[0],'MS02')", DUMP) == 1 and
        js("return state.loot.creds.filter(c=>c.user==='? (autologon)').length===1"))
    chk('re-pasting restores its password in edited master and scoped lists',
        js("""return masterSprayLists()['passwords_mstr.txt'].includes('AutoExample!42') &&
          state.loot.sprayLists['passwords_local.txt'].split(String.fromCharCode(10)).includes('AutoExample!42') &&
          document.getElementById('notice').textContent.includes('restored')"""))
    chk('import status appears at the bottom of the viewport',
        js("""const n=document.getElementById('notice'),r=n.getBoundingClientRect();
          return getComputedStyle(n).position==='fixed' && r.bottom<=innerHeight &&
            r.bottom>innerHeight-50"""))
    js("""state.loot.sprayLists['passwords_mstr.txt']='ChosenPass!42';
          state.loot.sprayLists['passwords_local.txt']='ManualExample!42';
          save();renderAll()""")
    chk('an edited list stays edited while its credential remains in the vault',
        js("""return state.loot.creds.some(c=>c.user==='? (autologon)') &&
          !masterSprayLists()['passwords_mstr.txt'].includes('AutoExample!42')"""))
    chk('re-pasting also restores edited lists when all credentials already exist',
        js("return lootApplyDump(arguments[0],'MS02')", DUMP) == 0 and
        js("""return masterSprayLists()['passwords_mstr.txt'].includes('AutoExample!42') &&
          state.loot.sprayLists['passwords_local.txt'].includes('AutoExample!42') &&
          document.getElementById('notice').textContent.includes('restored')"""))
    chk('re-importing the dump does not duplicate the passwords',
        js("return lootApplyDump(arguments[0],'MS02')", DUMP) == 0)
    added_again = js("return lootApplyDump(arguments[0],'MS02')",
                     r'CORP\newuser:FreshExample!42')
    chk('another dump immediately updates both master lists',
        added_again == 1 and js("""const m=masterSprayLists();
          return m['user_mstr.txt'].includes('ManualUser') &&
            m['user_mstr.txt'].includes('newuser') &&
            m['passwords_mstr.txt'].includes('ChosenPass!42') &&
            m['passwords_mstr.txt'].includes('FreshExample!42') &&
            [...document.querySelectorAll('.loot-master .spray-pre')]
              .some(p=>p.textContent.includes('FreshExample!42'))"""))
    page.wait_for_timeout(500)
    page.reload()
    chk('master edits and later imports survive a reload',
        js("""const m=masterSprayLists();
          return m['user_mstr.txt'].includes('ManualUser') && m['user_mstr.txt'].includes('newuser') &&
            m['passwords_mstr.txt'].includes('ChosenPass!42') &&
            m['passwords_mstr.txt'].includes('FreshExample!42')"""))
    chk('no JavaScript errors', not errors, str(errors))

chk.finish()
