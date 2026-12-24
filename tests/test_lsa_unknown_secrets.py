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
    chk('unknown labels never become usernames in spray lists',
        js("""const s=sprayListsOf(state.loot.creds,false);
          return s['users_local.txt'].length===0 &&
            s['passwords_local.txt'].includes('AutoExample!42') &&
            s['passwords_local.txt'].includes('ServiceExample!42')"""))
    chk('re-importing the dump does not duplicate the passwords',
        js("return lootApplyDump(arguments[0],'MS02')", DUMP) == 0)
    chk('no JavaScript errors', not errors, str(errors))

chk.finish()
