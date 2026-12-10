#!/usr/bin/env python3
"""Screenshot the Loot tab for MS01 after pasting a mimikatz dump (v9)."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pw import atlas

MIMI = r"""
Authentication Id : 0 ; 515698 (00000000:0007deb2)
User Name         : Eric.Wallows
Domain            : CORP
	msv :
	 * Username : Eric.Wallows
	 * Domain   : CORP
	 * NTLM     : 11112222333344445555666677778888
	wdigest :
	 * Username : Eric.Wallows
	 * Domain   : CORP
	 * Password : EricAutumn2025!
Authentication Id : 0 ; 412233
User Name         : celia.almeda
Domain            : CORP
	msv :
	 * Username : celia.almeda
	 * Domain   : CORP
	 * NTLM     : 22223333444455556666777788889999
Authentication Id : 0 ; 999
User Name         : MS01$
Domain            : CORP
	msv :
	 * Username : MS01$
	 * Domain   : CORP
	 * NTLM     : fedcba9876543210fedcba9876543210
	kerberos :
	 * Username : ms01$
	 * Domain   : CORP.LOCAL
	 * Password : 0a 53 d4 1f ab cd ef 01 23 45 67 89 ab cd ef 01 23 45 67 89

  RID  : 000001f4 (500)
  User : Administrator
    Hash NTLM: 5f4dcc3b5aa765d61d8327deb882cf99
  RID  : 000003e8 (1000)
  User : cloudbase-init
    Hash NTLM: aaaabbbbccccddddeeeeffff0000aaaa

Secret  : _SC_SQLSvc / service 'SQLSvc' with username : .\svc_sql
cur/text: Sql$vc_P4ss
old/text: Sql$vc_Old
Secret  : _SC_Backup / service 'Backup' with username : CORP\svc_backup
cur/text: B@ckup2025
Secret  : DefaultPassword
cur/text: Spring2024
"""

with atlas(960, 1700) as (page, js, qsa, texts, attrs, errors):
    js("""state={version:2,active:2,workspaces:[
          {...fresh('SA1'),target:'192.168.45.10'},
          {...fresh('DC01'),target:'10.10.80.10',role:'dc',domain:'corp.local'},
          {...fresh('MS01'),target:'10.10.80.22',role:'member',domain:'corp.local',
           subnets:[{cidr:'10.10.80.0/24',via:'ligolo',note:''}]}],
        loot:{creds:[{user:'celia.almeda',secret:'CeliaManualPw',kind:'password',machine:'MS01',scope:'local'}],flags:[],enumUsers:['Alice.Hart','Bob.Lang','svc_web']},
        domainChecks:{},credVal:{}};save();fields();setPage('loot');renderAll()""")
    page.wait_for_timeout(500)
    js("lootApplyDump(arguments[0],'MS01')", MIMI)
    page.wait_for_timeout(500)
    # pick a spray list pair as the Active cred, and open the spray list + panel
    js("""const s=$('cfg-cred');s.value='L:du-pw';s.onchange();
          document.querySelectorAll('.loot-group-ad .loot-spray').forEach(d=>d.open=true);
          document.querySelectorAll('.loot-group-ad .loot-spray-panel').forEach(d=>d.open=true);
          document.querySelectorAll('.loot-import').forEach(d=>d.open=false);""")
    page.wait_for_timeout(400)
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'loot_ms01.png')
    h = js("return document.body.scrollHeight")
    page.screenshot(path=out, clip={'x': 0, 'y': 0, 'width': 960, 'height': min(h, 4000)})
    print('wrote', os.path.abspath(out))
    print('creds:', js("return state.loot.creds.map(c=>[c.user,c.kind,c.scope])"))
    print('errors:', [e for e in errors if 'fonts.g' not in e])
