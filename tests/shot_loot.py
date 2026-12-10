#!/usr/bin/env python3
"""Screenshot the Loot tab for MS01 after pasting a mimikatz dump (v9)."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pw import atlas

MIMI = r"""
Authentication Id : 0 ; 515698 (00000000:0007deb2)
Session           : Interactive from 2
User Name         : jdoe
Domain            : CORP
	msv :
	 [00000003] Primary
	 * Username : jdoe
	 * Domain   : CORP
	 * NTLM     : 11112222333344445555666677778888
	wdigest :
	 * Username : jdoe
	 * Domain   : CORP
	 * Password : Autumn2025!
	kerberos :
	 * Username : jdoe
	 * Domain   : CORP.LOCAL
	 * Password : (null)
Authentication Id : 0 ; 999 (00000000:000003e7)
User Name         : MS01$
Domain            : CORP
	msv :
	 * Username : MS01$
	 * Domain   : CORP
	 * NTLM     : fedcba9876543210fedcba9876543210

Domain : MS01
SysKey : 1f2e3d4c...
Local SID : S-1-5-21-...
  RID  : 000001f4 (500)
  User : Administrator
    Hash NTLM: 5f4dcc3b5aa765d61d8327deb882cf99

Secret  : _SC_SQLSERVERAGENT
cur/text: Sql$vc_P4ss
Secret  : DefaultPassword
cur/text: Spring2024
"""

with atlas(960, 1700) as (page, js, qsa, texts, attrs, errors):
    js("""state={version:2,active:2,workspaces:[
          {...fresh('SA1'),target:'192.168.45.10'},
          {...fresh('DC01'),target:'10.10.80.10',role:'dc',domain:'corp.local'},
          {...fresh('MS01'),target:'10.10.80.22',role:'member',domain:'corp.local',
           subnets:[{cidr:'10.10.80.0/24',via:'ligolo',note:''}]}],
        loot:{creds:[],flags:[],enumUsers:['Alice.Hart','Bob.Lang','svc_web']},
        domainChecks:{},credVal:{}};save();fields();setPage('loot');renderAll()""")
    page.wait_for_timeout(500)
    js("lootApplyDump(arguments[0],'MS01')", MIMI)
    page.wait_for_timeout(500)
    # open the AD spray list so the built lists + panel are visible
    js("""document.querySelectorAll('.loot-group-ad .loot-spray').forEach(d=>d.open=true);
          document.querySelectorAll('.loot-import').forEach(d=>d.open=false);""")
    page.wait_for_timeout(400)
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'loot_ms01.png')
    h = js("return document.body.scrollHeight")
    page.screenshot(path=out, clip={'x': 0, 'y': 0, 'width': 960, 'height': min(h, 4000)})
    print('wrote', os.path.abspath(out))
    print('creds:', js("return state.loot.creds.map(c=>[c.user,c.kind,c.scope])"))
    print('errors:', [e for e in errors if 'fonts.g' not in e])
