#!/usr/bin/env python3
"""The AD host selector and credential prompts use recorded access accurately."""
from pw import atlas, Checks

check = Checks()
phase_name = 'AD Set: 5 Find next host'

with atlas(1200, 900, settle=700) as (page, js, _qsa, texts, _attrs, errors):
    js("""state={version:2,active:1,workspaces:[
      {...fresh('MS01'),role:'member',target:'10.0.0.11',domain:'lab.local',attacker:'10.0.0.1'},
      {...fresh('DC01'),role:'dc',target:'10.0.0.10',domain:'lab.local',attacker:'10.0.0.1'},
      {...fresh('MS02'),role:'member',target:'10.0.0.12',domain:'lab.local',attacker:'10.0.0.1'}],
      loot:{creds:[{user:'testuser',secret:'Example1',kind:'password',scope:'domain',machine:'MS01',active:true}],flags:[]},
      domainChecks:{},credVal:{}};
      indexTaskScope();save();fields();setPhase(arguments[0]);renderAll()""", phase_name)
    page.wait_for_timeout(500)
    buttons = texts('#phase-banner .pb-host')
    check('DC, MS01, MS02 appear in that order',
          len(buttons) == 3 and all(name in label for name, label in zip(['DC01', 'MS01', 'MS02'], buttons)), str(buttons))
    check('badge identifies card order', 'Card order 1' in texts('.task-card[data-id="v4-ad-12-services"] .badge-prio'))

    def commands():
        return texts('.task-card[data-id="v4-ad-12-services"] code.cmd-code')

    dc_commands = commands()
    check('DC matrix targets the selected DC IP',
          any(c.startswith('nxc_plus -t 10.0.0.10 ') and '--matrix' in c for c in dc_commands))
    check('DC SMB validation uses DC IP', any('nxc smb 10.0.0.10' in c for c in dc_commands))
    check('matrix pass leads the host triage', any('--matrix' in c for c in dc_commands))
    dc_tell = texts('.task-card[data-id="v4-ad-12-services"] .dc-tell')
    dc_unknown = js("""const r=document.querySelector('#phase-banner .cred-ev-row[data-host="DC01"]');
        return r?[...r.querySelectorAll('td')].map(td=>td.textContent):null""")
    check('DC selection leaves untested access unknown',
          not dc_tell and dc_unknown and dc_unknown[2] == 'not recorded', str(dc_unknown))

    js("document.querySelectorAll('#phase-banner .pb-host')[1].click()")
    page.wait_for_timeout(450)
    check('MS01 selection changes host commands',
          js("return current().name==='MS01'") and any('nxc smb 10.0.0.11' in c for c in commands()))
    js("document.querySelectorAll('#phase-banner .pb-host')[2].click()")
    page.wait_for_timeout(450)
    check('MS02 selection changes host commands',
          js("return current().name==='MS02'") and any('nxc smb 10.0.0.12' in c for c in commands()))

    js("""state.active=0;state.loot.creds[0].works='DC01';save();fields();setPhase(arguments[0]);renderAll()""", phase_name)
    page.wait_for_timeout(450)
    dc_row = js("""const r=document.querySelector('#phase-banner .cred-ev-row[data-host="DC01"]');
        return r?[...r.querySelectorAll('td')].map(td=>td.textContent):null""")
    check('a recorded DC login shows on the DC row',
          dc_row and dc_row[2] == 'yes', str(dc_row))
    js("""current().name='IP 2 - MS01';current().ports=[{port:'8080',open:true}];renderAll()""")
    check('host label drops redundant numbering', 'MS01 · 10.0.0.11' in texts('#phase-banner .pb-host'))
    card=page.locator('.task-card[data-id="v4-ad-12-services"]')
    check('existing ports show review and a folded rescan',
          'Ports recorded for MS01' in card.locator('.scan-review').text_content() and
          not card.locator('.scan-rescan').evaluate('(element)=>element.open'))
    js("document.querySelectorAll('#phase-banner .pb-host')[2].click()")
    check('host switch uses fresh host evidence', card.locator('.scan-review').count()==0)
    js("""const hosts=parseNmapXml('<nmaprun><host endtime="1700000000"><address addrtype="ipv4" addr="10.0.0.12"/></host></nmaprun>');
          applyNmapImport(nmapImportPlan(hosts),false);renderAll()""")
    check('an imported scan with zero open ports retains its timestamp and result',
          js("return current().lastScan.capturedAt===1700000000000") and
          'No open ports' in card.locator('.scan-review').text_content())

    loop = js("return data.find(i=>i.id==='v3-ad-newcred-loop')")
    check('new credential loop links to selected-host validation, not the no-shell share fallback',
          any(any(link[0] == 'v4-ad-12-services' for link in c.get('links', []))
              for c in loop['commands']) and
          not any(any(link[0] == 'v4-ad-05-hosts' for link in c.get('links', []))
                  for c in loop['commands']))
    reuse = js("""const card=data.find(i=>i.id==='v4-ad-05-hosts');
       return sub(card.commands[0].cmd,{user:'testuser',secret:'Example1',kind:'password',scope:'domain',domain:'lab.local'},card,{noSpray:true})""")
    check('no-shell share fallback targets only the selected host',
          '10.0.0.12' in reuse and '10.0.0.10' not in reuse and '10.0.0.11' not in reuse
          and '--shares' in reuse, reuse)
    hash_reuse = js("""const card=data.find(i=>i.id==='v4-ad-05-hosts');
       return sub(card.commands[1].cmd,{user:'Administrator',secret:'0123456789abcdef0123456789abcdef',kind:'ntlm',scope:'local'},card,{noSpray:true})""")
    check('local NT hash uses hash authentication on the selected host',
          "-H '0123456789abcdef0123456789abcdef'" in hash_reuse and ' -d ' not in hash_reuse
          and '--local-auth' in hash_reuse and '10.0.0.12' in hash_reuse
          and '10.0.0.10' not in hash_reuse and '10.0.0.11' not in hash_reuse,
          hash_reuse)
    check('no browser errors', not errors, str(errors))

check.finish()
