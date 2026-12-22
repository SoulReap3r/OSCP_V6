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
    check('DC scan creates the output directory and uses DC IP',
          any('mkdir -p scans && nmap -sT -Pn --top-ports 1000 10.0.0.10' in c for c in dc_commands))
    check('DC SMB validation uses DC IP', any('nxc smb 10.0.0.10' in c for c in dc_commands))
    check('full nxc_plus pass is absent from host triage', not any('nxc_plus' in c for c in dc_commands))
    dc_tell = texts('.task-card[data-id="v4-ad-12-services"] .dc-tell')
    check('DC selection does not claim admin access',
          not dc_tell and 'No result recorded' in page.locator('#phase-banner').text_content())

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
    check('recorded DC login clears the pending reminder',
          'No result recorded' not in page.locator('#phase-banner').text_content())
    js("""current().name='IP 2 - MS01';current().ports=[{port:'8080',open:true}];renderAll()""")
    check('host label drops redundant numbering', 'MS01 · 10.0.0.11' in texts('#phase-banner .pb-host'))
    card=page.locator('.task-card[data-id="v4-ad-12-services"]')
    check('existing ports show review and a folded rescan',
          'Ports recorded for MS01' in card.locator('.scan-review').text_content() and
          not card.locator('.scan-rescan').evaluate('(element)=>element.open'))
    key=card.locator('.cmd-block').filter(has_text='••••••').first.get_attribute('data-key')
    row=card.locator(f'.cmd-block[data-key="{key}"]')
    check('password masked by default', 'Example1' not in row.locator('.cmd-code').text_content())
    row.get_by_text('Reveal',exact=True).evaluate('(button)=>button.click()')
    check('explicit reveal displays password', 'Example1' in row.locator('.cmd-code').text_content())
    row.get_by_text('Hide secret',exact=True).evaluate('(button)=>button.click()')
    check('password can be hidden again', 'Example1' not in row.locator('.cmd-code').text_content())

    row.get_by_text('Reveal',exact=True).evaluate('(button)=>button.click()')
    js("document.querySelectorAll('#phase-banner .pb-host')[2].click()")
    check('host switch resets reveal and uses fresh host evidence',
          'Example1' not in card.locator('.commands-section').text_content() and card.locator('.scan-review').count()==0)
    js("""const hosts=parseNmapXml('<nmaprun><host endtime="1700000000"><address addrtype="ipv4" addr="10.0.0.12"/></host></nmaprun>');
          applyNmapImport(nmapImportPlan(hosts),false);renderAll()""")
    check('an imported scan with zero open ports retains its timestamp and result',
          js("return current().lastScan.capturedAt===1700000000000") and
          'No open ports' in card.locator('.scan-review').text_content())

    loop = js("return data.find(i=>i.id==='v3-ad-newcred-loop')")
    check('new credential loop links to one-credential host validation',
          any(any(link[0] == 'v4-ad-05-hosts' for link in c.get('links', []))
              for c in loop['commands']) and
          not any(any(link[0] == 'v3-ad-5' for link in c.get('links', []))
                  for c in loop['commands']))
    reuse = js("""const card=data.find(i=>i.id==='v4-ad-05-hosts');
       return sub(card.commands[0].cmd,{user:'testuser',secret:'Example1',kind:'password',scope:'domain',domain:'lab.local'},card,{noSpray:true})""")
    check('reuse check covers only assigned IPs and skips nmap',
          all(ip in reuse for ip in ['10.0.0.10', '10.0.0.11', '10.0.0.12']) and
          '--no-nmap' in reuse and '/24' not in reuse, reuse)
    hash_reuse = js("""const card=data.find(i=>i.id==='v4-ad-05-hosts');
       return sub(card.commands[1].cmd,{user:'Administrator',secret:'0123456789abcdef0123456789abcdef',kind:'ntlm',scope:'local'},card,{noSpray:true})""")
    check('local NT hash uses hash authentication without a domain flag',
          "-H '0123456789abcdef0123456789abcdef'" in hash_reuse and ' -d ' not in hash_reuse
          and '--local-auth' in hash_reuse and all(ip in hash_reuse for ip in ['10.0.0.10', '10.0.0.11', '10.0.0.12']),
          hash_reuse)
    check('no browser errors', not errors, str(errors))

check.finish()
