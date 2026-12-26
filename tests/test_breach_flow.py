#!/usr/bin/env python3
"""The first AD host goes from a valid login to one shell, then optional shares."""
from pw import atlas, Checks

check = Checks()

with atlas(960, 900, settle=400) as (page, js, _qsa, texts, _attrs, errors):
    js("""state={version:2,active:0,workspaces:[{...fresh('ENTRY'),
      target:'192.0.2.11',attacker:'198.51.100.5',domain:'corp.test',
      os:'windows',role:'member',ports:[{port:'445',open:true},{port:'5985',open:true}],checks:{}}],
      loot:{creds:[{user:'student',secret:'Example1',kind:'password',scope:'domain',active:true}],flags:[]},
      domainChecks:{},credVal:{}};
      indexTaskScope();save();fields();setPhase('AD Set: 1 Breach');setPage('checklist');renderAll();""")

    ids = js("return [...document.querySelectorAll('#checks .task-card')].map(x=>x.dataset.id)")
    check('scan, domain, credential, shell, then optional shares',
          ids == ['v3-ad-identify', 'v4-ad-02-dc', 'v3-ad-0',
                  'v4-ad-foothold', 'v4-ad-05-hosts'], str(ids))
    check('scan has two commands and keeps research as a link', js("""const c=data.find(x=>x.id==='v3-ad-identify');
      return c.commands.length===2&&c.seeAlso.some(x=>x.id==='v3-recon-searchmap')"""))
    check('successful login points straight to the shell', js("""return data.find(x=>x.id==='v3-ad-0')
      .decision.some(x=>x.set==='done_find'&&x.next==='v4-ad-foothold')"""))
    check('failed shell points to share inspection', js("""return data.find(x=>x.id==='v4-ad-foothold')
      .decision.some(x=>x.set==='done_none'&&x.next==='v4-ad-05-hosts')"""))
    check('share card is explicitly conditional', js("return data.find(x=>x.id==='v4-ad-05-hosts').conditional===true"))

    card = page.locator('.task-card[data-id="v4-ad-foothold"]')
    js("rememberCollapse('v4-ad-foothold',false);setAccessChoice('v4-ad-foothold','SMB admin');renderAll()")
    check('working login picker offers the four doors',
          card.locator('.access-chip').all_text_contents() ==
          ['Show all doors', 'WinRM', 'SMB admin', 'RDP', 'SSH'])
    visible = js("""return [...document.querySelectorAll('.task-card[data-id="v4-ad-foothold"] .cmd-block:not(.access-hide) code.cmd-code')]
      .filter(x=>!x.closest('details.fallback-wrap')).map(x=>x.textContent)""")
    check('SMB admin shows psexec, then proof, without the other doors',
          len(visible) == 2 and visible[0].startswith('impacket-psexec')
          and 'local.txt' in visible[1], str(visible))
    check('WMI stays folded under psexec',
          card.locator('.fallback-wrap').count() == 1
          and 'impacket-wmiexec' in card.locator('.fallback-wrap').text_content())
    check('the selected route numbers only its two actual steps',
          card.locator('.cmd-block:not(.access-hide) .step-no').all_text_contents() == ['1', '2'])

    js("setAccessChoice('v4-ad-foothold','RDP');renderAll()")
    visible = js("""return [...document.querySelectorAll('.task-card[data-id="v4-ad-foothold"] .cmd-block:not(.access-hide) code.cmd-code')]
      .map(x=>x.textContent)""")
    check('RDP selection swaps the shell command but keeps proof',
          len(visible) == 2 and visible[0].startswith('xfreerdp3')
          and 'local.txt' in visible[1], str(visible))
    check('no browser errors', not errors, str(errors))

check.finish()
