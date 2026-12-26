#!/usr/bin/env python3
"""The first AD host leads to a shell or scope-specific credential checks."""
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
    check('scan, credential, domain details, shell, then optional shares',
          ids == ['v3-ad-identify', 'v3-ad-0', 'v4-ad-02-dc',
                  'v4-ad-foothold', 'v4-ad-05-hosts'], str(ids))
    check('scan has two commands and keeps research as a link', js("""const c=data.find(x=>x.id==='v3-ad-identify');
      return c.commands.length===2&&c.seeAlso.some(x=>x.id==='v3-recon-searchmap')"""))
    check('success pointers follow scan, credential, domain, then shell', js("""return [
      ['v3-ad-identify','v3-ad-0'],
      ['v3-ad-0','v4-ad-02-dc'],
      ['v4-ad-02-dc','v4-ad-foothold']
    ].every(([id,next])=>data.find(x=>x.id===id).decision
      .some(d=>d.set==='done_find'&&d.next===next))"""))
    check('first credential gets a one-host matrix without automatic enumeration', js("""const c=data.find(x=>x.id==='v3-ad-0');
      return c.commands.length===1&&c.commands[0].cmd.includes('nxc_plus -t $IP')
        &&c.commands[0].cmd.includes('--matrix --no-enum')
        &&!c.commands[0].cmd.includes('--no-ad')
        &&c.alternatives.some(x=>x.cmd.startsWith('nxc winrm $IP'))
        &&c.alternatives.some(x=>x.cmd.startsWith('nxc smb $IP'))"""))
    js("rememberCollapse('v3-ad-0',false);renderAll()")
    check('domain credential selects the domain scope by default',
          page.locator('.task-card[data-id="v3-ad-0"] .access-chip.on').all_text_contents() ==
          ['Domain account'])
    js("state.loot.creds[0].scope='local';save();renderAll()")
    check('switching the Active cred to local selects local scope',
          page.locator('.task-card[data-id="v3-ad-0"] .access-chip.on').all_text_contents() ==
          ['Local account'])
    js("state.loot.creds[0].scope='domain';save();renderAll()")
    js("rememberCollapse('v3-ad-0',false);renderAll()")
    credential_card = page.locator('.task-card[data-id="v3-ad-0"]')
    check('starting credential has domain and local scope pills',
          credential_card.locator('.access-chip').all_text_contents() ==
          ['Show both scopes', 'Domain account', 'Local account'])
    evidence = credential_card.locator('form.loot-form')
    service = evidence.get_by_label('Service or resource')
    access = evidence.get_by_label('What can this credential do?')
    check('evidence service is a dropdown with login and resource choices',
          service.evaluate('(el)=>el.tagName') == 'SELECT'
          and {'SMB','WinRM','RDP','SSH','MSSQL','SMB share','SYSVOL','Web app'}
          <= set(service.locator('option').all_text_contents()))
    check('access choices name the capability rather than just success',
          {'Login accepted; access not checked','Can read a resource',
           'Can write to a resource','Can open a shell',
           'Can run commands as local admin','Can administer the service',
           'Access unverified','Login rejected','No response'}
          <= set(access.locator('option').all_text_contents()))
    service.select_option('other')
    other = evidence.get_by_label('Name the other service or resource')
    check('other resource exposes a name field', other.is_visible())
    other.fill('Finance share')
    access.select_option('Can read a resource')
    evidence.get_by_role('button', name='Save result').click()
    check('saved capability names the selected resource',
          'Finance share · Can read a resource' in
          js("return chk(current(),'v3-ad-0').lastLoginObservation"))
    check('saved result survives the form redraw',
          'Finance share' in credential_card.locator('[role=status]').last.text_content())
    service.select_option('SMB')
    access.select_option('Can run commands as local admin')
    check('common service does not show the custom name field',
          evidence.get_by_label('Name the other service or resource').count() == 0)
    evidence.get_by_role('button', name='Save result').click()
    check('saved admin capability names SMB',
          'SMB · Can run commands as local admin' in
          js("return chk(current(),'v3-ad-0').lastLoginObservation"))
    access.select_option('Access unverified')
    evidence.get_by_role('button', name='Save result').click()
    check('an untested credential can be recorded without a service',
          js("return chk(current(),'v3-ad-0').lastLoginObservation").endswith('Access unverified'))
    domain_checks = js("""return [...document.querySelectorAll('.task-card[data-id="v3-ad-0"] .cmd-block:not(.access-hide) code.cmd-code')]
      .filter(x=>!x.closest('details.fallback-wrap')).map(x=>x.textContent)""")
    check('domain scope leads with the one-host matrix',
          len(domain_checks) == 1 and domain_checks[0].startswith('nxc_plus -t 192.0.2.11')
          and '--matrix --no-enum' in domain_checks[0], str(domain_checks))
    credential_card.locator('.access-chip', has_text='Local account').click()
    local_checks = js("""return [...document.querySelectorAll('.task-card[data-id="v3-ad-0"] .cmd-block:not(.access-hide) code.cmd-code')]
      .filter(x=>!x.closest('details.fallback-wrap')).map(x=>x.textContent)""")
    check('local scope forces local authentication and hides the domain matrix',
          len(local_checks) == 3 and all('--local-auth' in x for x in local_checks)
          and 'nxc_plus' not in ' '.join(local_checks), str(local_checks))
    check('SSH stays folded with a password-only instruction',
          'cleartext password' in credential_card.locator('.fallback-wrap').text_content()
          and 'nxc ssh' in credential_card.locator('.fallback-wrap').text_content())
    check('failed shell points to credential checks', js("""return data.find(x=>x.id==='v4-ad-foothold')
      .decision.some(x=>x.set==='done_none'&&x.next==='v4-ad-05-hosts')"""))
    check('credential card is explicitly conditional', js("return data.find(x=>x.id==='v4-ad-05-hosts').conditional===true"))
    check('validation offers the domain credential route', js("""return data.find(x=>x.id==='v3-ad-0')
      .seeAlso.some(x=>x.id==='v4-ad-05-hosts')"""))

    js("rememberCollapse('v4-ad-05-hosts',false);renderAll()")
    domain_card = page.locator('.task-card[data-id="v4-ad-05-hosts"]')
    check('no-shell checks default to the domain credential scope',
          domain_card.locator('.access-chip.on').all_text_contents() == ['Domain account'])
    domain_cmds = js("""return [...document.querySelectorAll('.task-card[data-id="v4-ad-05-hosts"] .cmd-block:not(.access-hide) code.cmd-code')]
      .map(x=>x.textContent)""")
    check('domain account shows shares, both roasting checks and BloodHound',
          len(domain_cmds) == 4 and '--shares' in domain_cmds[0]
          and 'GetUserSPNs' in domain_cmds[1] and 'GetNPUsers' in domain_cmds[2]
          and 'bloodhound-ce-python' in domain_cmds[3], str(domain_cmds))
    check('domain checks use the selected DC IP', all('192.0.2.11' not in s for s in domain_cmds[1:]))
    js("state.loot.creds[0].scope='local';save();renderAll()")
    check('no-shell checks follow a local Active credential',
          domain_card.locator('.access-chip.on').all_text_contents() == ['Local account'])
    local_cmds = js("""return [...document.querySelectorAll('.task-card[data-id="v4-ad-05-hosts"] .cmd-block:not(.access-hide) code.cmd-code')]
      .map(x=>x.textContent)""")
    check('local account shows only local share check',
          len(local_cmds) == 1 and '--local-auth --shares' in local_cmds[0], str(local_cmds))
    js("state.loot.creds[0].scope='domain';save();renderAll()")

    card = page.locator('.task-card[data-id="v4-ad-foothold"]')
    js("rememberCollapse('v4-ad-foothold',false);setAccessChoice('v4-ad-foothold','SMB admin');renderAll()")
    check('first-shell picker separates shell services from login-only users',
          card.locator('.access-chip').all_text_contents() ==
          ['Show every route', 'WinRM', 'SMB admin', 'RDP', 'SSH',
           'Domain user · no shell', 'Local user · no shell'])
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
    js("state.loot.creds[0].scope='local';save();renderAll()")
    js("setAccessChoice('v4-ad-foothold','SMB admin');renderAll()")
    local_smb = js("""return [...document.querySelectorAll('.task-card[data-id="v4-ad-foothold"] .cmd-block:not(.access-hide) code.cmd-code')]
      .filter(x=>!x.closest('details.fallback-wrap')).map(x=>x.textContent)""")
    check('local SMB shell authenticates against the local machine',
          len(local_smb) == 2 and local_smb[0].startswith("impacket-psexec '.'/'student':"), str(local_smb))
    js("setAccessChoice('v4-ad-foothold','RDP');renderAll()")
    local_rdp = js("""return [...document.querySelectorAll('.task-card[data-id="v4-ad-foothold"] .cmd-block:not(.access-hide) code.cmd-code')]
      .map(x=>x.textContent)""")
    check('local RDP shell authenticates against the local machine',
          len(local_rdp) == 2 and "/d:'.'" in local_rdp[0], str(local_rdp))
    js("state.loot.creds[0].scope='domain';save();setAccessChoice('v4-ad-foothold','Domain user · no shell');renderAll()")
    no_shell_commands = [s for s in card.locator('.cmd-block:visible code.cmd-code').all_text_contents() if s.strip()]
    check('domain login without a shell hides shell commands and offers the next card',
          not no_shell_commands
          and card.locator('.route-links:not(.access-hide) .rl-btn').all_text_contents() ==
          ['Use the domain credential without a shell →'],
          str((no_shell_commands,
               card.locator('.route-links:not(.access-hide) .rl-btn').all_text_contents())))
    card.locator('.route-links:not(.access-hide) .rl-btn').click()
    check('domain login-only option opens credential checks',
          not page.locator('.task-card[data-id="v4-ad-05-hosts"]').evaluate('(el)=>el.classList.contains("collapsed")'))
    js("setPhase('Standalone: Windows Privilege Escalation');rememberCollapse('v4-ad-state',false);setAccessChoice('v4-ad-state','Domain user');renderAll()")
    state_card = page.locator('.task-card[data-id="v4-ad-state"]')
    check('shell state distinguishes domain and local users',
          'Domain user' in state_card.locator('.access-chip').all_text_contents()
          and 'Local user' in state_card.locator('.access-chip').all_text_contents())
    check('domain user shell points to domain-user work',
          state_card.locator('.route-links:not(.access-hide) .rl-btn').all_text_contents() ==
          ['Domain user — loot, spray and Kerberoast →'])
    js("setAccessChoice('v4-ad-state','Local user');renderAll()")
    check('local user shell points to on-box privilege checks',
          state_card.locator('.route-links:not(.access-hide) .rl-btn').all_text_contents() ==
          ['Local user — check and escalate on this host →'])
    check('state decisions keep domain and local users on different next cards', js("""const d=data.find(x=>x.id==='v4-ad-state').decision;
      return d.some(x=>x.set==='done_find'&&x.next==='v4-ad-lowpriv'&&x.when.startsWith('Domain user'))
        &&d.some(x=>x.set==='done_find'&&x.next==='v3-wpe-0'&&x.when.startsWith('Local user'))"""))
    check('no browser errors', not errors, str(errors))

check.finish()
