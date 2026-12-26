#!/usr/bin/env python3
"""The domain card gives a current, copyable Kali hosts entry for the assigned DC."""
from pw import atlas, Checks

check = Checks()

with atlas(960, 900, settle=300) as (page, js, _qsa, _texts, _attrs, errors):
    js("""state={version:2,active:0,workspaces:[{...fresh('ENTRY'),
      target:'192.0.2.11',domain:'corp.test',os:'windows',role:'member',checks:{}}],
      loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};
      indexTaskScope();save();fields();setPhase('AD Set: 1 Breach');setPage('checklist');
      rememberCollapse('v4-ad-02-dc',false);renderAll();""")
    card = page.locator('.task-card[data-id="v4-ad-02-dc"]')
    details = card.locator('details.credential-observation').nth(1)
    details.evaluate('(e) => e.open = true')
    help_box = details.locator('.dc-hosts-help')
    check('no mapping until a DC is assigned', help_box.is_hidden())

    details.get_by_label('DC hostname').fill('DC01')
    details.get_by_label('Assigned DC address').fill('192.0.2.10')
    details.get_by_label('DC source').fill('lab briefing')
    details.get_by_role('button', name='Save DC details').click()
    details.evaluate('(e) => e.open = true')
    check('saved DC reveals the Kali edit command',
          not help_box.is_hidden() and 'sudoedit /etc/hosts' in help_box.text_content())
    check('mapping uses the saved address, FQDN, short name and domain',
          '192.0.2.10 dc01.corp.test dc01 corp.test' in help_box.text_content())
    check('both command and mapping have copy buttons',
          help_box.get_by_role('button', name='Copy').count() == 2)

    js("""const dc=state.workspaces.find(w=>w.role==='dc');dc.target='192.0.2.20';
      dc.ifaces.find(f=>f.primary).ip='192.0.2.20';save();renderAll();""")
    details = card.locator('details.credential-observation').nth(1)
    details.evaluate('(e) => e.open = true')
    mapping = details.locator('.dc-hosts-help .cmd-row').nth(1).text_content()
    check('mapping follows the current Workbook DC address',
          '192.0.2.20 dc01.corp.test dc01 corp.test' in mapping
          and '192.0.2.10' not in mapping, mapping)
    check('no browser errors', not errors, str(errors))

check.finish()
