#!/usr/bin/env python3
"""6 Spray & Paths: the "Cred from" pills pick how the active cred was obtained
and the yellow best-use box orders the commands for that origin."""
from pw import atlas, Checks

check = Checks()
PH = 'AD Set: 6 Spray & Paths'
SETUP = """state={version:2,active:0,workspaces:[
  {...fresh('MS01'),role:'member',target:'10.0.0.11',domain:'lab.local',attacker:'10.0.0.1'},
  {...fresh('DC01'),role:'dc',target:'10.0.0.10',domain:'lab.local',attacker:'10.0.0.1'}],
  loot:{creds:arguments[0][0],flags:[]},domainChecks:{},credVal:{}};
  localStorage.removeItem('oscp-atlas-credorigin');
  indexTaskScope();save();fields();setPhase(arguments[0][1]);renderAll()"""

with atlas(1200, 900, settle=700) as (page, js, qsa, texts, attrs, errors):
    # a password cred: nothing implied, the pills wait for a pick
    js(SETUP, [[{'user': 'eric.wallows', 'secret': 'EricLikesRunning800', 'kind': 'password', 'scope': 'domain', 'machine': 'MS01', 'active': True}], PH])
    page.wait_for_timeout(500)
    pills = texts('#phase-banner .pb-origin-pill')
    check('eight origin pills render', len(pills) == 8 and 'Given / assumed breach' in pills[0] and 'Machine account ($)' in pills[-1], str(pills))
    check('no origin picked yet: hint names the cred', any('eric.wallows' in t for t in texts('#phase-banner .pb-origin-hint')))
    check('no best-use box before a pick', not qsa('#phase-banner .pb-best'))

    js("document.querySelector('#phase-banner .pb-origin-pill[data-origin=\"briefing\"]').click()")
    page.wait_for_timeout(450)
    check('pick is marked', attrs('#phase-banner .pb-origin-pill[data-origin="briefing"]', 'aria-pressed') == ['true'])
    head = texts('#phase-banner .pb-best-head')
    check('best-use box opens with the origin and the user', head and 'GIVEN / ASSUMED BREACH' in head[0] and 'eric.wallows' in head[0], str(head))
    cmds = texts('#phase-banner .pb-best-cmd code')
    check('first step is the spray at the DC with the cred filled in',
          cmds and cmds[0].startswith('nxc smb 10.0.0.10') and "'eric.wallows'" in cmds[0] and "'EricLikesRunning800'" in cmds[0] and "'lab.local'" in cmds[0], str(cmds[:1]))
    check('steps carry a copy button and a jump', len(qsa('#phase-banner .pb-best-cmd .copy-btn')) == len(cmds) and len(qsa('#phase-banner .pb-best-step .pb-link')) >= 4)
    check('lesson line present', any('key to enumeration' in t for t in texts('#phase-banner .pb-best-lesson')))
    check('pick saved on the cred', js("return state.loot.creds[0].origin") == 'briefing')

    # found password: the local-auth line is in the order
    js("document.querySelector('#phase-banner .pb-origin-pill[data-origin=\"found-pw\"]').click()")
    page.wait_for_timeout(450)
    cmds = texts('#phase-banner .pb-best-cmd code')
    check('found password tries --local-auth as well as domain', any('--local-auth' in c for c in cmds) and any("-d 'lab.local'" in c for c in cmds), str(cmds))

    # the jump goes to the card's tab
    js("document.querySelectorAll('#phase-banner .pb-best-step .pb-link')[3].click()")
    page.wait_for_timeout(500)
    check('jump switches to the card', js("return phase") != PH or bool(qsa('.task-card[data-id="v3-ad-3"]')))

    # an NT hash implies its origin without a pick
    js(SETUP, [[{'user': 'Administrator', 'secret': 'aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c', 'kind': 'ntlm', 'scope': 'local', 'machine': 'MS01', 'active': True}], PH])
    page.wait_for_timeout(500)
    check('a hash picks NT hash by itself', attrs('#phase-banner .pb-origin-pill[data-origin="nt-hash"]', 'aria-pressed') == ['true'])
    cmds = texts('#phase-banner .pb-best-cmd code')
    check('hash steps pass the hash before cracking', cmds and ' -H ' in cmds[0] and '8846f7eaee8fb117ad06bdd830b7586c' in cmds[0] and any('hashcat -m 1000' in c for c in cmds), str(cmds[:1]))

    # a roast hash is crack-only and says so
    js(SETUP, [[{'user': 'svc_sql', 'secret': '$krb5tgs$23$*svc_sql$LAB.LOCAL$...', 'kind': 'kerberoast', 'scope': 'domain', 'machine': 'MS01', 'active': True}], PH])
    page.wait_for_timeout(500)
    check('a kerberoast hash picks the roast origin', attrs('#phase-banner .pb-origin-pill[data-origin="roast-hash"]', 'aria-pressed') == ['true'])
    check('roast steps crack first', any('hashcat -m 13100' in c for c in texts('#phase-banner .pb-best-cmd code')))

    # no active cred: the pick is remembered per box
    js(SETUP, [[], PH])
    page.wait_for_timeout(500)
    js("document.querySelector('#phase-banner .pb-origin-pill[data-origin=\"local-pw\"]').click()")
    page.wait_for_timeout(450)
    check('no cred: placeholders stay visible in the commands', any("'<USER>'" in c or '<USER>' in c for c in texts('#phase-banner .pb-best-cmd code')))
    js("renderAll()"); page.wait_for_timeout(300)
    check('pick kept for the box without a cred', attrs('#phase-banner .pb-origin-pill[data-origin="local-pw"]', 'aria-pressed') == ['true'])

    # other tabs: no pills
    js("setPhase('AD Set: 5 Find next host');renderAll()"); page.wait_for_timeout(400)
    check('Find next host has no origin pills', not qsa('#phase-banner .pb-origin-pill'))
    check('no JS errors', not errors, str(errors[:3]))

check.finish()
