#!/usr/bin/env python3
"""The Services panel: non-standard ports render as chips, the import button
sits in the footer below them, and <PORTS> expands to everything found."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pw import atlas, Checks

chk = Checks()

with atlas(1500, 1400) as (page, js, qsa, texts, attrs, errors):
    js("""state={version:2,active:0,workspaces:[{...fresh('ERA'),target:'192.168.119.96',
          ports:[{port:'445',open:true,note:'microsoft-ds'},{port:'135',open:true,note:'msrpc'},
                 {port:'5040',open:true,note:'unknown'},{port:'7680',open:true,note:'pando-pub'},
                 {port:'47001',open:true,note:'winrm Microsoft HTTPAPI 2.0'},
                 {port:'49664',open:true,note:''},{port:'3306',open:true,note:'mysql'}]}],
          loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};
          indexTaskScope();save();fields();renderAll();
          const sn=document.querySelector('details.svc-nav'); if(sn) sn.open=true;""")
    page.wait_for_timeout(1300)

    extras = texts('.svc-chip-extra')
    chk('non-standard ports now render as chips', len(extras) == 3, str(extras))
    chk('7680 labelled from the scan service name',
        any('7680' in e and 'pando' in e for e in extras), str(extras))
    chk('47001 is a tabled port (WinRM), not an extra', not any('47001' in e for e in extras))
    chk('a port with no service note falls back to "other"',
        any('49664' in e and 'other' in e for e in extras), str(extras))
    chk('extras are all marked open (green)',
        all('on' in (c or '') for c in attrs('.svc-chip-extra', 'class')))

    # Derived, not hardcoded: COMMON_PORTS grows as service cards are added,
    # and a pinned count made this assert fail for the wrong reason every time.
    # The panel shows open ports only once anything is recorded; the full grid
    # is behind "Record more". Seven open in this fixture, so seven chips.
    open_n = js("return (state.workspaces[0].ports||[]).filter(p=>p.open).length")
    chk('only the open ports are shown by default', len(qsa('.svc-chip')) == open_n,
        f'{len(qsa(".svc-chip"))} chips for {open_n} open ports')
    more = qsa('.svc-more')
    chk('a Record-more control is offered', len(more) == 1 and 'Record more' in more[0].inner_text())
    more[0].click(); page.wait_for_timeout(700)
    extras = texts('.svc-chip-extra')
    common = js('return COMMON_PORTS.length')
    extra_n = len(qsa('.svc-chip-extra'))
    total = len(qsa('.svc-chip'))
    chk('3306 stays in the common list, not duplicated as extra',
        not any('3306' in e for e in extras) and total == common + extra_n,
        f'{total} chips = {common} common + {extra_n} extra')

    foot = qsa('.svc-foot .svc-import-btn')
    chk('import button is in the footer', len(foot) == 1)
    chk('import button is not in the hint row at the top',
        not qsa('.svc-hint-row .svc-import-btn'))
    if foot:
        chips = page.query_selector('.svc-chips').bounding_box()
        b = foot[0].bounding_box()
        chk('button sits BELOW the chips', b['y'] > chips['y'] + chips['height'] - 5,
            f"btn y={b['y']:.0f} chips bottom={chips['y']+chips['height']:.0f}")
        panel = page.query_selector('.svc-nav-body').bounding_box()
        chk('button is right-aligned',
            b['x'] + b['width'] > panel['x'] + panel['width'] * 0.75,
            f"btn right={b['x']+b['width']:.0f} panel right={panel['x']+panel['width']:.0f}")

    note = texts('.svc-foot-note')
    chk('footer notes how many extras',
        any('3 ports outside the common list' in n for n in note), str(note))

    cmds = js("return data.find(i=>i.id==='v3-ad-identify').commands.map(c=>sub(c.cmd))")
    chk('card has full scan, targeted scan, then the link step to the Standalone searchmap card - no searchmap run',
        len(cmds) == 3 and cmds[0].startswith('mkdir') and cmds[1].startswith('nmap') and cmds[2] == ''
        and js("return JSON.stringify(data.find(i=>i.id==='v3-ad-identify').commands[2].links)") == '[["v3-recon-searchmap","searchmap card"]]', str(cmds))
    chk('<PORTS> expands incl. non-standard ports',
        '-p 135,445,3306,5040,7680,47001,49664' in cmds[1], cmds[1])
    chk('no JS errors', not errors, str(errors))

chk.finish()
