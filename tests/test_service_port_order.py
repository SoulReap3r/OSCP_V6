#!/usr/bin/env python3
"""The service tabs list cards in port-number order, whatever is open.

Before, open-port cards were lifted to the top, so the tab read SMB, MySQL,
RDP, WinRM, Tomcat, FTP, SSH... and a service could not be found by its number.
The Services panel chips are one port-ordered list too, scan-found ports
included."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pw import atlas, Checks

chk = Checks()

with atlas(1500, 1400) as (page, js, qsa, texts, attrs, errors):
    js("""state={version:2,active:0,workspaces:[{...fresh('BOX'),target:'192.0.2.10',
          ports:[{port:'445',open:true},{port:'3306',open:true},{port:'8080',open:true},
                 {port:'47001',open:true,note:'winrm'},{port:'1000',open:true,note:'custom'}]}],
          loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};
          indexTaskScope();save();fields();renderAll();""")
    page.wait_for_timeout(600)

    # Ordering is what is under test, not visibility: cards for ports this box
    # does not run are hidden now, so show them to see the full sequence.
    js("showAllTabs=true;renderAll()")
    page.wait_for_timeout(500)

    for ph in ('Standalone: Service Enumeration', 'Standalone: Service Exploitation'):
        js("setPhase(arguments[0]);setPage('checklist')", ph)
        page.wait_for_timeout(900)
        order = js("""return [...document.querySelectorAll('#checks .task-card')].map(c=>{
                        const it=data.find(i=>i.id===c.dataset.id);
                        return it?firstPort(it):null})""")
        nums = [n for n in order if n is not None]
        chk(f'{ph.split(": ")[1]}: cards render in port order', nums == sorted(nums), str(nums))
        chk(f'{ph.split(": ")[1]}: open ports are not lifted above lower ports',
            139 in nums and nums.index(139) > nums.index(21), str(nums[:8]))

    js("showAllTabs=false;setPhase('Standalone: Linux Privilege Escalation');setPage('checklist')")
    page.wait_for_timeout(500)
    js("const sn=document.querySelector('details.svc-nav'); if(sn) sn.open=true;")
    # Ordering of the FULL grid is what is under test; the panel shows open
    # ports only by default, so expand it.
    js("showAllPorts=true;renderServiceNav()"); page.wait_for_timeout(500)
    ports = [int(t.split()[0]) for t in texts('.svc-chip .svc-chip-p')]
    chk('service chips are one list in port order', ports == sorted(ports), str(ports))
    chk('scan-found ports slot in by number',
        ports.index(1000) < ports.index(1433) and ports[-1] == 47001, str(ports))

    real = [e for e in errors if 'fonts.g' not in e]
    chk('no JS errors', not real, str(real[:3]))

chk.finish()
