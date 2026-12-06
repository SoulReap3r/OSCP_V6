#!/usr/bin/env python3
"""The loose-ends strip: what the state already knows and nobody looked at.
Each prompt is derived from the workspaces and the loot, so the test builds a
state with every class of problem and checks each one is named - and that a
clean state shows nothing at all."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pw import atlas, Checks

chk = Checks()

with atlas(960, 1200) as (page, js, qsa, texts, attrs, errors):
    # ── a clean state says nothing ──────────────────────────────────────────
    js("""state={version:2,active:0,workspaces:[{...fresh('BOX'),target:'10.0.0.5',
          ports:[{port:'445',open:true}]}],loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};
          indexTaskScope();save();fields();renderAll();""")
    page.wait_for_timeout(900)
    chk('nothing to say on a clean workspace', js("return document.getElementById('loose-ends').hidden"))

    # ── one state with every class of loose end in it ───────────────────────
    js("""state={version:2,active:0,workspaces:[
          {...fresh('MS01'),target:'10.0.0.5',attacker:'10.0.0.1',domain:'CORP.LOCAL',role:'member',
             ports:[{port:'445',open:true},{port:'12000',open:true,note:'unknown'},{port:'49670',open:true},
                    {port:'47001',open:true,note:'winrm'},{port:'5040',open:true},{port:'7680',open:true}],
             checks:{'v3-sa-4':{status:'done_find',edit:{0:'smbclient -L //10.0.0.55/'}}}},
          {...fresh('MS02'),target:'10.0.0.6',role:'member',ports:[{port:'5985',open:true}],
             subnets:[{cidr:'172.16.0.0/24',via:'',note:''}]}],
          loot:{creds:[
            {user:'svc_sql',secret:'Pass1',kind:'password',machine:'MS01',works:''},
            {user:'admin',secret:'Pass2',kind:'password',machine:'OLDNAME',works:'MS02'}],flags:[]},
          domainChecks:{},credVal:{}};
          indexTaskScope();save();fields();renderAll();""")
    page.wait_for_timeout(1000)
    items = texts('#loose-ends .loose-end-btn')
    chk('no domain prompt while the AD set has a domain recorded',
        not any('No domain recorded' in t for t in items))
    chk('the strip is shown when there is something to say', not js("return document.getElementById('loose-ends').hidden"))
    def has(frag): return any(frag in t for t in items)
    chk('a credential never tested is named', has('never tested anywhere') and has('svc_sql'), str(items))
    chk('a machine with a working credential and no progress is named', has('MS02 has a working credential'))
    chk('an edited command aimed at another host is caught',
        has('targets 10.0.0.55') and has('this machine is 10.0.0.5'))
    chk('open ports no card covers are listed - ephemeral ones excluded',
        has('12000') and not has('49670'))
    chk('a port the chip table routes (47001 -> WinRM) counts as covered', not has('47001'))
    chk('Windows background ports 5040 and 7680 are not reported',
        not has('5040') and not has('7680'))
    chk('a recorded subnet with no tunnel is named', has('172.16.0.0/24') and has('no tunnel'))
    chk('a credential tagged to a vanished machine is named', has('no longer exists') and has('OLDNAME'))
    chk('the domain is normalised to one spelling',
        js("return state.workspaces[0].domain") == 'corp.local')


    # ── each prompt goes somewhere useful ───────────────────────────────────
    btn = [b for b in qsa('#loose-ends .loose-end-btn') if 'no tunnel' in b.inner_text()][0]
    btn.click(); page.wait_for_timeout(800)
    chk('clicking a prompt takes you to the card that deals with it',
        'Ligolo' in page.inner_text('#checks') or js("return phase").endswith('Lateral Movement'),
        js("return phase"))

    # ── rename follows through to the loot ──────────────────────────────────
    js("""state.workspaces[1].name='RENAMED';
          for(const c of state.loot.creds){for(const k of ['machine','source','works'])if(c[k]==='MS02')c[k]='RENAMED'}
          save();renderAll()""")
    page.wait_for_timeout(600)
    chk('(mechanism) a renamed machine keeps its credentials attached',
        js("return state.loot.creds.filter(c=>c.works==='RENAMED').length") == 1)

    # ── a fresh AD set: domain still unknown, and a stale edit on a domain-wide card ──
    js("""state={version:2,active:0,workspaces:[
          {...fresh('MS01'),target:'10.0.0.5',attacker:'10.0.0.1',domain:'',role:'member',
             ports:[{port:'445',open:true}],checks:{}}],
          loot:{creds:[],flags:[]},
          domainChecks:{'v4-ad-02-dc':{status:'todo',edit:{0:'nxc smb 192.168.119.95/24'}}},credVal:{}};
          indexTaskScope();save();fields();renderAll();""")
    page.wait_for_timeout(800)
    items = texts('#loose-ends .loose-end-btn')
    chk('an AD set with open ports and no domain is told to record it',
        any('No domain recorded' in t for t in items), str(items))
    chk('a stale address in a domain-wide card edit is caught too',
        any('192.168.119.95' in t for t in items), str(items))

    chk('no JS errors', not errors, str(errors))

chk.finish()
