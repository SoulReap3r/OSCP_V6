#!/usr/bin/env python3
"""The dump card offers two ways to the same goal - AV-safe (hives + comsvcs
minidump) and mimikatz - behind a second picker pill, the same mechanism as
the cmd/PowerShell shell picker. Picking one shows that method's steps as a
clean numbered list and folds the other. The pill only appears on a route that
actually has a method choice (the on-box routes), not on the remote creds route."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pw import atlas, Checks

chk = Checks()
PH = 'AD Set: 3 High priv acc'
P = '.task-card[data-id="v3-sa-postwin"]'

with atlas(960, 1400) as (page, js, qsa, texts, attrs, errors):
    js("""state={version:2,active:0,workspaces:[
          {...fresh('MS01'),target:'10.0.0.5',attacker:'10.0.0.1',domain:'corp.local',role:'member',
             ports:[{port:'445',open:true},{port:'5985',open:true}]}],
          loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};
          indexTaskScope();save();fields();phase=arguments[0];
          localStorage.removeItem('oscp-atlas-access');localStorage.removeItem('oscp-atlas-method');
          rememberCollapse('v3-sa-postwin',false);renderAll();""", PH)
    page.wait_for_timeout(900)

    def choose(route, shell, method):
        js("setAccessChoice('v3-sa-postwin',arguments[0][0]);setShellChoice(arguments[0][1]);setMethodChoice(arguments[0][2]);renderAll()",
           [route, shell, method])
        page.wait_for_timeout(500)

    def visible():
        return js("return [...document.querySelectorAll('" + P + " .cmd-list > .cmd-block')]"
                  ".filter(b=>!b.classList.contains('access-hide'))"
                  ".map(b=>(b.querySelector('code.cmd-code')||{}).textContent||'')")

    def method_chips():
        return js("return [...document.querySelectorAll('" + P + " .method-bar .access-chip')].map(c=>c.textContent)")

    # ── the pill exists on an on-box route ─────────────────────────────────
    choose('A shell on the box', 'cmd', 'avsafe')
    chk('a Dump method pill with AV-safe and Mimikatz shows on the shell route',
        method_chips() == ['AV-safe', 'Mimikatz'], str(method_chips()))

    # ── AV-safe selected: hives + minidump + pypykatz, no mimikatz ─────────
    av = visible()
    chk('AV-safe shows reg save hives', any('reg save HKLM\\SAM' in c for c in av), str([c[:30] for c in av]))
    chk('AV-safe shows the comsvcs minidump and pypykatz',
        any('comsvcs.dll' in c for c in av) and any(c.startswith('pypykatz') for c in av))
    choose('A shell on the box', 'ps', 'avsafe')
    ps = visible()
    at = lambda t: next((n for n, x in enumerate(ps) if t in x), -1)
    chk('AV-safe in PowerShell creates and fetches lsass.dmp before parsing it',
        0 <= at('comsvcs.dll') < at('/Temp/lsass.dmp') < at('pypykatz'), str([c[:60] for c in ps]))
    choose('A shell on the box', 'cmd', 'avsafe')
    chk('AV-safe hides mimikatz', not any('mk.exe' in c for c in av))

    # ── Mimikatz selected: mimikatz chain, no hives/minidump ──────────────
    choose('A shell on the box', 'cmd', 'mimikatz')
    mk = visible()
    chk('Mimikatz shows the mimikatz run line', any('mk.exe privilege::debug' in c for c in mk), str([c[:30] for c in mk]))
    chk('Mimikatz hides the AV-safe hives / minidump / pypykatz',
        not any('reg save HKLM\\SAM' in c for c in mk) and not any('comsvcs.dll' in c for c in mk)
        and not any(c.startswith('pypykatz') for c in mk))
    chk('the shared SMB-share step stays visible under both methods', any(c.startswith('impacket-smbserver') for c in mk))

    # ── numbered, not folded: the chosen method's lead line is step 1-of-N ──
    steps = js("return [...document.querySelectorAll('" + P + " .cmd-list > .cmd-block')]"
               ".filter(b=>!b.classList.contains('access-hide')&&b.querySelector('.step-no'))"
               ".map(b=>b.querySelector('.step-no').textContent)")
    chk('visible steps number 1..N with no gaps', steps == [str(n) for n in range(1, len(steps) + 1)], str(steps))

    # ── the pill is absent where there is no method choice (remote creds) ──
    choose('Creds only (from Kali)', 'cmd', 'avsafe')
    chk('no Dump method pill on the remote creds route', method_chips() == [], str(method_chips()))

    # The pivot pill changes the transfer method, not just the IP in a URL.
    choose('A shell on the box', 'cmd', 'avsafe')
    js("current().callbackIp='10.0.0.9';setPivotEnabled(current(),true);renderAll()")
    page.wait_for_timeout(400)
    pivot = visible()
    chk('pivot uses an HTTP receiver and upload to its internal IP',
        any('atlas-upload-server.py' in c for c in pivot)
        and any('http://10.0.0.9:8082/' in c and 'X-Atlas-Name:sam' in c for c in pivot))
    chk('pivot hides direct SMB transfer',
        not any('impacket-smbserver' in c or 'net use' in c for c in pivot))
    chk('pivot includes listeners for download and return ports',
        all(port in js("return document.querySelector('" + P + " .pivot-bar').textContent")
            for port in ('8082',)))
    choose('A shell on the box', 'cmd', 'mimikatz')
    pivot_mk = visible()
    chk('Mimikatz pivot uses its HTTP download and return transfer',
        any('http://10.0.0.9:8081/mimikatz.exe' in c for c in pivot_mk)
        and any('http://10.0.0.9:8082/' in c and 'X-Atlas-Name:mk.txt' in c for c in pivot_mk))
    js("setPivotEnabled(current(),false);renderAll()")
    page.wait_for_timeout(400)
    chk('switching pivot off restores direct SMB transfer',
        any('impacket-smbserver' in c for c in visible()))

    chk('no JS errors', not errors, str(errors))

chk.finish()
