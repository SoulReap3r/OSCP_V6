#!/usr/bin/env python3
"""Three things the post-exploitation flow was missing: a card you opened
stays open across a refresh; the post-ex cards show their method as numbered
steps in order rather than as a folded fallback list; and a one-line tell
says whether what you hold reaches the Domain Controller."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pw import atlas, Checks

chk = Checks()
PH = 'AD Set: 3 Loot & Proof'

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

    # ── the workflow steps ─────────────────────────────────────────────────
    setup('', '[]')
    head = js("return " + card('v3-sa-postwin') + ".querySelector('.commands-section .wf-divider').textContent")
    chk('the steps follow the primaries inside the Commands section', head.startswith('Then, in this order'), head)
    chk('no separate fallback box is drawn on a workflow card', js("return !" + card('v3-sa-postwin') + ".querySelector('.alt-section')"))
    steps = js("return [...document.querySelectorAll('" + '.task-card[data-id^="v3-sa-postwin"] .cmd-list .wf-cmd .cmd-explain' + "')].map(s=>s.textContent.slice(0,8))")
    chk('steps are numbered on from the four primaries', steps[:3] == ['Step 5: ', 'Step 6: ', 'Step 7: '] and len(steps) >= 5, str(steps))
    chk('each step has the same controls as a primary command',
        js("return [...document.querySelectorAll('" + '.task-card[data-id^="v3-sa-postwin"] .wf-cmd' + "')].every(b=>b.querySelector('.cmd-marks')&&b.querySelector('.cmd-btns')&&b.querySelector('code.cmd-code'))"))
    chk('the Commands count includes them',
        js("return " + card('v3-sa-postwin') + ".querySelector('.commands-section>summary').textContent") == 'Commands (11)')
    cmds = js("return [...document.querySelectorAll('" + '.task-card[data-id^="v3-sa-postwin"] .wf-cmd code.cmd-code' + "')].map(s=>s.textContent)")
    order = ['wmiexec', 'sekurlsa', 'reg save', 'cmdkey', '--local-auth', "-d 'corp.local'", 'bloodhound-python']
    chk('shell > dump > loot > spray local > spray domain > re-collect, in that order',
        all(k in c for k, c in zip(order, cmds)), str([c[:40] for c in cmds]))
    chk('spray steps target the assigned IPs ($ALL_IPS), never a /24 - exam scope',
        any('nxc' in c and '10.0.0.5' in c for c in cmds) and not any('/24' in c for c in cmds), str([c for c in cmds if 'nxc' in c]))
    js("document.getElementById('mode-toggle').click()"); page.wait_for_timeout(1200)
    chk('exam mode keeps the workflow steps',
        js("return " + card('v3-sa-postwin') + ".querySelectorAll('.wf-cmd').length") == 7)
    js("document.getElementById('mode-toggle').click()"); page.wait_for_timeout(1200)
    sa_steps = js("phase=arguments[0];renderAll();return [...document.querySelectorAll('" + '.task-card[data-id^="v3-sa-postwin-standalone"] .wf-cmd' + "')].length", 'Standalone: Loot & Proof (Windows)')
    chk('the standalone post-ex card is a workflow as well', sa_steps >= 5, str(sa_steps))
    lx = js("phase=arguments[0];renderAll();const c=document.querySelector('.task-card[data-id^=\"v3-sa-postlinux\"]');"
            "return {first:c.querySelector('.cmd-code').textContent,steps:[...c.querySelectorAll('.wf-cmd code.cmd-code')].map(s=>s.textContent)}",
            'Standalone: Loot & Proof (Linux)')
    chk('linux post-ex leads with the flag', lx['first'].startswith('cat /root/proof.txt'), lx['first'])
    lorder = ['unshadow', 'authorized_keys', "grep -ri 'password", 'krb5', 'ss -tlnp', 'nxc ssh 10.0.0.5', 'ssh -i']
    chk('linux: crack > keys > loot > domain check > position > spray > keys out, in that order',
        all(k in c for k, c in zip(lorder, lx['steps'])) and len(lx['steps']) == 7, str([c[:30] for c in lx['steps']]))
    js("phase=arguments[0];renderAll()", PH); page.wait_for_timeout(600)

    # ── the domain takeover tell ───────────────────────────────────────────
    setup('', '[]')
    chk('AD set with no DC marked: asks which box is the DC', 'Which box is the DC' in tell(), tell())
    DC = ",{...fresh('DC01'),target:'10.0.0.10',role:'dc',ports:[{port:'445',open:true},{port:'88',open:true}]}"
    setup(DC, '[]')
    chk('DC marked, nothing filed: says nothing reaches it yet', 'Nothing reaches DC01 yet' in tell(), tell())
    setup(DC, "[{user:'svc_sql',secret:'Pass1',kind:'password',machine:'MS01',works:'MS01'}]")
    t = tell()
    chk('a credential never tried on the DC is called out', 'never tried on DC01' in t and 'svc_sql' in t, t)
    chk('and the loose-ends strip repeats it', any('never tried on DC01' in x for x in texts('#loose-ends .loose-end-btn')))
    setup(DC, "[{user:'svc_sql',secret:'Pass1',kind:'password',machine:'MS01',works:'DC01'}]")
    t = tell()
    chk('a credential that works on the DC is the takeover tell', 'Domain takeover credential' in t and 'svc_sql works on DC01' in t, t)
    chk('the tell is green', js("return !!" + card('v3-sa-postwin') + ".querySelector('.dc-tell-go')"))
    js(card('v3-sa-postwin') + ".querySelector('.dc-tell-btn').click()"); page.wait_for_timeout(900)
    chk('its button switches to the DC and opens the proof card',
        js("return current().name==='DC01' && !!document.querySelector('.task-card[data-id^=\"v3-sa-43\"]:not(.collapsed)')"))
    setup(DC, "[{user:'svc_sql',secret:'Pass1',kind:'password',machine:'MS01',works:'MS01'}]",
          "{['svc_sql\\u0000Pass1']:{DC01:{s:'valid',t:'x'}}}")
    chk('a tick in the validity grid on the DC counts as well', 'Domain takeover credential' in tell(), tell())
    setup(DC, "[{user:'svc_sql',secret:'Pass1',kind:'password',machine:'MS01',works:'MS01'}]",
          "{['svc_sql\\u0000Pass1']:{DC01:{s:'invalid',t:'x'}}}")
    chk('a rejected credential is not asked for again', 'Nothing reaches DC01 yet' in tell() and 'rejected' in tell(), tell())
    js("state.active=1;save();fields();phase=arguments[0];renderAll()", PH); page.wait_for_timeout(700)
    chk('on the DC itself the tell says so', 'This is the Domain Controller' in tell(), tell())
    js("state.active=0;save();fields();phase=arguments[0];renderAll()", 'Standalone: Loot & Proof (Windows)'); page.wait_for_timeout(700)
    sa_t = js("const c=document.querySelector('.task-card[data-id^=\"v3-sa-postwin-standalone\"]');const t=c&&c.querySelector('.dc-tell');return t?t.textContent:''")
    chk('the standalone post-ex card carries the tell when the set has a domain', 'DC01' in sa_t, sa_t)
    js("""state={version:2,active:0,workspaces:[{...fresh('BOX'),target:'10.0.0.5',ports:[{port:'445',open:true}]}],
          loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};indexTaskScope();save();fields();phase=arguments[0];renderAll()""",
       'Standalone: Loot & Proof (Windows)'); page.wait_for_timeout(700)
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
        rows is not None and len(rows) == 10 and 'SeImpersonatePrivilege' in rows[0], str(rows))
    js("""document.querySelector('.task-card[data-id="v3-wpe-0"] .leads-btn').click()""")
    page.wait_for_timeout(500)
    chk('the row button jumps to the named card',
        bool(js("return document.querySelector('.task-card[data-id=\"v3-sa-39\"].jump-flash')")))
    js("applyMode('exam');renderAll()")
    page.wait_for_timeout(600)
    chk('exam mode still draws the table (it is the action, not background reading)',
        js("""const d=document.querySelector('.task-card[data-id="v3-wpe-0"] details.sec-if-you-see-this-do-this-next');
            return !!d&&getComputedStyle(d).display!=='none'&&d.querySelectorAll('.leads-row').length===10"""))
    js("applyMode('reference');renderAll()")

    # ── sectioned card: route picker, headings, numbering, folded fallbacks ──
    js("""localStorage.removeItem('oscp-atlas-access');state.workspaces[0].os='windows';save();fields();
          phase='Reference: Pivoting & Tunneling';renderAll();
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
    chk('the evil-winrm route reads proxy, http, connect, iwr, kill, start, check, autoroute, verify',
        cmds[0].startswith('sudo ligolo-proxy') and 'http.server 8081' in cmds[1] and cmds[2].startswith('evil-winrm')
        and cmds[3].startswith('iwr') and 'Stop-Process' in cmds[4] and cmds[5].startswith('Start-Process')
        and cmds[6] == 'Get-Process agent' and cmds[7] == 'autoroute' and cmds[8].startswith('nmap'), str([c[:30] for c in cmds]))
    chk('no other route leaks into the evil-winrm view',
        not any(c.startswith(('certutil', 'smbclient', 'scp ', 'impacket-wmiexec', 'taskkill')) for c in cmds), str([c[:20] for c in cmds]))
    heads = js("return [...document.querySelectorAll('" + C + " .wf-section')].map(h=>h.textContent)")
    chk('each section heading appears once, in order', heads == ['KALI SETUP', 'UPLOAD', 'RUN', 'TUNNEL', 'VERIFY'], str(heads))
    folds = js("return [...document.querySelectorAll('" + C + " .fallback-wrap')].map(d=>[d.open,d.querySelector('.fallback-sum').textContent,d.querySelectorAll('.cmd-block').length])")
    chk('two fallback folds: the upload one and the tunnel one, both collapsed',
        len(folds) == 2 and not folds[0][0] and not folds[1][0] and folds[0][2] == 1 and folds[1][2] == 3, str(folds))
    chk('fallbacks carry no step number', js("return document.querySelectorAll('" + C + " .fallback-wrap .step-no').length") == 0)
    chk('the tunnel fold holds the manual lines with an <iface> placeholder, nothing on the main path',
        js("return [...document.querySelectorAll('" + C + " .fallback-wrap')][1].textContent.includes(\"'<iface>'\")")
        and not any('tuntap' in c or 'ip route add' in c or 'start --tun' in c for c in cmds))
    chk('the fallback says when to use it', 'Use when: no HTTP route back to Kali' in js("return document.querySelector('" + C + " .fallback-wrap .fallback-when').textContent"))
    chk('route tags are gone from the visible text', not js("return [...document.querySelectorAll('" + C + " .cmd-explain')].some(e=>/\\[WIN|\\[LINUX/.test(e.textContent))"))
    chk('the choice is remembered per card', js("return JSON.parse(localStorage.getItem('oscp-atlas-access'))['v3-pivot-0']") == 'WIN · evil-winrm')
    js("localStorage.removeItem('oscp-atlas-access')")

    # ── Loot & Proof: access-level picker on the AD state card ─────────────
    # role gate: the Escalate tab is shared, each box sees one state card
    def state_cards(role):
        return js("""state={version:2,active:0,workspaces:[{...fresh('BOX'),target:'10.0.0.5',os:'windows',role:arguments[0],domain:'corp.local',
              ports:[{port:'445',open:true}],checks:{}}],loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};
              indexTaskScope();save();fields();setPhase('Standalone: Windows Privilege Escalation');setPage('checklist');renderAll();
              return [...document.querySelectorAll('#checks .task-card')].map(c=>c.dataset.id).filter(i=>/state|lowpriv/.test(i))""", role)
    sa, ad = state_cards('standalone'), state_cards('member')
    chk('standalone box: Escalate leads with the standalone state card only', sa[:1] == ['v8-sa-state-win'] and 'v4-ad-state' not in sa, str(sa))
    chk('AD member: Escalate leads with the AD state card, no standalone twin', ad[:2] == ['v4-ad-state', 'v4-ad-lowpriv'] and 'v8-sa-state-win' not in ad, str(ad))
    nums = js("""const out=[];for(const ph of ['AD Set: 1 Breach','Standalone: Windows Privilege Escalation','AD Set: 3 Loot & Proof']){
          setPhase(ph);renderAll();out.push(...[...document.querySelectorAll('#checks .task-card .tn-digits')].map(e=>+e.textContent))}setPhase('Standalone: Windows Privilege Escalation');return out""")
    chk('AD box: 1 Breach, 2 Escalate, 3 Loot & Proof number 1..N with no gaps', nums == list(range(1, len(nums) + 1)), str(nums))
    chk('Loot & Proof no longer holds a state card', not js("return data.some(i=>/Loot & Proof/.test(i.phase)&&/state-/.test(i.id))"))
    js("""localStorage.removeItem('oscp-atlas-access');renderAll();
          document.querySelector('.task-card[data-id="v4-ad-state"]').classList.remove('collapsed')""")
    page.wait_for_timeout(700)
    S = '.task-card[data-id="v4-ad-state"]'
    lab = js("return document.querySelector('" + S + " .access-lab').textContent")
    chips = js("return [...document.querySelectorAll('" + S + " .access-bar:not(.shell-bar) .access-chip')].map(c=>c.textContent)")
    chk('the state card asks for your access level', lab == 'My access on this box is'
        and chips == ['show every level', 'Not sure', 'Low-priv user', 'Local admin', 'SYSTEM', 'Domain admin'], f'{lab} {chips}')
    js("[...document.querySelectorAll('" + S + " .access-chip')].find(c=>c.textContent==='Local admin').click()")
    page.wait_for_timeout(700)
    la = js("return [...document.querySelectorAll('" + S + " .cmd-list > .cmd-block')].filter(b=>!b.classList.contains('access-hide')).map(b=>[b.querySelector('.step-no').textContent,b.querySelector('code.cmd-code').textContent])")
    chk('Local admin shows shell, proof, dump, spray - numbered 1..4',
        [n for n, _ in la] == ['1', '2', '3', '4'] and la[0][1].startswith('impacket-psexec')
        and 'proof.txt' in la[1][1] and la[2][1].startswith('impacket-secretsdump') and '--local-auth' in la[3][1], str(la))
    chk('no other level leaks into Local admin',
        not any(('mk.exe' in c or 'winPEAS' in c or 'local.txt' in c or '-just-dc' in c or c == 'whoami /all') for _, c in la), str([c[:25] for _, c in la]))
    js("localStorage.removeItem('oscp-atlas-access')")

    chk('no JS errors', not errors, str(errors))

chk.finish()
