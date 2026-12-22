#!/usr/bin/env python3
"""Per-port service instances, the web-application gate, and the removal of
the guide index. One service on two ports is two pieces of work; a port in the
web range is not a web application; and the port chips are the navigation."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pw import atlas, Checks

chk = Checks()
ENUM = 'Standalone: Service Enumeration'

with atlas(960, 1200) as (page, js, qsa, texts, attrs, errors):
    def setup(ports, phase=ENUM, checks=None):
        js("""state={version:2,active:0,workspaces:[{...fresh('BOX'),target:'10.0.0.5',
              ports:arguments[0].p,checks:arguments[0].c||{}}],
              loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};
              indexTaskScope();save();fields();phase=arguments[0].ph;renderAll();""",
           {'p': ports, 'ph': phase, 'c': checks})
        page.wait_for_timeout(900)

    WEB = [{'port': '80', 'open': True, 'note': 'http Apache httpd 2.4.52'},
           {'port': '443', 'open': True, 'note': 'ssl/https Apache'},
           {'port': '8080', 'open': True, 'note': 'http-alt'}]

    # ── instances ───────────────────────────────────────────────────────────
    setup(WEB)
    ids = js("""return [...document.querySelectorAll('#checks .task-card')]
                 .map(c=>c.dataset.id).filter(i=>i.indexOf('v3-sa-3')===0)""")
    chk('one card per open port the service runs on',
        ids == ['v3-sa-3', 'v3-sa-3#443', 'v3-sa-3#8080'], str(ids))
    chk('the lowest port keeps the bare id, so old progress is not orphaned',
        ids[0] == 'v3-sa-3')
    chk('the port is shown on the split cards only',
        js("""return [...document.querySelectorAll('#checks .task-card')]
             .filter(c=>c.dataset.id.indexOf('v3-sa-3')===0)
             .map(c=>(c.querySelector('.inst-port')||{}).textContent)""")
        == [' · port 80', ' · port 443', ' · port 8080'])
    js("setStatus('v3-sa-3','done_find');setStatus('v3-sa-3#8080','blocked')")
    page.wait_for_timeout(500)
    chk('each instance tracks its own status',
        js("""return ['v3-sa-3','v3-sa-3#443','v3-sa-3#8080']
               .map(i=>chk(current(),i).status)""") == ['done_find', 'todo', 'blocked'])
    chk('commands use the instance port, not the card default',
        js("""const i=data.find(x=>x.id==='v3-sa-3');
              return [sub('curl -s http://<IP>:<PORT>/',undefined,{...i,instPort:'8080'}),
                      sub('curl -s http://<IP>:<PORT>/',undefined,{...i,instPort:'443'})]""")
        == ['curl -s http://10.0.0.5:8080/', 'curl -s http://10.0.0.5:443/'])
    chk('<PROTO> follows what the scan saw on that port',
        js("""const i=data.find(x=>x.id==='v3-sa-3');
              return sub('<PROTO>://<IP>:<PORT>/',undefined,
                         {...i,instPort:'443',instProto:'https'})""")
        == 'https://10.0.0.5:443/')
    # 139 and 445 are two transports of one SMB stack, not two instances.
    setup([{'port':'139','open':True,'note':'netbios-ssn'},
           {'port':'445','open':True,'note':'microsoft-ds'}])
    chk('two transports of one service stay one card',
        js("""return [...document.querySelectorAll('#checks .task-card')]
             .filter(c=>c.dataset.id.indexOf('v3-sa-4')===0).map(c=>c.dataset.id)""") == ['v3-sa-4'])
    setup(WEB)
    # The unknown-port card keeps <PORT> as a placeholder on purpose: that
    # card is about the port YOU found and chose to probe, so filling one in
    # would be picking the target for you.
    chk('a card with no declared port leaves <PORT> for you to fill in',
        '<PORT>' in js("""const i=data.find(x=>x.id==='v3-sa-14e');
               return sub('nc -nv <IP> <PORT>',undefined,i)"""),
        js("""const i=data.find(x=>x.id==='v3-sa-14e');
               return sub('nc -nv <IP> <PORT>',undefined,i)"""))
    chk('a service on one port is not split',
        js("""return [...document.querySelectorAll('#checks .task-card')]
             .filter(c=>c.dataset.id.indexOf('v3-sa-14g')===0).length""") == 1)

    # ── web gate ────────────────────────────────────────────────────────────
    def web_applicable():
        # Cards that do not apply are hidden now rather than folded, so what
        # is on screen IS the applicable set; the foot chip carries the rest.
        on = js("return document.querySelectorAll('#checks .task-card').length")
        hidden = js("""const b=document.querySelector('#checks .na-show');
            return b?parseInt(b.textContent,10)||0:0""")
        return on, on + hidden

    setup([{'port': '5985', 'open': True, 'note': 'http Microsoft HTTPAPI 2.0'},
           {'port': '47001', 'open': True, 'note': 'winrm Microsoft HTTPAPI 2.0'}],
          'Standalone: Web Attacks')
    chk('WinRM reported as http does not pull in the web tab', web_applicable()[0] == 0,
        str(web_applicable()))
    chk('and the hidden ones are offered back at the foot of the list',
        bool(qsa('#checks .na-show')))
    setup([{'port': '8080', 'open': True, 'note': 'unknown'}], 'Standalone: Web Attacks')
    chk('an unidentified service on 8080 does not either', web_applicable()[0] == 0)
    setup(WEB, 'Standalone: Web Attacks')
    a, t = web_applicable()
    chk('a real web server does', a == t and t > 40, f'{a} of {t}')
    setup([{'port': '8443', 'open': True, 'note': 'unknown'}], 'Standalone: Web Attacks',
          checks={'v3-sa-3': {'status': 'done_find'}})
    a, t = web_applicable()
    chk('and so does a finding you recorded yourself, whatever the scan said',
        a == t and t > 40, f'{a} of {t}')

    # ── the guide index is gone ─────────────────────────────────────────────
    setup(WEB)
    js("const sn=document.querySelector('details.svc-nav');if(sn)sn.open=true")
    page.wait_for_timeout(500)
    chk('no guide index above the cards it duplicates', not qsa('.svc-rel'))
    chk('no outstanding-guides counter', not qsa('.svc-nav-guides')
        and 'guides outstanding' not in page.inner_text('#service-nav'))
    chk('the open ports are shown as chips', len(qsa('.svc-chip')) == 3, str(len(qsa('.svc-chip'))))
    chk('the rest of the grid is one click away, not on the page', len(qsa('.svc-more')) == 1)
    chk('nmap import is still there', len(qsa('.svc-import-btn')) == 1)
    # ── an open-port chip is a link to its card ─────────────────────────────
    before = len(qsa('.svc-chip'))
    js("""const c=[...document.querySelectorAll('.svc-chip')]
          .find(c=>c.querySelector('.svc-chip-p').textContent==='80');if(c)c.click()""")
    page.wait_for_timeout(400)
    chk('clicking an open-port chip jumps to that service card, not closes the port',
        len(qsa('.svc-chip')) == before and bool(qsa('.task-card.jump-flash'))
        and 'HTTP' in (page.query_selector('.task-card.jump-flash') or page.query_selector('body')).inner_text()[:200],
        str(len(qsa('.svc-chip'))))
    chk('the grid still toggles ports',
        js("""document.querySelector('.svc-more').click();
            const c=[...document.querySelectorAll('.svc-chip')].find(c=>c.classList.contains('svc-chip-link'));
            return !c"""))
    setup(WEB)
    # ── an open card keeps its title bar on screen while its body scrolls ───
    r = js("""const c=document.querySelector('.task-card');c.classList.remove('collapsed');
        const h=c.querySelector('.task-head');
        // open the sections so the card is tall enough to scroll inside (every section starts folded now)
        c.querySelectorAll('details').forEach(d=>d.open=true);window.scrollTo(0,c.offsetTop+Math.min(300,c.offsetHeight-150));
        return {headY:h.getBoundingClientRect().top,cardY:c.getBoundingClientRect().top}""")
    chk('an open card title sticks under the app bar while its body scrolls',
        r['cardY'] < 0 and r['headY'] >= 0, str(r))
    js("window.scrollTo(0,0)")
    # ── a tab with nothing applicable is hidden, not shown at 0% ────────────
    def tabnames(sel='#tab-group-standalone'):
        return [e.inner_text().split('\n')[0] for e in qsa(sel + ' .tab-btn')]

    setup([{'port': '445', 'open': True, 'note': 'microsoft-ds'},
           {'port': '5985', 'open': True, 'note': 'winrm'}],
          'Standalone: Recon & Scanning')
    names = tabnames()
    chk('a phase with no applicable card is hidden once a scan is recorded',
        'Web Attacks' not in names, str(names))
    chk('the hidden ones are counted, not lost',
        any('hidden' in n for n in names), str(names))
    ghost = qsa('#tab-group-standalone .tab-ghost')
    if ghost:
        ghost[0].click()
        page.wait_for_timeout(700)
        chk('one click puts them all back', 'Web Attacks' in tabnames())
        chk('and offers to hide them again', any('Hide' in n for n in tabnames()))
        back = qsa('#tab-group-standalone .tab-ghost')
        back[0].click() if back else None
        page.wait_for_timeout(500)

    setup([{'port': '445', 'open': True}], 'Standalone: Web Attacks')
    chk('the tab you are looking at is never hidden out from under you',
        'Web Attacks' in tabnames(), str(tabnames()))

    js("""state={version:2,active:0,workspaces:[{...fresh('FRESH')}],
          loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};
          indexTaskScope();save();fields();renderAll();""")
    page.wait_for_timeout(800)
    chk('nothing is hidden before a scan',
        'Web Attacks' in tabnames() and not any('hidden' in n for n in tabnames()))

    # ── nikto is used properly, and never with the DoS tuning ───────────────
    nik = js("""return data.flatMap(i=>(i.commands||[]).concat(i.alternatives||[]))
                  .map(c=>c.cmd).filter(c=>c.indexOf('nikto')>=0)""")
    chk('nikto appears with real options, not bare', len(nik) >= 5, f'{len(nik)} nikto commands')
    chk('every nikto scan is time-boxed or non-interactive',
        all('-maxtime' in c or '-nointeractive' in c for c in nik),
        str([c for c in nik if '-maxtime' not in c and '-nointeractive' not in c]))
    chk('no nikto command enables the denial-of-service tuning',
        not [c for c in nik if '-Tuning' in c and '6' in c.split('-Tuning')[1][:8]],
        str([c for c in nik if '-Tuning' in c]))

    # ── once the OS is known, the other OS's tabs go ────────────────────────
    def os_tabs(osname):
        js("""state={version:2,active:0,workspaces:[{...fresh('BOX'),target:'10.0.0.5',
              os:arguments[0],ports:[{port:'445',open:true,note:'microsoft-ds'}]}],
              loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};
              indexTaskScope();save();fields();phase='Standalone: Recon & Scanning';renderAll();""",
           osname)
        page.wait_for_timeout(800)
        return [e.inner_text().split('\n')[0] for e in qsa('#tab-group-standalone .tab-btn')]

    win = os_tabs('windows')
    chk('a Windows box hides the Linux privesc and post-ex tabs',
        not [t for t in win if t.startswith('Linux')], str(win))
    chk('and keeps the Windows ones', len([t for t in win if 'Windows' in t]) == 2, str(win))
    lin = os_tabs('linux')
    chk('a Linux box hides the Windows ones',
        not [t for t in lin if t.startswith('Windows')], str(lin))
    chk('and keeps the Linux ones', len([t for t in lin if 'Linux' in t]) == 2, str(lin))
    unk = os_tabs('unknown')
    chk('an unknown OS hides neither',
        len([t for t in unk if 'Linux' in t or 'Windows' in t]) == 4, str(unk))
    chk('OS-hidden tabs are still reachable through the same override',
        any('hidden' in t for t in win))

    # ── a Next: pointer never aims at a card this box folded away ───────────
    js("""state={version:2,active:0,workspaces:[{...fresh('BOX'),target:'10.0.0.5',os:'windows',
          ports:[{port:'445',open:true,note:'microsoft-ds'},{port:'3306',open:true,note:'mysql'}]}],
          loot:{creds:[],flags:[]},domainChecks:{},credVal:{}};
          indexTaskScope();save();fields();phase='Standalone: Service Enumeration';renderAll();""")
    page.wait_for_timeout(1200)
    # Compare against what the gate says, not against what rendered - the
    # cards that do not apply are no longer on the page to compare with.
    aimed = js("""const w=current();
        const open=new Set((w.ports||[]).filter(p=>p.open).map(p=>String(p.port)));
        const na=new Set(data.filter(i=>{const r=requiredPorts(i);
            return r&&!r.some(p=>open.has(String(p)))}).map(i=>i.title));
        return [...document.querySelectorAll('#checks .decision-when')].map(e=>e.textContent)
          .filter(t=>{const m=t.match(/Next: (.+?)[.]$/);
                      return m && [...na].some(n=>n.indexOf(m[1])===0)})""")
    chk('no Next: pointer aims at a card folded away on this box', not aimed, str(aimed[:3]))

    # ── the looting cards show their fallbacks ──────────────────────────────
    # Everywhere else a folded list stops five equivalent commands reading as
    # five mandatory steps. On post-exploitation the alternatives ARE the
    # work - you dump every credential store, not the first that answers.
    def alt_state(ph):
        js("phase=arguments[0];renderAll()", ph)
        page.wait_for_timeout(900)
        return (len(qsa('#checks .alt-section[open]')), len(qsa('#checks .alt-section')))

    setup([{'port': '445', 'open': True}], 'Standalone: Windows Post-Exploitation')
    op, tot = alt_state('Standalone: Windows Post-Exploitation')
    chk('post-exploitation shows every fallback list', tot > 0 and op == tot, f'{op} of {tot}')
    op, tot = alt_state('Standalone: Windows Privilege Escalation')
    chk('privilege escalation keeps them folded', op == 0 and tot > 0, f'{op} of {tot}')

    chk('no JS errors', not errors, str(errors))

chk.finish()
