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
    chk('a service on one port is not split',
        js("""return [...document.querySelectorAll('#checks .task-card')]
             .filter(c=>c.dataset.id.indexOf('v3-sa-14g')===0).length""") == 1)

    # ── web gate ────────────────────────────────────────────────────────────
    def web_applicable():
        tot = js("return document.querySelectorAll('#checks .task-card').length")
        na = js("""return [...document.querySelectorAll('#checks .task-card')]
                    .filter(c=>c.classList.contains('port-na')).length""")
        return tot - na, tot

    setup([{'port': '5985', 'open': True, 'note': 'http Microsoft HTTPAPI 2.0'},
           {'port': '47001', 'open': True, 'note': 'winrm Microsoft HTTPAPI 2.0'}],
          'Standalone: Web Attacks')
    chk('WinRM reported as http does not pull in the web tab', web_applicable()[0] == 0,
        str(web_applicable()))
    setup([{'port': '8080', 'open': True, 'note': 'unknown'}], 'Standalone: Web Attacks')
    chk('an unidentified service on 8080 does not either', web_applicable()[0] == 0)
    setup(WEB, 'Standalone: Web Attacks')
    a, t = web_applicable()
    chk('a real web server does', a == t and t > 50, f'{a} of {t}')
    setup([{'port': '8443', 'open': True, 'note': 'unknown'}], 'Standalone: Web Attacks',
          checks={'v3-sa-3': {'status': 'done_find'}})
    a, t = web_applicable()
    chk('and so does a finding you recorded yourself, whatever the scan said',
        a == t and t > 50, f'{a} of {t}')

    # ── the guide index is gone ─────────────────────────────────────────────
    setup(WEB)
    js("const sn=document.querySelector('details.svc-nav');if(sn)sn.open=true")
    page.wait_for_timeout(500)
    chk('no guide index above the cards it duplicates', not qsa('.svc-rel'))
    chk('no outstanding-guides counter', not qsa('.svc-nav-guides')
        and 'guides outstanding' not in page.inner_text('#service-nav'))
    chk('port chips are still there', len(qsa('.svc-chip')) > 30)
    chk('nmap import is still there', len(qsa('.svc-import-btn')) == 1)
    chk('no JS errors', not errors, str(errors))

chk.finish()
