#!/usr/bin/env python3
"""The Findings tab: one page for score, what needs you, machines and findings.

It replaced a Findings page and a Summary page that disagreed with the state:
0% with 300 cards complete, empty results counted as findings, Loot logins shown
as untested, and only the selected machine's work listed. Invented values only."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pw import atlas, Checks

chk = Checks()
SEED = r"""
const P=a=>a.map(p=>({port:String(p),open:true,note:p==80||p==8080?'http Apache':''}));
const st=(status,note,out)=>({status,note:note||'',flagged:false,out:out||{}});
const mk=(name,ip,role,os,ports,owned)=>({...fresh(name),target:ip,role,os,ports:P(ports),checks:{},owned:owned||{user:false,root:false},domain:'corp.local'});
const ms=[mk('MS01','10.0.1.11','member','windows',[80,445],{user:true,root:true}),mk('MS02','10.0.2.12','member','windows',[445,1433]),
 mk('DC01','10.0.2.10','dc','windows',[53,88,389,445]),mk('ALPHA','10.0.1.21','standalone','linux',[22,80,8080],{user:true,root:false}),
 mk('BRAVO','10.0.1.22','standalone','windows',[21,80],{user:true,root:true}),mk('CHARLIE','10.0.1.23','standalone','linux',[22,80])];
state={version:2,active:3,workspaces:ms,loot:{creds:[
  {user:'bob',secret:'Example1',domain:'corp.local',scope:'domain',machine:'MS01',kind:'password',works:'MS02'},
  {user:'svc_sql',secret:'Example2',domain:'corp.local',scope:'domain',machine:'MS01',kind:'password'}],flags:[]},credVal:{},domainChecks:{}};
save();indexTaskScope();
const dom=data.find(i=>i.scope==='domain'&&i.kind==='check').id;
for(const [m,id,s,n,o] of [[3,'v3-sa-web0','done_find','Upload form at /admin accepts .phtml',{0:'example output line'}],
  [3,'v3-sa-3#8080','done_find','Second site on 8080 leaks backup.zip'],[3,'v3-sa-24a','done_none',''],[3,'v3-sa-3','na',''],
  [4,'v3-sa-39','done_find',''],[1,'v4-ad-12-services','blocked','WinRM times out'],[5,'v3-sa-web0','review','login page, version unknown'],
  [1,'v6-exp-mssql','working','']])ms[m].checks[id]=st(s,n,o);
state.domainChecks[dom]=st('done_find','Domain users exported');
save();fields();setPage('findings');
"""
ROWS = "return [...document.querySelectorAll(arguments[0]+' .find-row')].map(r=>r.innerText.replace(/\\s+/g,' '))"

with atlas(960, 1000) as (page, js, qsa, texts, attrs, errors):
    js(SEED)
    body = "document.getElementById('findings-body')"
    chk('there is no Summary tab or page', js("return !document.querySelector('[data-page=\"summary\"]')&&!document.getElementById('page-summary')"))
    chk('blocks run in order of use', texts('#findings-body .find-h') == ['Needs you', 'Machines', 'What you found'])
    top = js("return document.querySelector('.find-score').innerText")
    chk('the score and the gap to a pass lead the page', '40 / 100' in top and '30 more to pass' in top, top)
    chk('the first screen holds the score, needs and machines',
        js("return document.querySelector('.find-machines').getBoundingClientRect().bottom+scrollY") <= 1000,
        str(js("return document.querySelector('.find-machines').getBoundingClientRect().bottom+scrollY")))

    needs = js(ROWS, '.find-needs')
    chk('blocked and review work shows for machines that are not selected',
        any('Blocked MS02' in n and 'WinRM times out' in n for n in needs)
        and any('Review CHARLIE' in n and 'version unknown' in n for n in needs), str(needs))
    chk('an untested credential names only the AD hosts still to try',
        any('svc_sql' in n and 'MS02, DC01' in n and 'MS01' not in n for n in needs), str(needs))
    chk('a login recorded in Loot is not called untested', any('bob' in n and 'No result on DC01' in n for n in needs), str(needs))
    chk('in-progress work is listed last', 'In progress MS02' in needs[-1], needs[-1])

    found = js("return document.querySelector('.find-found').innerText")
    chk('findings lead with your note, for every machine',
        all(x in found for x in ['Upload form at /admin', 'Domain users exported', 'BRAVO']), found)
    chk('a finding on a second port is listed with its port', 'Second site on 8080' in found and 'port 8080' in found, found)
    chk('a finding with no note says so', 'No note written' in found)
    chk('an empty result is not listed as a finding', 'SSRF' not in found)
    folds = js("return [...document.querySelectorAll('#findings-body .find-bucket>summary')].map(s=>s.innerText.replace(/\\s+/g,' ').trim())")
    chk('the record behind the page is folded, with counts', folds == ['Checked, nothing there 1', 'Marked complete or not applicable 1',
        'Credentials by host 2', 'Full evidence by machine 5'], str(folds))
    chk('every fold starts closed', js("return ![...document.querySelectorAll('#findings-body details')].some(d=>d.open)"))
    rows = js("return [...document.querySelectorAll('.find-machines tbody tr')].map(r=>r.innerText.replace(/\\s+/g,' '))")
    chk('the machine table counts findings per machine', any(r.startswith('ALPHA') and '10 / 20 2 ' in r for r in rows), str(rows))
    chk('AD machines show only the flag that scores', any(r.startswith('MS02') and 'local' not in r and 'proof' in r for r in rows), str(rows))

    cell = lambda t: js("return [...document.querySelectorAll('.cv-btn')].find(b=>b.title.startsWith(arguments[0])).title", t)
    chk('the credential grid agrees with Loot', 'valid' in cell('bob on MS02') and 'Loot' in cell('bob on MS02'), cell('bob on MS02'))
    js("[...document.querySelectorAll('.find-bucket')].find(d=>/Credentials by host/.test(d.textContent)).open=true"); page.wait_for_timeout(80)
    js("[...document.querySelectorAll('.cv-btn')].find(b=>b.title.startsWith('svc_sql on DC01')).click()"); page.wait_for_timeout(80)
    chk('a click records a result and the fold stays open', cell('svc_sql on DC01').startswith('svc_sql on DC01: valid')
        and js("return [...document.querySelectorAll('.find-bucket')].find(d=>/Credentials by host/.test(d.textContent)).open"), cell('svc_sql on DC01'))
    chk('and it leaves the untested list', any('svc_sql' in n and 'No result on MS02' in n and 'DC01' not in n for n in js(ROWS, '.find-needs')))
    chk('saved output is in the full evidence', js("return [...document.querySelectorAll('.ev-out')].some(p=>p.textContent.includes('example output line'))"))

    js("[...document.querySelectorAll('.find-needs .find-row')].find(r=>/CHARLIE/.test(r.innerText)).querySelector('.find-open').click()")
    page.wait_for_timeout(900)
    chk('Open goes to the card on the machine it belongs to',
        js("return [page,current().name,!!document.querySelector('.task-card[data-id=\"v3-sa-web0\"]:not(.collapsed)')]") == ['checklist', 'CHARLIE', True],
        str(js("return [page,current().name]")))
    js("setPage('findings');[...document.querySelectorAll('.find-found .find-row')].find(r=>/8080/.test(r.innerText)).querySelector('.find-open').click()")
    page.wait_for_timeout(900)
    got = js("return [current().name,!!document.querySelector('.task-card[data-id=\"v3-sa-3#8080\"]:not(.collapsed)')]")
    chk('Open on a second-port finding reaches that port\'s own card', got == ['ALPHA', True], str(got))

    chk('the report draft button is on the page', js("setPage('findings');return !!document.getElementById('report-draft').onclick"))
    # A second port keeps its own record under <id>#<port>; the report must carry
    # it with the command as that port ran it, and its open items.
    js("""const a=state.workspaces.find(w=>w.name==='ALPHA').checks,id='v3-sa-3';
      a[id]={status:'done_find',note:'first site note',flagged:false,out:{}};
      a[id+'#8080']={status:'done_find',note:'second site note',flagged:false,out:{0:'second site output'},recordedCommands:{0:'example 10.0.1.21:8080'}};
      a[id+'#8443']={status:'review',note:'',flagged:false,out:{}};
      a['v3-sa-14h#8080']={status:'blocked',note:'',flagged:false,out:{}}""")
    md = js("return buildReportDraft()")
    sect = md.split('## ALPHA')[1].split('\n## ')[0]
    chk('the report has both ports of one service, in order',
        0 < sect.find('first site note') < sect.find('second site note') and 'port 8080' in sect, sect[:900])
    chk('a second port keeps its own command and output',
        '$ example 10.0.1.21:8080' in sect and 'second site output' in sect, sect[:900])
    js("""const c=state.workspaces.find(w=>w.name==='ALPHA').checks['v3-sa-3#8080'];delete c.recordedCommands;c.out={3:'nikto output'}""")
    md2 = js("return buildReportDraft()")
    line = next((l for l in md2.splitlines() if l.startswith('[reconstructed command]') and 'nikto' in l), '')
    chk('a command rebuilt for a second port names that port', '10.0.1.21:8080' in line, line or md2[:300])
    left = md.split('## Outstanding and unverified')[1]
    chk('second-port work still open is listed as outstanding', 'port 8443 (Requires review)' in left and 'port 8080 (Blocked)' in left, left[:600])
    chk('each note is reported once', all(md.count(n) == 1 for n in ['first site note', 'second site note', 'Domain users exported']))
    js("localStorage.setItem('oscp-atlas-view',JSON.stringify({page:'summary',phase:phase}))")
    page.reload(); page.wait_for_timeout(1500)
    chk('a browser last left on Summary opens Findings', js("return page") == 'findings', js("return page"))
    js("state={version:2,active:0,workspaces:[fresh('X')],loot:{creds:[],flags:[]},credVal:{},domainChecks:{}};save();fields();setPage('findings')")
    t = js(f"return {body}.innerText")
    chk('an empty notebook says what to do', 'Set a target IP' in t and 'Nothing yet' in t, t)
    chk('no JS errors', not errors, str(errors))

chk.finish()
