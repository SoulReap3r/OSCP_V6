'use strict';
const $=id=>document.getElementById(id), KEY='oscp-atlas-v2';
let data=[],phase='All',page='checklist',state={version:2,active:0,workspaces:[fresh('Practice lab')],loot:{creds:[],flags:[]}};
function fresh(name){return {id:Array.from(crypto.getRandomValues(new Uint32Array(4))).join('-'),name,target:'',attacker:'',callbackIp:'',domain:'',scope:'',checks:{},entries:[],legacy:{},
  role:'standalone',os:'unknown',owned:{user:false,root:false},ports:[],subnets:[]}}

/* Fields added after v2 shipped — backfilled defensively so old saves keep working */
function workspaceId(w){return w.id||('legacy:'+w.name)}
function migrateWorkspaceIds(workspaces){
  const used=new Set(workspaces.map(w=>w.id).filter(Boolean));
  for(const w of workspaces){
    if(w.id)continue;
    const base=workspaceId(w);let id=base,n=1;
    while(used.has(id))id=base+':'+(++n);
    w.id=id;used.add(id);
  }
}
function ensureMachineFields(w){
  if(typeof w.role!=='string')w.role='standalone';
  if(typeof w.os!=='string')w.os='unknown';
  if(typeof w.access!=='string')w.access='';
  // One spelling of the domain across every box. Kerberos does not care about
  // case but substitution does: SECURA.YZX on one machine and secura.yzx on
  // the next produced two different command lines for the same domain.
  if(typeof w.domain==='string')w.domain=w.domain.trim().replace(/^['"]+|['"]+$/g,'').toLowerCase();
  if(!w.owned||typeof w.owned!=='object'||Array.isArray(w.owned))w.owned={user:false,root:false};
  if(!Array.isArray(w.ports))w.ports=[];
  if(!Array.isArray(w.subnets))w.subnets=[];
  // Machines can be dual-homed. The primary interface is what $IP resolves to.
  if(!Array.isArray(w.ifaces)||!w.ifaces.length){
    w.ifaces=[{name:'eth0',ip:w.target||'',primary:true}];
  }
  if(!w.ifaces.some(f=>f.primary))w.ifaces[0].primary=true;
  const prim=w.ifaces.find(f=>f.primary);
  if(prim)w.target=prim.ip||'';
}

/* The /24 an address sits in, or '' if it is not a plain IPv4 host address */
function validWorkbookIPv4(ip){
  return typeof ip==='string'&&ip.split('.').length===4&&ip.split('.').every(part=>/^(0|[1-9]\d{0,2})$/.test(part)&&Number(part)<=255);
}
function netOf(ip){
  const hit=(ip||'').trim().match(/^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}$/);
  return hit?hit[1]:'';
}
function machineNets(m){
  return [...new Set((m.ifaces||[]).map(f=>netOf(f.ip)).filter(Boolean))];
}

/* Full-screen editor for anything that outgrows its box */
function openBigEditor(title,value,onChange){
  const ov=el('div',null,'modal-overlay');
  const box=el('div',null,'modal-box');
  const head=el('div',null,'modal-head');
  head.append(el('h3',title));
  const close=el('button','✕ Close','modal-close');
  head.append(close);
  const ta=el('textarea',null,'modal-text');
  ta.value=value;
  ta.spellcheck=false;
  ta.oninput=()=>onChange(ta.value);
  box.append(head,ta);
  ov.append(box);
  const shut=()=>{ov.remove();document.removeEventListener('keydown',esc)};
  const esc=e=>{if(e.key==='Escape')shut()};
  close.onclick=shut;
  ov.onclick=e=>{if(e.target===ov)shut()};
  document.addEventListener('keydown',esc);
  document.body.append(ov);
  ta.focus();
  return ta;
}
/* Small ⤢ button that opens a textarea full screen and keeps both in sync */
function expandBtn(title,ta,onChange){
  const b=el('button','⤢','expand-btn');
  b.type='button';
  b.title='Expand to full screen';
  b.setAttribute('aria-label','Expand '+title+' to full screen');
  b.onclick=e=>{
    e.stopPropagation();
    openBigEditor(title,ta.value,v=>{ta.value=v;onChange(v)});
  };
  return b;
}

const ROLES={standalone:'Standalone',member:'AD · Member server',dc:'AD · Domain Controller'};
const OSES={unknown:'OS unknown',linux:'Linux',windows:'Windows'};

/* Common OSCP ports. `task` is matched against checklist titles for the jump button. */
const COMMON_PORTS=[
 ['21','ftp','FTP enumeration'],['22','ssh','SSH enumeration'],['23','telnet','Telnet'],
 ['25','smtp','SMTP enumeration'],['53','dns','DNS enumeration'],['69','tftp','TFTP enumeration'],
 ['79','finger','Legacy UNIX services'],['80','http','HTTP/HTTPS enumeration'],
 ['88','kerberos','Kerberos enumeration'],['110','pop3','POP3 / IMAP'],['111','rpcbind','RPC / RID cycling'],
 ['135','msrpc','RPC / RID cycling'],['139','netbios','SMB enumeration'],['143','imap','POP3 / IMAP'],
 ['161','snmp','SNMP enumeration'],['389','ldap','LDAP enumeration'],['443','https','HTTP/HTTPS enumeration'],
 ['445','smb','SMB enumeration'],['512','exec','Legacy UNIX services'],['513','login','Legacy UNIX services'],
 ['514','shell','Legacy UNIX services'],['636','ldaps','LDAP enumeration'],['873','rsync','rsync enumeration'],
 ['1433','mssql','MSSQL enumeration'],['1521','oracle','Oracle TNS'],['2049','nfs','NFS enumeration'],
 ['3128','squid','Open proxy'],['3268','gc','LDAP enumeration'],['3306','mysql','MySQL / MariaDB'],
 ['3389','rdp','RDP enumeration'],['5432','postgres','PostgreSQL enumeration'],['5900','vnc','VNC enumeration'],
 ['5984','couchdb','Elasticsearch / MongoDB'],['5985','winrm','WinRM enumeration'],
 ['5986','winrm-ssl','WinRM enumeration'],['6000','x11','X11 enumeration'],['6379','redis','Redis'],
 ['8006','proxmox','HTTP/HTTPS enumeration'],['8009','ajp','AJP / Ghostcat'],
 ['8080','http-alt','HTTP/HTTPS enumeration'],['8443','https-alt','HTTP/HTTPS enumeration'],
 ['9200','elastic','Elasticsearch / MongoDB'],['27017','mongodb','Elasticsearch / MongoDB'],
 ['47001','winrm','WinRM enumeration']
];
const PORT_TASK=Object.fromEntries(COMMON_PORTS.map(([p,,t])=>[p,t]));
const PORT_SERVICE=Object.fromEntries(COMMON_PORTS.map(([p,s])=>[p,s]));

/* Reverse of PORT_TASK: which ports a service task needs in order to matter */
const TASK_PORTS={};
COMMON_PORTS.forEach(([p,,t])=>{if(t)(TASK_PORTS[t]=TASK_PORTS[t]||[]).push(p)});
/* Which ports a task needs before it is worth doing. An explicit `ports` list
   on the task wins; the title heuristic stays as the fallback for tasks that
   do not declare one. */
function requiredPorts(item){
  if(Array.isArray(item.ports)&&item.ports.length)return item.ports.map(String);
  const t=item.title.toLowerCase();
  for(const task in TASK_PORTS){
    if(t.indexOf(task.toLowerCase())>=0)return TASK_PORTS[task];
  }
  return null;
}

/* Lowest port a card is about, for port-number ordering. No port sorts first. */
/* The three cards that apply whatever the scan said lead the service tabs.
   Any OTHER card with no port is a gate that closes the tab - the triage
   step - and sorts last, not first: a portless card is not automatically a
   lead card, and the triage gate was rendering fourth because it was. */
const LEAD_CARDS=new Set(['v6-exp-intro','v3-enum-nxcplus','v3-sa-14e']);
function firstPort(item){
  if(item&&item.instPort)return parseInt(item.instPort,10);
  const ps=(requiredPorts(item)||[]).map(p=>parseInt(p,10)).filter(n=>!isNaN(n));
  if(ps.length)return Math.min(...ps);
  return LEAD_CARDS.has(baseId(item.id))?-1:Number.MAX_SAFE_INTEGER;
}

function isServicePhase(ph){return /Service (Enumeration|Exploitation)$/.test(ph||'')}
/* Once you know which OS the box runs, half the privilege-escalation and
   post-exploitation material is about the other one. It is not optional work
   you have not done yet, it is work that cannot apply, and on a half-width
   window those four tabs are a row you scroll past every time. Driven by the
   OS field on the workspace - set it yourself or let the nmap import guess
   it - so it is a statement you made, not something inferred behind your
   back. 'unknown' keeps everything visible. */
const OS_PHASES={
  linux:['Standalone: Linux Privilege Escalation','Standalone: Linux Post-Exploitation'],
  windows:['Standalone: Windows Privilege Escalation','Standalone: Windows Post-Exploitation'],
};
/* 2026-12-10 (v9): role gate. The Escalate tab is shared by the Standalone and
   AD groups, so an AD-only card (the AD "Which state am I in?", the AD
   low-priv card) used to show on standalone boxes too, beside the standalone
   twin. A card with forRole:'ad' shows only when this workspace's Role in the
   workbook is AD member or DC; forRole:'standalone' only when it is
   standalone. Same gate as the OS one: it reads a statement you made. */
function roleExcludes(w,i){
  const f=i&&i.forRole;if(!f)return false;
  const ad=!!w&&(w.role==='member'||w.role==='dc');
  return f==='ad'?!ad:f==='standalone'?ad:false;
}
function osExcludes(w,phase){
  const os=(w&&w.os)||'unknown';
  if(os!=='linux'&&os!=='windows')return false;
  const other=os==='linux'?'windows':'linux';
  return OS_PHASES[other].includes(phase);
}

/* ── Is there actually a web application here? ─────────────────────────────
   A port being 80, 443, 8080 or 8443 is not the same as a web application
   being there. nmap labels WinRM on 5985 and 47001 "http"; a proprietary
   service squats on 8080 as often as Tomcat does; 8443 is frequently not TLS
   at all. Treating any of those as a web app pulled the whole 57-card Web
   Attacks tab onto the box, which is most of a screen of guides for something
   that may not exist.

   The gate is a finding, not a port number: either the scan note on a web
   port names http/https/a web server, or you have recorded a finding on the
   HTTP/HTTPS enumeration card. Until one of those is true the tab is still
   there and still one click away - it just does not claim to apply. */
const WEB_PORTS=['80','443','8080','8443','8000','8888'];
function webConfirmed(w){
  for(const p of (w.ports||[])){
    if(!p.open)continue;
    const note=((p.note||'')).toLowerCase();
    if(/http|www|nginx|apache|iis|tomcat|jetty|lighttpd|caddy/.test(note)
       &&!/winrm|wsman|httpapi/.test(note))return true;
  }
  // A finding recorded against the web enumeration card counts, whatever the
  // scan said - you looked, and there was something there.
  for(const k of Object.keys(w.checks||{}))
    if(baseId(k)==='v3-sa-3'&&String((w.checks[k]||{}).status||'').startsWith('done_find'))
      return true;
  return false;
}

/* ── Service instances ─────────────────────────────────────────────────────
   One service can run on more than one port on the same host: a web server on
   80 and 8080, WinRM on 5985 and 5986, HTTP and HTTPS side by side. Those are
   separate pieces of work with separate findings, so each open port a card
   covers becomes its own instance, tracked under `<id>#<port>`.

   The lowest open port keeps the bare id. That is what makes this safe to
   ship: every workspace saved before instances existed keeps its progress on
   the port it was almost certainly about, and nothing is migrated. */
function baseId(id){return String(id).split('#')[0]}
/* Two ports that are two transports of one service, not two instances of it.
   SMB on 139 and 445 is one SMB stack and nobody tracks them apart; LDAP on
   389, 636 and 3268 is one directory. Splitting those produced two identical
   cards with two statuses for one piece of work. */
const SAME_SERVICE=[['139','445'],['389','636','3268']];
function instancePorts(i,w){
  const req=requiredPorts(i);
  if(!req||!req.length)return [null];
  const open=(w.ports||[]).filter(p=>p.open).map(p=>String(p.port));
  let mine=req.map(String).filter(p=>open.includes(p))
              .sort((a,b)=>(parseInt(a,10)||0)-(parseInt(b,10)||0));
  for(const grp of SAME_SERVICE){
    const hit=mine.filter(p=>grp.includes(p));
    if(hit.length>1)mine=mine.filter(p=>!grp.includes(p)||p===hit[0]);
  }
  return mine.length?mine:[null];
}
/* The protocol the scan actually saw on that port, not the one the number
   implies - 8443 is routinely plain http on a lab box, and 5985 is http that
   is not a web application at all. */
function portProto(w,port){
  const p=(w.ports||[]).find(x=>String(x.port)===String(port));
  const note=((p&&p.note)||'').toLowerCase();
  if(/ssl|https|tls/.test(note))return 'https';
  if(/http/.test(note))return 'http';
  return '';
}
function instancesOf(i,w){
  if(!isServicePhase(i.phase))return [i];
  const ports=instancePorts(i,w);
  if(ports.length<2)return [i];
  return ports.map((p,n)=>({...i,
    id:n===0?i.id:i.id+'#'+p,
    instPort:String(p),
    instProto:portProto(w,p)}));
}

/* Send the user to the checklist task that covers a service */
function gotoTaskByTitle(term){
  if(!term)return;
  const hit=data.find(i=>i.title.toLowerCase().includes(term.toLowerCase()));
  if(!hit)return;
  setPhase(hit.phase);
  const s=$('search');if(s)s.value='';
  setPage('checklist');
  flashCard(hit.id,false);
}

function valid(s){
  return s&&s.version===2&&Number.isInteger(s.active)&&Array.isArray(s.workspaces)
    &&s.workspaces.length>0&&s.active>=0&&s.active<s.workspaces.length
    &&s.workspaces.every(w=>w&&['name','target','scope'].every(k=>typeof w[k]==='string')
    &&w.checks&&typeof w.checks==='object'&&!Array.isArray(w.checks)
    &&Object.values(w.checks).every(c=>c&&STATUS_ORDER.includes(c.status)&&typeof c.note==='string')
    &&Array.isArray(w.entries)&&w.entries.every(e=>e&&['Observed','Hypothesis','Unknown'].includes(e.type)&&typeof e.text==='string'&&typeof e.time==='string')
    &&w.legacy&&typeof w.legacy==='object'&&!Array.isArray(w.legacy));
}

function notify(t){const n=$('notice');if(n){n.textContent=t;n.hidden=false}}
function save(){
  try{
    state.savedAt=Date.now();
    localStorage.setItem(KEY,JSON.stringify(state));
  }catch(e){notify('Saving failed. Export a backup now: '+e.message)}
  queueServerWrite();
  queueFileWrite();
}

/* ─────────── Durable file-backed storage ───────────
   localStorage is per-browser and dies with site data. When the browser
   supports it, mirror every save into a real .json file the user picks
   once; the handle lives in IndexedDB so it survives restarts. */
const FS_OK=typeof window!=='undefined'&&typeof window.showSaveFilePicker==='function';
const IDB_NAME='oscp-atlas-fs',IDB_STORE='handles';
let fileHandle=null,fileTimer=null,syncState='off';

function idbOpen(){
  return new Promise((res,rej)=>{
    const r=indexedDB.open(IDB_NAME,1);
    r.onupgradeneeded=()=>{r.result.createObjectStore(IDB_STORE)};
    r.onsuccess=()=>res(r.result);
    r.onerror=()=>rej(r.error);
  });
}
function idbPut(k,v){
  return idbOpen().then(db=>new Promise((res,rej)=>{
    const tx=db.transaction(IDB_STORE,'readwrite');
    tx.objectStore(IDB_STORE).put(v,k);
    tx.oncomplete=()=>res();tx.onerror=()=>rej(tx.error);
  }));
}
function idbGet(k){
  return idbOpen().then(db=>new Promise((res,rej)=>{
    const tx=db.transaction(IDB_STORE,'readonly');
    const q=tx.objectStore(IDB_STORE).get(k);
    q.onsuccess=()=>res(q.result);q.onerror=()=>rej(q.error);
  }));
}

/* ─────────── Server-backed storage ───────────
   When the app is served by server.py the state lives on the server, so it
   follows the user to any device instead of being trapped in one browser's
   localStorage. localStorage stays as an offline cache and as the migration
   source the first time a browser meets an empty server. */
let serverSync=false,serverTimer=null;
const TOKEN_KEY='oscp-atlas-token';
function apiHeaders(){
  const h={'Content-Type':'application/json'};
  let t='';try{t=localStorage.getItem(TOKEN_KEY)||''}catch(e){}
  if(t)h['X-Atlas-Token']=t;
  return h;
}
/* ═══════════════ Conflict merge ═══════════════
   The server rejects a save with 409 when its copy is newer. The old handler
   answered by doing state=theirs, which silently threw away whatever you had
   just done — two tabs, or a background write racing a manual one, was enough
   to lose work. There is no common ancestor to diff against, so this unions
   the two copies and lets the side holding more work win each field. A merge
   that keeps one extra stale note is survivable; a discarded status is not. */
function mergeChecks(mine,theirs){
  const out={...(theirs||{})};
  for(const [id,lc] of Object.entries(mine||{})){
    const rc=out[id];
    if(!rc){out[id]=lc;continue}
    const rank=s=>STATUS_RANK[s]||0;
    const keepLocal=rank(lc.status)>=rank(rc.status);
    out[id]={
      ...rc,...lc,
      status:keepLocal?lc.status:rc.status,
      note:lc.note??rc.note??'',
      noteAlternatives:[...new Set([...(rc.noteAlternatives||[]),...(lc.noteAlternatives||[]),rc.note])].filter(v=>typeof v==='string'&&v!==lc.note),
      flagged:!!(lc.flagged||rc.flagged),
      // per-command maps union; on a key clash the local text wins
      out:{...(rc.out||{}),...(lc.out||{})},
      recordedCommands:{...(rc.recordedCommands||{}),...(lc.recordedCommands||{})},
      edit:{...(rc.edit||{}),...(lc.edit||{})},
      res:{...(rc.res||{}),...(lc.res||{})},
      struck:{...(rc.struck||{}),...(lc.struck||{})},
      hidden:{...(rc.hidden||{}),...(lc.hidden||{})},
      custom:[...(rc.custom||[]),...(lc.custom||[])]
        .filter((c,i,a)=>a.findIndex(x=>x&&c&&x.cmd===c.cmd)===i),
    };
  }
  return out;
}
function mergePorts(mine,theirs){
  const by=new Map();
  for(const p of theirs||[])by.set(String(p.port),{...p});
  for(const p of mine||[]){
    const t=by.get(String(p.port));
    by.set(String(p.port),t?{...t,...p,open:!!(p.open||t.open),
      note:(p.note||'').trim()||t.note||''}:{...p});
  }
  return [...by.values()];
}
function mergeWorkspaces(mine,theirs){
  const by=new Map();
  for(const w of theirs||[])by.set(workspaceId(w),{...w});
  for(const w of mine||[]){
    const t=by.get(workspaceId(w));
    if(!t){by.set(workspaceId(w),{...w});continue}
    const seen=new Set();
    const entries=[...(t.entries||[]),...(w.entries||[])].filter(e=>{
      const k=(e&&e.time||'')+'|'+(e&&e.text||'');
      if(seen.has(k))return false;seen.add(k);return true;});
    by.set(workspaceId(w),{...t,...w,
      checks:mergeChecks(w.checks,t.checks),
      ports:mergePorts(w.ports,t.ports),
      entries:entries,
      target:(w.target||'').trim()||t.target||'',
      domain:(w.domain||'').trim()||t.domain||'',
      attacker:(w.attacker||'').trim()||t.attacker||'',
      owned:{user:!!((w.owned||{}).user||(t.owned||{}).user),
             root:!!((w.owned||{}).root||(t.owned||{}).root)},
    });
  }
  return [...by.values()];
}
const credentialMergeKey=c=>(c.user||'')+'\u0000'+(c.secret||'');
function credentialKeySet(s){return new Set((s.loot?.creds||[]).map(credentialMergeKey))}
let syncedCredentialKeys=null;
function mergeStates(mine,theirs,baseKeys){
  if(!theirs||!valid(theirs))return mine;
  if(!mine||!valid(mine))return theirs;
  const creds=new Map();
  for(const c of ((theirs.loot||{}).creds)||[])creds.set(credentialMergeKey(c),{...c});
  for(const c of ((mine.loot||{}).creds)||[]){
    const prev=creds.get(credentialMergeKey(c))||{};
    const merged={...prev,...c};
    /* Next Moves login probes: keep both sides' */
    if(prev.probes||c.probes){const seen=new Set();merged.probes=[...(prev.probes||[]),...(c.probes||[])].filter(p=>{const k=[p.host,p.proto,p.result].join('|');if(seen.has(k))return false;seen.add(k);return true})}
    creds.set(credentialMergeKey(c),merged);
  }
  if(baseKeys){
    const local=credentialKeySet(mine),remote=credentialKeySet(theirs);
    for(const key of baseKeys)if(!local.has(key)||!remote.has(key))creds.delete(key);
  }
  const flagKey=f=>(f&&(f.machine||f.source)||'')+'|'+(f&&(f.value||f.text)||'');
  const flags=new Map();
  for(const f of ((theirs.loot||{}).flags)||[])flags.set(flagKey(f),f);
  for(const f of ((mine.loot||{}).flags)||[])flags.set(flagKey(f),f);
  const cv={...(theirs.credVal||{})};
  for(const [k,hosts] of Object.entries(mine.credVal||{}))
    cv[k]={...(cv[k]||{}),...hosts};
  migrateWorkspaceIds(mine.workspaces);migrateWorkspaceIds(theirs.workspaces);
  const ws=mergeWorkspaces(mine.workspaces,theirs.workspaces);
  const active=ws.findIndex(w=>workspaceId(w)===workspaceId(mine.workspaces[mine.active]));
  return {
    ...theirs,...mine,
    workspaces:ws,
    active:active,
    domainChecks:mergeChecks(mine.domainChecks,theirs.domainChecks),
    paths:{...(theirs.paths||{}),...(mine.paths||{}),manual:{...(((theirs.paths||{}).manual)||{}),...(((mine.paths||{}).manual)||{})}},
    credVal:cv,
    loot:{...(theirs.loot||{}),...(mine.loot||{}),
      creds:[...creds.values()],flags:[...flags.values()],
      enumUsers:[...new Set([...(((theirs.loot||{}).enumUsers)||[]),
                             ...(((mine.loot||{}).enumUsers)||[])])],
      sprayLists:{...(((theirs.loot||{}).sprayLists)||{}),
                  ...(((mine.loot||{}).sprayLists)||{})}},
    notebookName:(mine.notebookName||'').trim()||theirs.notebookName||'',
  };
}

let pendingWrite=null,editGeneration=0;
function cacheSyncedState(){
  try{localStorage.setItem(KEY,JSON.stringify(state))}catch(e){notify('Browser backup failed: '+e.message)}
}
function pushServer(){
  if(!serverSync)return Promise.resolve(false);
  if(!pendingWrite)pendingWrite=flushServer().finally(()=>{pendingWrite=null});
  return pendingWrite;
}
async function flushServer(){
  let conflicts=0;
  try{
    for(;;){
      const generation=editGeneration, sent=state;
      const headers={...apiHeaders(),'X-Atlas-Revision':String(state.revision||0)};
      const sentKeys=credentialKeySet(state);
      const r=await fetch('api/state',{method:'PUT',headers,body:JSON.stringify(state)});
      if(sent!==state)continue;
      if(r.status===409){
        const body=await r.json();
        if(!valid(body.state)||++conflicts>3)throw Error('Save conflict. Retry after the other tab finishes.');
        state=mergeStates(state,body.state,syncedCredentialKeys);
        syncedCredentialKeys=credentialKeySet(body.state);
        state.revision=body.state.revision||0;
        state.savedAt=Math.max(Date.now(),(body.state.savedAt||0)+1,state.savedAt||0);
        state.workspaces.forEach(ensureMachineFields);
        cacheSyncedState();queueFileWrite();indexTaskScope();fields();renderAll();
        continue;
      }
      if(!r.ok)throw Error(r.status===401?'Access token required':'Server returned '+r.status);
      const ack=await r.json();
      if(!ack.ok)throw Error('Server did not acknowledge the save');
      syncedCredentialKeys=sentKeys;
      state.revision=ack.revision||0;
      cacheSyncedState();
      if(generation!==editGeneration)continue;
      setSync('saved');return true;
    }
  }catch(e){
    setSync('error');notify('Server save failed: '+e.message);return false;
  }
}
function queueServerWrite(){
  editGeneration++;
  if(!serverSync)return;
  setSync('pending');
  clearTimeout(serverTimer);
  serverTimer=setTimeout(pushServer,800);
}

/* Returns true when the app is being served by server.py */
async function initServerSync(){
  let payload=null;
  try{
    const r=await fetch('api/state',{headers:apiHeaders(),cache:'no-store'});
    if(!r.ok)return false;
    payload=await r.json();
  }catch(e){return false}

  serverSync=true;
  const remote=payload&&payload.state;
  if(valid(remote)&&remote.revision===state.revision)syncedCredentialKeys=credentialKeySet(remote);
  const localAt=state.savedAt||0,remoteAt=(remote&&remote.savedAt)||0;
  // How much real work a state holds. Saves written before savedAt existed
  // carry no timestamp, so content is the tie-breaker that protects them.
  const weigh=s=>!s||!Array.isArray(s.workspaces)?-1
    :s.workspaces.reduce((n,w)=>n+Object.keys(w.checks||{}).length+(w.workbookNote?1:0),0);
  const localWeight=weigh(state),remoteWeight=weigh(remote);

  if(!remote||!valid(remote)||(remoteWeight<=0&&localWeight>0)){
    // Server is empty or holds nothing but a default workspace — this browser's
    // existing progress becomes the server copy.
    await pushServer();return true;
  }else if(remoteAt>localAt||(remoteAt===localAt&&remoteWeight>localWeight)){
    state=remote;
    syncedCredentialKeys=credentialKeySet(remote);
    state.workspaces.forEach(w=>{w.attacker=w.attacker||'';w.domain=w.domain||''});
    state.workspaces.forEach(ensureMachineFields);
    fields();cacheSyncedState();
  }else if(localAt>remoteAt||localWeight>remoteWeight){
    await pushServer();return true;
  }
  setSync('saved');
  return true;
}

const SYNC_LABEL={off:'💾 Link file',pending:'💾 Saving…',saved:'💾 Saved',
                  reconnect:'💾 Reconnect',error:'💾 Save failed',unsupported:'💾 Export only'};
const SYNC_LABEL_SERVER={pending:'☁ Saving…',saved:'☁ Synced',error:'☁ Offline'};
function setSync(s){
  syncState=s;
  const b=$('filesync');if(!b)return;
  b.textContent=(serverSync&&SYNC_LABEL_SERVER[s])||SYNC_LABEL[s]||SYNC_LABEL.off;
  b.classList.toggle('sync-on',s==='saved'||s==='pending');
  b.classList.toggle('sync-warn',s==='reconnect'||s==='error');
  b.title={
    off:'Save progress to a file on disk as well as in this browser',
    pending:'Writing changes to your file…',
    saved:'Every change is being written to your linked file',
    reconnect:'Click to re-grant access to your saved file',
    error:'Could not write the file — click to retry',
    unsupported:'This browser cannot write files directly; use Export for backups'
  }[s]||'';
}

async function writeFileNow(){
  if(!fileHandle)return;
  try{
    const w=await fileHandle.createWritable();
    await w.write(JSON.stringify(state,null,2));
    await w.close();
    setSync('saved');
  }catch(e){
    setSync('error');
  }
}
function queueFileWrite(){
  if(!fileHandle||syncState==='reconnect')return;
  setSync('pending');
  clearTimeout(fileTimer);
  fileTimer=setTimeout(writeFileNow,1000);
}

async function linkFile(){
  if(!FS_OK){notify('This browser cannot write files directly — use ↓ Export for backups.');return}
  try{
    fileHandle=await window.showSaveFilePicker({
      suggestedName:'oscp-atlas.json',
      types:[{description:'OSCP Atlas progress',accept:{'application/json':['.json']}}]
    });
    await idbPut('file',fileHandle);
    await writeFileNow();
    notify('Linked. Every change is now written to that file as well as this browser.');
  }catch(e){
    if(e.name!=='AbortError')notify('Could not link file: '+e.message);
  }
}

async function reconnectFile(){
  if(!fileHandle)return;
  try{
    const perm=await fileHandle.requestPermission({mode:'readwrite'});
    if(perm!=='granted'){notify('File access declined — still saving in this browser.');return}
    const parsed=await readLinkedFile();
    if(parsed&&(parsed.savedAt||0)>(state.savedAt||0)){
      state=parsed;
      state.workspaces.forEach(ensureMachineFields);
      fields();
      notify('Loaded the newer copy from your file.');
    }
    await writeFileNow();
  }catch(e){setSync('error')}
}

async function readLinkedFile(){
  if(!fileHandle)return null;
  try{
    const f=await fileHandle.getFile();
    const txt=await f.text();
    if(!txt.trim())return null;
    const parsed=JSON.parse(txt);
    return valid(parsed)?parsed:null;
  }catch(e){return null}
}

/* Returns a state object if the linked file holds a newer copy than localStorage */
async function restoreFromFile(){
  if(!FS_OK){setSync('unsupported');return null}
  let h=null;
  try{h=await idbGet('file')}catch(e){}
  if(!h){setSync('off');return null}
  fileHandle=h;
  let perm='denied';
  try{perm=await h.queryPermission({mode:'readwrite'})}catch(e){}
  if(perm!=='granted'){setSync('reconnect');return null}
  const parsed=await readLinkedFile();
  setSync('saved');
  return parsed;
}
function current(){return state.workspaces[state.active]}
/* ── Domain-wide vs host-specific checks ───────────────────────────────────
   A task marked scope:'domain' answers a question about the DOMAIN, not about
   one machine — the LDAP inventory, Kerberos configuration, BloodHound graph.
   Storing those per workspace meant the same domain-wide check showed as
   outstanding again on every host. Domain-scoped progress lives once, in
   state.domainChecks; host-scoped progress stays per workspace as before. */
let TASK_SCOPE={};
function indexTaskScope(){
  TASK_SCOPE={};
  for(const i of data)if(i.scope==='domain')TASK_SCOPE[i.id]='domain';
}
function isDomainTask(id){return TASK_SCOPE[id]==='domain'}
function domainChecks(){
  if(!state.domainChecks||typeof state.domainChecks!=='object'||Array.isArray(state.domainChecks))
    state.domainChecks={};
  return state.domainChecks;
}
function checkStore(w,id){
  return isDomainTask(id)?domainChecks():((w||current()).checks);
}
function chk(w,id){return checkStore(w,id)[id]||{status:'todo',note:'',flagged:false}}
function putChk(w,id,obj){checkStore(w,id)[id]=obj}

/* One-time promotion of existing per-workspace progress on tasks that are now
   domain-scoped. The per-workspace copies are deliberately left in place, so
   nothing is lost if a task's scope changes back. */
const STATUS_RANK={todo:0,working:1,review:2,blocked:2,na:3,done:4,done_none:4,done_find:5};
function migrateDomainChecks(){
  const dc=domainChecks();let moved=0;
  for(const id of Object.keys(TASK_SCOPE)){
    if(dc[id])continue;
    let best=null;
    for(const w of state.workspaces||[]){
      const c=w.checks&&w.checks[id];
      if(!c)continue;
      const better=!best
        ||(STATUS_RANK[c.status]||0)>(STATUS_RANK[best.status]||0)
        ||((STATUS_RANK[c.status]||0)===(STATUS_RANK[best.status]||0)
           &&(c.note||'').length>(best.note||'').length);
      if(better)best=c;
    }
    if(best&&(best.status!=='todo'||(best.note||'').trim())){dc[id]={...best};moved++}
  }
  return moved;
}
function el(tag,text,cls){const n=document.createElement(tag);if(text!==undefined&&text!==null)n.textContent=text;if(cls)n.className=cls;return n}
/* Fill a select's long option list the first time someone reaches for it.
   The move selects list every card in the curriculum; built eagerly on every
   command of every card, the All view made ~670k <option>s and took 10 s+. */
function lazyOptions(sel,fill){let done=false;const go=()=>{if(done)return;done=true;fill()};
  for(const ev of ['pointerdown','mousedown','focus','keydown'])sel.addEventListener(ev,go);sel.fillOptions=go;return sel}
function download(value,name){const url=URL.createObjectURL(new Blob([JSON.stringify(value,null,2)],{type:'application/json'}));const a=el('a');a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)}

/* The port a card is about: the first port the card needs that you have ticked
   open on this machine, else its first default port. Null when the card is not
   tied to a port, so <PORT> stays visible instead of being guessed. */
function cardPort(item,w){
  if(!item)return null;
  if(item.instPort)return item.instPort;
  const need=requiredPorts(item);
  /* A card with no declared port leaves <PORT> as a placeholder, flagged, for
     you to fill in. That is right even on the unknown-port card: the whole
     point of that card is the port YOU found and chose to probe, so guessing
     one for you would be picking your target. */
  if(!need||!need.length)return null;
  const open=new Set((w.ports||[]).filter(p=>p.open).map(p=>String(p.port)));
  return need.find(p=>open.has(String(p)))||need[0];
}
/* 2026-12-10 (v9): spray-list mode. The Active-cred dropdown can hold a list
   PAIR instead of one credential; while one is active every nxc / nxc_plus
   line sprays those list files, named as in the folder you run from. */
const SPRAY_PAIRS=[
  {id:'du-pw',users:'users_domain.txt',secrets:'passwords_domain.txt',hash:false,dom:true},
  {id:'du-h', users:'users_domain.txt',secrets:'hashes_domain.txt',   hash:true, dom:true},
  {id:'lu-h', users:'users_local.txt', secrets:'hashes_local.txt',    hash:true, dom:false},
  {id:'lu-pw',users:'users_local.txt', secrets:'passwords_local.txt', hash:false,dom:false}];
function sprayPair(){const id=(state.loot&&state.loot.spray)||'';return SPRAY_PAIRS.find(p=>p.id===id)||null}
function setSprayPair(id){loot().spray=id||''}
/* Rewrite one nxc / nxc_plus credential line to spray the chosen list pair:
   -u <users> -p|-H <secrets> --continue-on-success, plus
   --local-auth (local) or -d <DOMAIN> (domain). Enumeration lines (-u ''/guest,
   empty secret) are left alone. */
function sprayListSub(cmd,p){
  const plus=/\bnxc_plus\b/.test(cmd);
  if(!plus&&!/\bnxc\b/.test(cmd))return cmd;
  if(/-[uU]\s+guest\b/.test(cmd)||/-[uU]\s+''/.test(cmd))return cmd;
  if(!/-[pPH]\s+\S/.test(cmd)||/-[pP]\s+''/.test(cmd))return cmd;   // no usable secret -> enum line
  /* 2026-12-13: a policy read is not a spray, and a line that already names its
     own users AND secrets files (LOCAL SPRAY on v3-ad-5) chose its lists. */
  if(/--pass-pol\b/.test(cmd))return cmd;
  if(/-[uU]\s+\S+\.txt\b/.test(cmd)&&/-[pPH]\s+\S+\.txt\b/.test(cmd))return cmd;
  /* 2026-12-16: users.txt / passwords.txt are your own lists (not Loot's
     _domain / _local downloads): a line that names one keeps it, so the
     SPRAY PATTERNS on v3-ad-5 stay one-password / one-user / cartesian. */
  if(/-[uU]\s+users\.txt\b/.test(cmd)||/-[pP]\s+passwords\.txt\b/.test(cmd))return cmd;
  const U=p.users,S=p.secrets;   // 2026-12-13: plain file names, run from their folder
  const V="(?:'[^']*'|\"[^\"]*\"|\\S+)";
  let out=cmd
    .replace(new RegExp('-[uU]\\s+'+V),(plus?'-U ':'-u ')+U)
    .replace(new RegExp('-[pPH]\\s+'+V),(p.hash?'-H ':(plus?'-P ':'-p '))+S);
  /* nxc_plus runs a domain AND a local pass for every Windows protocol and
     never stops at a hit, so it takes no --local-auth or
     --continue-on-success. --matrix is already a distinct mode: argparse
     rejects it together with --spray. */
  if(plus){
    out=out.replace(/\s--local-auth\b/g,'').replace(/\s--continue-on-success\b/g,'');
    if(p.dom){if(!/\s-d\s/.test(out))out+=" -d '<DOMAIN>'"}
    else out=out.replace(new RegExp('\\s-d\\s+'+V),'');
    if(/--matrix\b/.test(out))out=out.replace(/\s--spray\b/g,'');
    else if(!/--spray\b/.test(out))out+=' --spray';
    return out;
  }
  if(p.dom){out=out.replace(/\s--local-auth\b/,'');if(!/\s-d\s/.test(out))out+=" -d '<DOMAIN>'"}
  else{out=out.replace(new RegExp('\\s-d\\s+'+V),'');if(!/--local-auth\b/.test(out))out+=' --local-auth'}
  if(!/--continue-on-success\b/.test(out))out+=' --continue-on-success';
  return out;
}
/* The six spray lists, split by scope. A "?" user is not a username, but its
   plaintext may belong to either scope, so include it in both password lists.
   Machine accounts stay out of user lists; only NT hashes go in hashes_*.txt
   (DCC2 / Kerberos / NetNTLMv2 are crack-only). */
function sprayListsOf(creds,withEnum){
  const uniq=a=>[...new Set(a.filter(Boolean))];
  const kind=c=>c.kind||c.type||'';
  const notMachine=u=>!(u||'').trim().endsWith('$');
  const realUser=u=>{u=(u||'').trim();return !!u&&notMachine(u)&&!u.startsWith('?')};
  const of=sc=>creds.filter(c=>lootScope(c)===sc);
  const users=sc=>of(sc).filter(c=>realUser(c.user)).map(c=>lootBareUser(c.user));
  const pws=sc=>of(sc).filter(c=>!LOOT_HASH_KINDS.has(kind(c))).map(c=>(c.secret||'').trim());
  const unattributed=creds.filter(c=>(c.user||'').trim().startsWith('?')&&!LOOT_HASH_KINDS.has(kind(c)))
    .map(c=>(c.secret||'').trim());
  const nts=sc=>of(sc).filter(c=>(kind(c)==='ntlm'||kind(c)==='hash')&&notMachine(c.user)).map(c=>lootShownSecret(c));
  const enumd=withEnum?enumUsers().filter(realUser).map(lootBareUser):[];
  return {
    'users_domain.txt':uniq([...users('domain'),...enumd]),
    'users_local.txt':uniq(users('local')),
    'passwords_domain.txt':uniq([...pws('domain'),...unattributed]),
    'passwords_local.txt':uniq(pws('local')),
    'hashes_domain.txt':uniq(nts('domain')),
    'hashes_local.txt':uniq(nts('local'))};
}
function buildSprayLists(){return sprayListsOf((state.loot&&state.loot.creds)||[],true)}
function masterBaseLists(){
  const built=buildSprayLists(),edited=(state.loot&&state.loot.sprayLists)||{};
  const merged=name=>[...new Set([
    ...(built[name]||[]),...String(edited[name]||'').split('\n'),
    ...String((edited.__sa||{})[name]||'').split('\n')
  ].map(s=>s.trim()).filter(Boolean))];
  return {
    'user_mstr.txt':[...new Set([...merged('users_domain.txt'),...merged('users_local.txt')])]
      .filter(u=>!u.startsWith('?')&&!u.endsWith('$')),
    'passwords_mstr.txt':[...new Set([...merged('passwords_domain.txt'),...merged('passwords_local.txt')])]
  };
}
function masterSprayLists(){
  const built=masterBaseLists(),edited=(state.loot&&state.loot.sprayLists)||{};
  const snapshots=(state.loot&&state.loot.masterListBases)||{};
  for(const name of Object.keys(built)){
    if(edited[name]==null)continue;
    const saved=String(edited[name]).split('\n').map(s=>s.trim()).filter(Boolean);
    const before=new Set(snapshots[name]||[]);
    built[name]=[...new Set([...saved,...built[name].filter(value=>!before.has(value))])];
  }
  return built;
}
function downloadSprayLists(){
  const lists={...buildSprayLists(),...masterSprayLists()};
  for(const [name,arr] of Object.entries(lists)){
    const blob=new Blob([arr.join('\n')+(arr.length?'\n':'')],{type:'text/plain'});
    const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=name;
    document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(a.href),1500);
  }
  notify('Saved scoped and master user / password lists');
}
/* The first NTLM credential for a scope - what a single-target line (psexec,
   wmiexec, evil-winrm, secretsdump, xfreerdp) falls back to while a spray list
   pair is the Active cred, since those commands cannot take a list file. */
function firstNtlmForScope(scope){
  return ((state.loot&&state.loot.creds)||[]).find(c=>(c.kind||c.type)==='ntlm'&&!(c.user||'').trim().endsWith('$')&&lootScope(c)===scope)||null;
}

const PIVOT_KEY='oscp-atlas-ligolo-pivot';
function pivotEnabled(w){
  if(typeof w.pivotMode==='boolean')return w.pivotMode;
  try{
    const v=localStorage.getItem(PIVOT_KEY+'@'+w.id);
    if(v!==null)return v==='on';
  }catch(e){}
  return !!(w.callbackIp||'').trim();
}
function setPivotEnabled(w,on){
  w.pivotMode=on;
  try{localStorage.setItem(PIVOT_KEY+'@'+w.id,on?'on':'off')}catch(e){}
  save();
}
function pivotTargetPorts(commands){
  const ports=new Set();
  for(const row of commands){
    const cmd=String(row.cmd||'');
    for(const hit of cmd.matchAll(/(https?):\/\/ATTACKER_IP(?::(\d+))?/gi))
      ports.add(hit[2]||(/https/i.test(hit[1])?'443':'80'));
    for(const hit of cmd.matchAll(/ATTACKER_IP(?::|\s+)(\d{2,5})\b/g))ports.add(hit[1]);
    if(/ATTACKER_IP\/s\.sh\b/.test(cmd))ports.add('80');
    if(/(?:@ATTACKER_IP\b|\bplink(?:\.exe)?\b[^\n]*\sATTACKER_IP\b)/i.test(cmd))ports.add('22');
  }
  return [...ports].sort((a,b)=>Number(a)-Number(b));
}
function sub(text,cred,item,opts){
  const w=opts?.workspace||current();
  /* opts.noSpray: a Next Moves suggestion is about ONE cred - never rewrite it to the spray lists */
  const sp=opts&&opts.noSpray?null:sprayPair();
  if(sp)text=sprayListSub(text,sp);
  const target=(w.target||'').trim()||'$IP';
  const attacker=(w.attacker||'').trim()||'ATTACKER_IP';
  // A UNC path uses SMB's fixed port 445. A Windows pivot such as MS01 already
  // owns that port, so replacing Kali with the pivot IP would hit its own SMB
  // service rather than the Kali capture server.
  const uncToAttacker=/\\+ATTACKER_IP\b/i.test(text);
  const callbackIp=opts?.callback&&pivotEnabled(w)&&!uncToAttacker?(w.callbackIp||'').trim()||attacker:attacker;
  const domain=(w.domain||'').trim().replace(/^['"]+|['"]+$/g,'')||'domain.local';
  const hostname=(w.name||'').trim()||'$HOSTNAME';
  // Workspace labels can include an index, such as "P 4 - BOX". Keep the
  // short box name and make it safe to use as a scan filename.
  const boxName=(hostname.split(/\s+-\s+/).pop()||'').trim()
    .replace(/[^A-Za-z0-9._-]+/g,'_').replace(/^[_\-.]+|[_\-.]+$/g,'')||'box';
  // Ports you ticked as open feed straight into <PORTS> placeholders
  const open=(w.ports||[]).filter(p=>p.open)
    .map(p=>String(p.port))
    .sort((a,b)=>(parseInt(a,10)||0)-(parseInt(b,10)||0));
  const portList=open.length?open.join(','):'<PORTS>';
  // DC-specific commands (Kerberoast, AS-REP, BloodHound) must target the DC, not
  // the current member box. Find the machine marked as DC and use its IP.
  const dcMachine=state.workspaces.find(m=>m.role==='dc'&&(m.target||'').trim());
  const isClockCard=item?.id==='v3-ade-0';
  const recordedDcId=isClockCard?chk(w,'v4-ad-02-dc').dcBriefing?.workspaceId:null;
  // The briefing is historical evidence. Read the live address from the workspace.
  const clockDc=w.role==='dc'?w:state.workspaces.find(m=>m.role==='dc'&&m.id===recordedDcId)||dcMachine;
  const clockAddress=(clockDc?.target||'').trim();
  const dcIp=isClockCard?(validWorkbookIPv4(clockAddress)?clockAddress:'$DC_IP')
    :dcMachine?dcMachine.target.trim():(w.role==='dc'?target:'$DC_IP');
  const hostForDc=isClockCard?clockDc:dcMachine;
  // Workspace labels often include an index ("IP 1 - DC01"). /etc/hosts needs
  // the short DNS label, never that display label with spaces.
  const dcLabel=hostForDc?(hostForDc.name||'').trim():(w.role==='dc'?hostname:'');
  const dcShort=(dcLabel.split(/\s+-\s+/).pop()||'').split('.')[0];
  const dcHost=/^[A-Za-z0-9][A-Za-z0-9-]*$/.test(dcShort)?dcShort:'$DC_HOST';
  // $SUBNET derives the /24 from the target IP, so spray commands sweep the
  // network instead of re-hitting the one box you already own.
  const m4=target.match(/^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}$/);
  const subnet=m4?m4[1]+'.0/24':'$SUBNET';
  // $ALL_IPS = every assigned target address, space-separated, so one nmap run
  // covers the whole set. You are GIVEN the IPs in the OSCP, so there is no
  // subnet to sweep — this scans exactly the hosts you were assigned.
  // Scoped to the current box's group: a standalone card lists the standalone
  // boxes, an AD card lists the member servers and the DC. The sets are
  // scanned separately, so the other group's addresses never leak in.
  const isAd=m=>m.role==='member'||m.role==='dc';
  const allIps=(state.workspaces||[]).filter(m=>isAd(m)===isAd(w))
    .map(m=>(m.target||'').trim()).filter(Boolean);
  const allIpsStr=allIps.length?[...new Set(allIps)].join(' '):(target!=='$IP'?target:'$ALL_IPS');
  // $ALL_IPS_CSV = the same set comma-separated, for nxc_plus -t (one argument)
  const allIpsCsv=allIps.length?[...new Set(allIps)].join(','):(target!=='$IP'?target:'$ALL_IPS_CSV');
  // Default to the active cred (the one you're currently operating as) when a
  // specific cred isn't passed for this render. While a spray list pair is the
  // Active cred, a single-target line (not nxc/nxc_plus) can't take a list file,
  // so it falls back to the first NTLM cred for the pair's scope - else null, so
  // it shows visible <USER> / <NTHASH> placeholders instead of a stale password.
  if(cred===undefined)cred=activeCred();
  // Spray pair active + a single-target line (not nxc/nxc_plus) + no usable cred
  // (activeCred is null while a pair is selected, and renderCmd passes that): fall
  // back to the first NTLM cred for the pair's scope, else leave null -> placeholders.
  if(sp&&!cred&&!/\bnxc(?:_plus)?\b/.test(text))cred=firstNtlmForScope(sp.dom?'domain':'local');
  let out=text
    .replace(/\$DC_HOST\b/g,dcHost)
    .replace(/\$DC_IP\b/g,dcIp)
    .replace(/\$SUBNET\b/g,subnet)
    .replace(/\$ALL_IPS_CSV\b/g,allIpsCsv)
    .replace(/\$ALL_IPS\b/g,allIpsStr)
    .replace(/\$BOXNAME(?=_|\b)/g,boxName)
    .replace(/\$IP\b/g,target)
    .replace(/ATTACKER_IP/g,callbackIp)
    .replace(/\$HOSTNAME\b/g,hostname)
    .replace(/domain\.local/g,domain)
    // BloodHound/Cypher name the domain in upper case ('DOMAIN ADMINS@DOMAIN.LOCAL').
    // Without this the literal example domain leaked into copied queries.
    .replace(/DOMAIN\.LOCAL/g,domain.toUpperCase())
    .replace(/DC=domain,DC=local/g,'DC='+domain.split('.').join(',DC='))
    .replace(/<PORTS>/g,portList);
  // Newer cards write placeholders as <TOKEN>. Fill each one only when there is
  // a real value behind it; an unset one is left as <TOKEN> and highlighted, so
  // it can never be mistaken for something runnable.
  const port=cardPort(item,w);
  const has=v=>v&&!/^\$|^ATTACKER_IP$|^domain\.local$/.test(v);
  const ang=(names,val)=>{if(has(val))out=out.replace(new RegExp('<(?:'+names+')>','g'),()=>val)};
  ang('IP|TARGET|TARGET_IP|RHOST',target);
  ang('LHOST|ATTACKER_IP|KALI_IP|MY_IP',callbackIp);
  // The Breach first-shell card supports both domain and local credentials.
  // For a local login, Impacket and FreeRDP need the machine-local domain.
  const authDomain=item?.id==='v4-ad-foothold'&&cred&&lootScope(cred)==='local'?'.':domain;
  ang('DOMAIN|DOMAIN_NAME',authDomain);
  ang('DC_IP',dcIp);
  ang('DC_HOST|DC',dcHost);
  ang('HOSTNAME|HOST',hostname);
  if(port)out=out.replace(/<PORT>|\$PORT\b/g,()=>port);
  const proto=(item&&item.instProto)||(port?portProto(w,port):'');
  if(proto)out=out.replace(/<PROTO>|<SCHEME>/g,()=>proto);
  if(cred){
    const u=(cred.user||'').trim()||'user';
    // a crack-only secret (DCC2, Kerberos) cannot authenticate: leave <PASS> unfilled
    const sec=lootCrackMode(cred)?'':(cred.secret||'').trim();
    const p=sec||'password';
    // Only NTLM hashes can be passed (PtH). DCC2/Kerberoast/etc must be cracked.
    const k=cred.kind||cred.type||'';
    const isHash=k==='ntlm'||k==='hash'||/^[a-f0-9]{32}(:[a-f0-9]{32})?$/i.test(sec);
    const U='<(?:USER|USERNAME)>', PW='<(?:PASS|PASSWORD)>',
          H='<(?:HASH|NTHASH|NT_HASH|NTLM_HASH|NTLM|NT)>';
    if(sec&&isHash){
      const nt=sec.includes(':')?sec.split(':').pop():sec;
      // A placeholder that asks for a hash always takes one.
      out=out.replace(new RegExp(H,'g'),()=>nt);
      /* A placeholder that asks for a PASSWORD becomes a hash only where the
         tool in this command can actually authenticate with one. Everywhere
         else it is left unfilled and rendered as unset, because an NT hash
         pasted into `mysql -p`, `curl -u` or `psql` is a command that fails
         for a reason you cannot see on screen - which is worse than a command
         that is visibly not ready. */
      /* The tool is the first real word: skip a leading "cd ~/evil &&", sudo,
         proxychains4 [-q] - the pivot and tunnel lines all start that way. */
      const tool=(out.trim().replace(/^cd\s+\S+\s*&&\s*/,'').replace(/^(sudo|proxychains4(\s+-q)?)\s+/,'')
        .replace(/^dctime\s+\S+\s+/,'').replace(/^faketime\s+-f\s+\S+\s+/,'').split(/\s+/)[0]||'').split('/').pop();
      if(/^impacket-/.test(tool)){
        // DOM/<USER>:<PASS>@HOST  ->  DOM/<USER>@HOST -hashes :NT
        out=out.replace(new RegExp(":'?"+PW+"'?@(\\S+)",'g'),(m,host)=>'@'+host+' -hashes :'+nt);
        /* 2026-12-11 (v9): GetUserSPNs / GetNPUsers / secretsdump take the
           credential without @host: DOM/<USER>:<PASS> -dc-ip -> DOM/<USER> -hashes :NT */
        out=out.replace(new RegExp(":'?"+PW+"'?(?=\\s|$)",'g'),()=>' -hashes :'+nt);
      }
      // bloodhound-python / bloodhound-ce-python authenticate with --hashes LM:NT; empty LM half.
      if(tool==='bloodhound-python'||tool==='bloodhound-ce-python')
        out=out.replace(new RegExp("-p '?"+PW+"'?",'g'),()=>"--hashes ':"+nt+"'");
      // certipy-ad: -hashes LM:NT
      if(tool==='certipy-ad')
        out=out.replace(new RegExp("-p '?"+PW+"'?",'g'),()=>"-hashes ':"+nt+"'");
      // smbclient / rpcclient: -U 'user%NT' --pw-nt-hash (the flag says the "password" is the NT hash)
      if((tool==='smbclient'||tool==='rpcclient')&&new RegExp('%'+PW).test(out)){
        out=out.replace(new RegExp('%'+PW,'g'),()=>'%'+nt);
        if(!/--pw-nt-hash/.test(out))out=out.replace(/^(.*?\s-U\s+\S+)/,'$1 --pw-nt-hash');
      }
      if(tool==='evil-winrm'||tool==='nxc_plus'
         ||((tool==='nxc'||tool==='netexec')&&/^\S+\s+(smb|winrm|wmi|mssql|ldap|rdp)\b/.test(out)))
        out=out.replace(new RegExp("-p '?"+PW+"'?",'g'),()=>"-H '"+nt+"'");
      if(/^xfreerdp/.test(tool))
        // Restricted Admin mode; /p: with a hash is simply a wrong password.
        out=out.replace(new RegExp("/p:'?"+PW+"'?",'g'),()=>'/pth:'+nt);
    }else if(sec){
      out=out.replace(new RegExp(PW,'g'),()=>p);
    }
    if((cred.user||'').trim())out=out.replace(new RegExp(U,'g'),()=>u);
    // Always substitute the username first
    out=out.replace(/'user'/g,()=>"'"+u+"'")
           // xfreerdp and plink spell the user as /u:user - it was the one
           // legacy form the substitution did not know, so the password
           // filled in and the username did not, which is worse than neither.
           .replace(/\/u:user\b/g,()=>'/u:'+u)
           .replace(/-u user\b/g,()=>'-u '+u)
           .replace(/\buser@/g,()=>u+'@')
           // Skip user:password (bare) so the full-cred replace below handles it —
           // otherwise this would eat 'user:' and orphan the password.
           /* 2026-12-10 (v9): only dom/user: (the impacket form, glued to the
              domain) - never a Windows switch after a space: "net use \\x\s
              /user:k k" rendered the user name in place of /user. check.py guards it. */
           .replace(/(?<=[\w.'\-])\/user:(?!password\b)/g,()=>'/'+u+':')
           .replace(/\.\/user:(?!password\b)/g,()=>'./'+u+':');
    if(isHash){
      // Strip LM half — only the NT hash matters
      const ntOnly=sec.includes(':')?sec.split(':').pop():sec;
      // impacket -hashes wants LM:NT format (empty LM = :NT)
      const hashes=':'+ntOnly;
      /* Tools whose hash flag is not -H must be rewritten BEFORE the generic
         "-p 'password' -> -H" rule below eats the line: bloodhound(-ce)-python
         takes --hashes LM:NT, certipy-ad takes -hashes LM:NT. */
      const tool0=(out.trim().replace(/^cd\s+\S+\s*&&\s*/,'').replace(/^(sudo|proxychains4(\s+-q)?)\s+/,'')
        .replace(/^dctime\s+\S+\s+/,'').replace(/^faketime\s+-f\s+\S+\s+/,'').split(/\s+/)[0]||'').split('/').pop();
      if(tool0==='bloodhound-python'||tool0==='bloodhound-ce-python')
        out=out.replace(/-p\s+'?password'?(?=\s|$)/g,()=>"--hashes '"+hashes+"'");
      if(tool0==='certipy-ad')
        out=out.replace(/-p\s+'?password'?(?=\s|$)/g,()=>"-hashes '"+hashes+"'");
      out=out
        // impacket: dom/user:password@HOST  ->  dom/user@HOST -hashes :NT
        .replace(/\buser:password@(\S+)/g,(m,host)=>u+'@'+host+' -hashes '+hashes)
        // impacket quoted: user:'password'@HOST  ->  user@HOST -hashes :NT
        .replace(/'password'@(\S+)/g,(m,host)=>'@'+host+' -hashes '+hashes)
        // impacket (no @host): dom/user:password  ->  dom/user -hashes :NT
        .replace(/\buser:password\b/g,()=>u+' -hashes '+hashes)
        // nxc / evil-winrm: -p X  ->  -H NT (just NT hash, not LM:NT)
        .replace(/-p 'password'/g,()=>"-H '"+ntOnly+"'")
        .replace(/-p password\b/g,()=>'-H '+ntOnly)
        // smbclient PtH: -U 'user%password'  ->  user%NT
        .replace(/\buser%password\b/g,()=>u+'%'+ntOnly)
        // any leftover 'password' token -> the NT hash
        .replace(/'password'/g,()=>"'"+ntOnly+"'");
      if(/^\s*(sudo\s+|proxychains4\s+(-q\s+)?)?(smbclient|rpcclient)\b/.test(out)&&/%[a-f0-9]{32}\b/i.test(out)&&!/--pw-nt-hash/.test(out))
        out=out.replace(/^(.*?\s-U\s+\S+)/,'$1 --pw-nt-hash');
    }else{
      out=out
        .replace(/\buser:password\b/g,()=>u+':'+p)   // impacket: dom/user:password
        .replace(/\buser%password\b/g,()=>u+'%'+p)   // smbclient: -U 'user%password'
        .replace(/'password'/g,()=>"'"+p+"'")
        .replace(/-p password\b/g,()=>'-p '+p);       // bare -p password
    }
  }
  return out;
}
function machineCreds(w){
  return((state.loot&&state.loot.creds)||[]).filter(c=>(c.machine||c.source)===(w&&w.name));
}
// The cred you're currently operating as. Star one in Loot; otherwise falls back
// to a cred tied to the current box, else the first in the vault.
/* 'hash' when the Active cred is an NT(LM) hash, 'password' for a cleartext
   secret, '' when there is no single active credential. */
function activeCredKind(){
  const c=activeCred();if(!c)return '';
  const sec=(c.secret||'').trim();if(!sec)return '';
  const k=c.kind||c.type||'';
  return (k==='ntlm'||k==='hash'||/^[a-f0-9]{32}(:[a-f0-9]{32})?$/i.test(sec))?'hash':'password';
}
function activeCred(){
  if(sprayPair())return null;   // a spray list pair is active, not a single credential
  const creds=(state.loot&&state.loot.creds)||[];
  const starred=creds.find(c=>c.active);
  if(starred)return starred;
  const w=current();
  // Only creds tied to THIS machine — no global fallback, so a fresh box with
  // no creds shows none (placeholders) instead of borrowing another box's cred.
  const forBox=creds.filter(c=>(c.works===(w&&w.name))||((c.machine||c.source)===(w&&w.name)));
  return forBox[0]||null;
}
/* 2026-12-16: what a cred is known to have on box w - 'admin' (Pwn3d! on SMB
   or WMI: a probe from an nxc_plus import or "+ login" with admin), 'user' (a
   login is recorded there, or the validity grid / works-on says valid, but no
   admin), '' (nothing known). Drives the NEEDS LOCAL ADMIN tag. */
function credAccessOn(c,w){
  if(!c||!w)return '';
  const ids=new Set([w.name,w.target,...((w.ifaces||[]).map(i=>i&&i.ip))].map(v=>String(v||'').trim().toLowerCase()).filter(Boolean));
  const ps=(c.probes||[]).filter(p=>ids.has(String(p.host||'').toLowerCase())||ids.has(String(p.hostname||'').toLowerCase()));
  if(ps.some(p=>p.result==='admin'&&/^(smb|wmi)$/i.test(p.proto||'')))return 'admin';
  if(ps.some(p=>p.result==='login'||p.result==='admin')||getCredVal(c,w.name)==='valid'||getCredVal(c,w.target)==='valid'
     ||(c.works&&(c.works===w.name||c.works===w.target)))return 'user';
  return '';
}
function cmdHasCreds(cmd){
  return /'user'/.test(cmd)||/'password'/.test(cmd)||/\buser:password\b/.test(cmd)
    ||/\buser%password\b/.test(cmd)||/-u user\b/.test(cmd)||/-p password\b/.test(cmd)
    ||/\buser@/.test(cmd);
}
// A spray command sweeps the whole network, so it's the one place the vault
// should fan out — one run per credential. Single-host commands use the active cred.
function cmdIsSpray(cmd){return /\$SUBNET\b/.test(cmd);}
// Stable number for a cred so you can track it across the dropdown, Loot and spray
function credNum(c){const a=(state.loot&&state.loot.creds)||[];const i=a.indexOf(c);return i>=0?(i+1):'?';}

/* 2026-12-16: the Active cred picker groups the vault by what each cred can
   fire. A crack-only secret (DCC2, Kerberos TGS / AS-REP, NetNTLMv2, shadow)
   sits in its own group and never fills an auth command: picking one greys
   the spray / PtH lines with a note instead. A cred with no type at all lands
   in UNKNOWN TYPE until its Type is set in Loot. CRED_CRACK_ONLY is the same
   set as CRACK_ONLY in paths/state-adapter.js, and every kind in LOOT_KINDS
   maps to a group - check.py check_cred_groups holds both. */
const CRED_CRACK_ONLY=new Set(['dcc2','net-ntlmv2','kerberoast','as-rep','shadow']);
const CRED_PW_KINDS=new Set(['password']);
const CRED_NT_KINDS=new Set(['ntlm','hash']);
const CRED_OTHER_KINDS=new Set(['key','ticket']);
const CRED_GROUPS=[
  {id:'dom-pw', label:'Domain — password (sprayable)'},
  {id:'dom-nt', label:'Domain — NT hash (PtH)'},
  {id:'loc-pw', label:'Local — password (--local-auth)'},
  {id:'loc-nt', label:'Local — NT hash (--local-auth PtH)'},
  {id:'machine',label:'Machine accounts',sub:"not useful unless you need the box's own hash context (rare on OSCP)"},
  {id:'crack',  label:'Crack-only (cannot spray/PtH)'},
  {id:'other',  label:'Key / ticket (use with its own tool)'},
  {id:'unknown',label:'UNKNOWN TYPE — set type in Loot to use'}];
const credKind=c=>String((c&&(c.kind||c.type))||'').trim().toLowerCase();
function credIsCrackOnly(c){return !!c&&(CRED_CRACK_ONLY.has(credKind(c))||!!lootCrackInfo(c))}
function credGroup(c){
  const k=credKind(c);
  if(!k)return 'unknown';
  if(credIsCrackOnly(c))return 'crack';
  if((c.user||'').trim().endsWith('$')||lootScope(c)==='machine')return 'machine';
  const loc=lootScope(c)==='local';
  if(CRED_NT_KINDS.has(k))return loc?'loc-nt':'dom-nt';
  if(CRED_PW_KINDS.has(k))return loc?'loc-pw':'dom-pw';
  return 'other';
}
/* What a crack-only cred says when it is picked, and on its picker entry */
function credCrackTip(c){
  const name=(lootCrackInfo(c)||{}).name||LOOT_KIND_LABEL[credKind(c)]||credKind(c)||'This';
  return `${name} hashes are crack-only. Crack to plaintext first, then switch Active Cred to the plaintext entry.`;
}
/* A command that authenticates with the cred's secret - the lines a crack-only
   cred must not fire. Hash-identify lines (hashid, grep) take a <HASH> too and
   are not auth. */
const CRED_SECRET_TOK=/<(?:PASS|PASSWORD|HASH|NTHASH|NT_HASH|NTLM_HASH|NTLM|NT)>|'password'|\buser:password\b|\buser%password\b|-p password\b/;
function cmdNeedsSecret(cmd){
  if(!CRED_SECRET_TOK.test(cmd||''))return false;
  const tool=((cmd||'').trim().replace(/^cd\s+\S+\s*&&\s*/,'').replace(/^(sudo|proxychains4(\s+-q)?)\s+/,'').split(/\s+/)[0]||'').split('/').pop();
  return !/^(hashid2?|hashcat|john|echo|printf|grep|cat)$/.test(tool);
}
function showCredTip(anchor,text){
  document.querySelectorAll('.cred-tip').forEach(e=>e.remove());
  const t=el('div',text,'cred-tip');t.setAttribute('role','tooltip');
  const r=anchor.getBoundingClientRect();
  t.style.left=Math.max(8,Math.min(r.left,innerWidth-360))+'px';t.style.top=(r.bottom+6)+'px';
  t.onclick=()=>t.remove();
  document.body.append(t);
  setTimeout(()=>t.remove(),8000);
  return t;
}

/* navigator.clipboard only exists in a secure context, so over plain http on a
   LAN address it is undefined and calling it throws before any promise exists.
   Check first, and keep the execCommand path as a real fallback. */
function copyCmd(text,btn,cred,item){copyText(sub(text,cred,item),btn)}
function copyText(resolved,btn){
  const label=btn.textContent;
  const flash=(msg,cls)=>{
    btn.textContent=msg;
    btn.classList.add(cls);
    setTimeout(()=>{btn.textContent=label;btn.classList.remove(cls)},1600);
  };
  UNSET_RE.lastIndex=0;
  const unset=[...new Set(String(resolved).match(UNSET_RE)||[])];
  /* Validation before the clipboard, not after. A command with an unfilled
     placeholder is not runnable, and the failure mode we are avoiding is
     pasting it into a root shell and reading the error instead of the
     command. Naming the variables is the whole point - "Copied - 1 unset"
     did not tell you WHICH, so you went looking. */
  const ok=()=>unset.length
    ?flash('Copied - set '+unset.slice(0,3).join(' ')+(unset.length>3?' +'+(unset.length-3):''),
           'copy-warn')
    :flash('Copied!','copied');
  const bad=()=>flash('Press Ctrl+C','copy-fail');

  const legacy=()=>{
    try{
      const ta=document.createElement('textarea');
      ta.value=resolved;
      ta.setAttribute('readonly','');
      ta.style.position='fixed';ta.style.top='0';ta.style.left='0';ta.style.opacity='0';
      document.body.appendChild(ta);
      ta.focus();ta.select();
      try{ta.setSelectionRange(0,resolved.length)}catch(e){}
      const done=document.execCommand('copy');
      document.body.removeChild(ta);
      done?ok():bad();
    }catch(e){bad()}
  };

  if(window.isSecureContext&&navigator.clipboard&&navigator.clipboard.writeText){
    navigator.clipboard.writeText(resolved).then(ok).catch(legacy);
  }else{
    legacy();
  }
}

function classifyPhase(p){
  if(p.startsWith('Exam Rules'))return 'exam';
  if(p.startsWith('Standalone'))return 'standalone';
  if(p.startsWith('AD Set'))return 'ad';
  if(p.startsWith('My: '))return 'custom';
  return 'reference';
}
const GROUP_LABELS={exam:'Exam',standalone:'Standalone Machines',ad:'AD Set',
                    reference:'Reference',custom:'My Methodology'};
/* A section is a phase prefix. A new tab in a section is just a new phase
   string with that prefix, so classifyPhase files it under the right group
   and the tab bar grows a button for it the moment a card lands there. */
const GROUP_PREFIX={standalone:'Standalone: ',ad:'AD Set: ',reference:'Reference: ',custom:'My: '};
function newPhaseIn(group,name){
  name=(name||'').trim().replace(/\s+/g,' ');
  if(!name||!GROUP_PREFIX[group])return '';
  return GROUP_PREFIX[group]+name;
}
const GROUP_META={exam:'Exam Rules',standalone:'Standalone Machine',ad:'AD Set',
                  reference:'Reference',custom:'My Methodology'};

/* Phases that belong to more than one group. Service enumeration is not a
   standalone-only concern: the AD set is still a set of machines, and step 12
   of the assume-breach workflow routes straight into these cards. The phase is
   shown under both groups rather than duplicated into an AD-flavoured copy, so
   there is still one card per service and one status per machine. */
/* Phases that belong to more than one group. Service enumeration and service
   attack are not a standalone-only concern: the AD set is still a set of
   machines, and the usual way onto a member server is an ordinary service, not
   a domain attack. The phase is shown under both groups rather than duplicated
   into an AD-flavoured copy, so there is still one card per service and one
   status per machine.

   `after` places them in the AD workflow instead of appending them to the end.
   Appending put Domain Escalation ahead of the service work, which reads as
   though you escalate the domain and then come back to attack a host - the
   reverse of how the set is actually worked. One pass through the AD group now
   reads: breach, fall back if the credential is dead, take the free domain-wide
   wins, then work the host in front of you, loot it, move sideways, and only
   then escalate the domain. It is a loop, not a line - every new host you land
   on restarts at Services - but the tab order should at least match one turn
   of it. */
/* v8: the AD group is one turn of the mentor sessions' loop, numbered so it
   reads left to right: 1 Breach, 2 Foothold, 3 enumerate and exploit the
   host (the shared standalone tabs), 4 escalate, 5 loot and state, 6 spray
   and paths, 7 pivot and move (back to 2 on the next host), 8 domain
   takeover. Old phase names are migrated in applyUserLayout so a saved
   layout, a moved card or the remembered tab keep working. */
const PHASE_RENAMES={
  /* 2026-12-10 (v9, later): the AD group follows the OSCP assumed-breach
     flow - 1 Breach, 2 Escalate, 3 Post-Exploitation, 4 Pivot (new: the
     tunnel cards out of Find next host), 5 Find next host, 6 Spray & Paths,
     7 "If spray fails" (Service enum / Web app / Service exploit drawn as one
     branch), 8 Move to next host (loop banner back to 2), 9 Domain Takeover.
     Every older name maps straight to its current one (one lookup, no chain). */
  'AD Set: 4 Find next host':'AD Set: 5 Find next host',
  'AD Set: 5 Spray & Paths':'AD Set: 6 Spray & Paths',
  'AD Set: 6 Move to next host':'AD Set: 8 Move to next host',
  'AD Set: 7 Domain Takeover':'AD Set: 9 Domain Takeover',
  /* 2026-12-10 (v9): "Loot & State" became "Post-Exploitation". The "Which
     state am I in?" cards decide how you escalate, so they moved to the top of
     the Escalate tabs; Post-Exploitation holds what you do once you are admin
     (dump, loot, spray) and ends with the proof check. In the AD loop Spray &
     Paths now comes before Move to next host (5 and 6 swapped): you find the
     credential that works on the next box, then you move. Old names map here
     so a saved layout or a remembered tab keeps working. */
  'Standalone: Loot & State (Windows)':'Standalone: Windows Post-Exploitation',
  'Standalone: Loot & State (Linux)':'Standalone: Linux Post-Exploitation',
  'Standalone: Loot & Proof (Windows)':'Standalone: Windows Post-Exploitation',
  'Standalone: Loot & Proof (Linux)':'Standalone: Linux Post-Exploitation',
  'AD Set: 3 Loot & State':'AD Set: 3 High priv acc',
  'AD Set: 3 Loot & Proof':'AD Set: 3 High priv acc',
  'AD Set: 5 Move to next host':'AD Set: 8 Move to next host',
  'AD Set: Assume-Breach Workflow':'AD Set: 1 Breach',
  'AD Set: Unauthenticated Fallback':'AD Set: 1 Breach',
  'AD Set: Initial Foothold':'AD Set: 1 Breach',
  'AD Set: 2 Foothold':'AD Set: 1 Breach',
  'AD Set: Windows Post-Exploitation':'AD Set: 3 High priv acc',
  'AD Set: 5 Loot & State':'AD Set: 3 High priv acc',
  'AD Set: 3 Post-Exploitation':'AD Set: 3 High priv acc',   // 2026-12-12: renamed to match what runs - a high-priv account on this host
  'AD Set: Credential Attacks':'AD Set: 6 Spray & Paths',
  'AD Set: Lateral Movement':'AD Set: 8 Move to next host',
  'AD Set: 7 Pivot & Move':'AD Set: 8 Move to next host',
  'AD Set: Domain Escalation':'AD Set: 9 Domain Takeover',
  'AD Set: 8 Domain Takeover':'AD Set: 9 Domain Takeover',
};
function migratePhase(ph){return PHASE_RENAMES[ph]||ph}
/* Tab order comes from the curriculum's order, not from wherever a moved
   card happens to sit in the file: a card dragged from Initial Access into
   "7 Pivot & Move" used to pull that tab to the front of the AD group. Tabs
   that exist only because the user created them follow at the end. */
function phaseOrderList(){
  const seen=new Set(),out=[];
  for(const x of data){const ph=x._orig?x._orig.phase:x.phase;if(!seen.has(ph)){seen.add(ph);out.push(ph)}}
  for(const x of data){if(!seen.has(x.phase)){seen.add(x.phase);out.push(x.phase)}}
  return out.filter(ph=>data.some(x=>x.phase===ph));
}
/* Labels for the standalone tabs when they sit inside the AD loop. */
const AD_TAB_LABELS={
  'Standalone: Windows Privilege Escalation':'2 Low priv acc',
  'AD Set: 6 Spray & Paths':'6 Use creds & paths',
  'Standalone: Service Enumeration':'Service enum',
  'Standalone: Web Attacks':'Web app',
  'Standalone: Service Exploitation':'Service exploit',
};
/* The three service tabs are one branch of the AD loop, taken when the spray
   finds nothing that opens the next host - drawn as one numbered group. */
const AD_BRANCH={label:'7 Service fallback',phases:['Standalone: Service Enumeration','Standalone: Web Attacks','Standalone: Service Exploitation']};
/* 2026-12-22: "Cred from" pills on 6 Spray & Paths. How a credential was
   obtained decides how it is used - the lessons from the OSCP B/C runs: a
   given domain user is a key to enumeration, not a door; a local password
   fails as a domain login and must be tried with --local-auth everywhere; a
   hash is passed before it is cracked; a roast hash is nothing until it
   cracks. Each origin lists its best use in order; the banner shows the
   steps as substituted commands with a jump to the card. The pick lives on
   the active cred (c.origin), else per box in localStorage. */
/* How a credential was obtained. One field per credential (c.origin), edited
   on 6 Spray & Paths. Hash kinds and machine accounts imply it from the type
   already in Loot, so those need no second entry. `to` is where the
   Credential Trail explains what that kind of credential opens: [card, group]. */
const CRED_ORIGINS=new Map([
  ['briefing',   {label:'Given / assumed breach',to:['v10-ref-credtrail-start','Always first']}],
  ['found-pw',   {label:'Found password (file / share / config)',to:['v10-ref-credtrail-hold','Password']}],
  ['local-pw',   {label:'Local account password (SAM)',to:['v10-ref-credtrail-hold','Password']}],
  ['autologon',  {label:'AutoLogon / DefaultPassword',to:['v10-ref-credtrail-dump','Next host']}],
  ['nt-hash',    {label:'NT hash (SAM / LSASS dump)',to:['v10-ref-credtrail-hold','NT hash']}],
  ['roast-hash', {label:'Kerberoast / AS-REP hash',to:['v10-ref-credtrail-hold','Crack-only hash']}],
  ['svc-account',{label:'Cracked service account',to:['v10-ref-credtrail-hold','Password']}],
  ['gpp-laps',   {label:'GPP / LAPS / registry secret',to:['v10-ref-credtrail','Domain user, no shell']}],
  ['machine',    {label:'Machine account ($)',to:['v10-ref-credtrail-hold','NT hash']}],
  ['other',      {label:'Other',to:['v10-ref-credtrail-chain','']}],
]);
/* An earlier build stored the source as free text in c.evidenceOrigin. Those
   records are read as the matching id; the field is dropped the first time
   the source is edited. */
const CRED_ORIGIN_LEGACY={'lab briefing':'briefing','file or share':'found-pw','local account database':'local-pw',
  'recovered service account password':'svc-account','registry / autologon':'autologon','other source':'other'};
function credOriginAuto(c){
  if(!c)return '';
  const k=c.kind||c.type||'';
  if((c.user||'').trim().endsWith('$')||lootScope(c)==='machine')return 'machine';
  if(k==='ntlm'||k==='hash')return 'nt-hash';
  if(k==='kerberoast'||k==='as-rep')return 'roast-hash';
  return '';
}
/* {id, implied, raw}: the recorded source, else the one the type implies. */
function credOrigin(c){
  if(!c)return {id:'',implied:false,raw:''};
  if(c.origin&&CRED_ORIGINS.has(c.origin))return {id:c.origin,implied:false,raw:''};
  const old=String(c.origin||c.evidenceOrigin||'').trim();
  if(old){
    const id=CRED_ORIGIN_LEGACY[old.toLowerCase()]||'';
    return {id,implied:false,raw:id?'':old};
  }
  const auto=credOriginAuto(c);
  return {id:auto,implied:!!auto,raw:''};
}
/* What is recorded for one credential on one host, kept as separate facts:
     reach     - the host answered or has open ports recorded
     login     - a service accepted this credential
     access    - what that protocol actually reported (WinRM is not local admin)
     hostProof - the workbook captured proof on this host, possibly with another account
   Loot records a login three ways (a "+ login" result, Works on / Via, and
   the validity grid); all three are read here so none has to be re-entered. */
function credEvidenceOn(c,w){
  const ids=new Set([w.name,w.target,...((w.ifaces||[]).map(i=>i&&i.ip))].map(v=>String(v||'').trim().toLowerCase()).filter(Boolean));
  const ps=(c&&Array.isArray(c.probes)?c.probes:[]).filter(p=>ids.has(String(p.host||'').toLowerCase())||ids.has(String(p.hostname||'').toLowerCase()));
  const protos=r=>[...new Set(ps.filter(p=>p.result===r).map(p=>String(p.proto||'?').toLowerCase()))].sort();
  const elevated=protos('admin'),login=[...new Set([...elevated,...protos('login')])].sort(),rejected=protos('fail').filter(x=>!login.includes(x));
  const grid=c?[getCredVal(c,w.name),getCredVal(c,w.target)].find(v=>v&&v!=='untested')||'':'';
  const worksHere=!!(c&&c.works&&ids.has(String(c.works).trim().toLowerCase()));
  const marked=worksHere||grid==='valid';          // login recorded without a protocol result
  const open=(w.ports||[]).filter(p=>p&&p.open).length;
  const o=w.owned||{};
  return {
    reach:open?open+' open port'+(open===1?'':'s'):(ps.length||marked?'service answered':''),
    login:login.length?login.join(', '):(marked?'yes'+(worksHere&&lootVias(c).length?' ('+lootVias(c).join(', ')+')':''):''),
    rejected:rejected.length?rejected.join(', '):((grid==='invalid'||grid==='locked')&&!login.length&&!marked?grid:''),
    // A WinRM or RDP Pwn3d! marker proves access to that service, not local
    // administrator membership. Keep the protocol-specific meaning visible.
    access:elevated.map(x=>x==='smb'||x==='wmi'?'local admin ('+x+')'
      :x==='winrm'?'WinRM command access':x==='rdp'?'RDP access'
      :x==='mssql'?'MSSQL admin':x+' elevated').join(', '),
    hostProof:o.root?'admin proof':(o.user?'user proof':''),
  };
}
/* The chain card (pickerFromCred) starts where the Active cred puts you:
   what it is already reported to open wins over what it is, and what it is
   wins over where it came from. Returns the route to show and the sentence
   that says why, so the card reads "this credential -> start here". */
function credTrailRoute(){
  const c=activeCred();
  if(!c)return {route:'',why:'No Active cred set. Pick what you hold, or work every step from A.'};
  const u=c.user||'this credential', k=c.kind||c.type||'password', scope=lootScope(c), o=credOrigin(c);
  const from=o.id&&CRED_ORIGINS.has(o.id)?CRED_ORIGINS.get(o.id).label:(o.raw||'');
  const adminOn=state.workspaces.filter(w=>/local admin/.test(credEvidenceOn(c,w).access));
  const dc=adminOn.find(w=>w.role==='dc');
  if(dc)return {route:'Domain Admin',why:u+' is reported local admin on the DC ('+hostDisplayName(dc)+'): you hold a Domain Admin. Start at G.'};
  if(adminOn.length)return {route:'Local admin on a host',why:u+' is reported local admin on '+adminOn.map(hostDisplayName).join(', ')+': set the machine to it and dump it. Start at E.'};
  if(['kerberoast','as-rep','dcc2','net-ntlmv2','shadow'].includes(k))
    return {route:'Hash to crack',why:u+' is a '+(LOOT_KIND_LABEL[k]||k)+' hash: it cannot be passed, only cracked. Start at C.'};
  if(o.id==='machine')return {route:'',why:u+' is a machine account: find its row on card 4 (NT hash). Every step is shown.'};
  if(scope==='local'||o.id==='local-pw')
    return {route:'Local account',why:u+' is a local account '+(k==='ntlm'||k==='hash'?'NT hash':'password')+': try it as a local account on every host. Start at E.'};
  if(o.id==='svc-account')
    return {route:'Service account',why:u+' is a cracked service account: usually admin on the host its service runs on. Start at D.'};
  if(o.id==='briefing')
    return {route:'Domain user',why:u+' is the starting credential, a domain user: see what it opens, then ask the domain before any host work. Start at A.'};
  return {route:'Domain user',why:u+' is a domain user'+(from?' that came from: '+from:' (how it was obtained is not recorded)')+'. Run it like a starting credential. Start at A.'};
}
/* The same panel on Credential Trail, 5 Find next host, 6 Spray & Paths and
   8 Move to next host. It only reads: Loot owns the logins, the workbook owns
   the sessions, and the source is edited in one place (editOrigin). */
function credentialEvidenceBlock(editOrigin){
  const cred=activeCred();
  const wrap=el('div',null,'pb-origin pb-best cred-ev');
  const goLoot=el('button','Open Loot','pb-btn');goLoot.type='button';goLoot.onclick=()=>setPage('loot');
  if(!cred){
    wrap.append(el('div',sprayPair()?'A spray list is active, not one credential. Pick a single credential in Active cred to see its evidence.'
      :'No credential selected. Pick one in Active cred (top bar), or add one in Loot.','cred-ev-miss'),goLoot);
    return wrap;
  }
  const found=(cred.machine||cred.source||'').trim();
  const acct=el('div',null,'cred-ev-identity');
  acct.append(el('strong',cred.user||'Unnamed account','cred-ev-acct'),
    el('span',lootKindLabel(cred),'cred-ev-kind'),
    el('span',found?'Found on '+found:'Source host not recorded','cred-ev-source'));
  const scopeLabel=el('label','Scope','pb-host-label');
  const scopeSelect=el('select');scopeSelect.className='cred-ev-scope';scopeSelect.setAttribute('aria-label','Credential scope');
  for(const [value,label] of [['domain','Domain account'],['local','Local account'],['machine','Machine account']]){
    const option=el('option',label);option.value=value;scopeSelect.append(option);
  }
  scopeSelect.value=lootScope(cred);
  scopeSelect.onchange=()=>{cred.scope=scopeSelect.value;save();renderAll()};
  scopeLabel.append(scopeSelect);acct.append(scopeLabel);wrap.append(acct);

  // how it was obtained, and the jump to what that means
  const org=credOrigin(cred);
  const row=el('div',null,'pb-origin-row');
  row.append(el('span','How obtained','pb-host-label'));
  if(editOrigin){
    const select=el('select');select.className='cred-ev-origin';select.setAttribute('aria-label','How this credential was obtained');
    const none=el('option','Not recorded');none.value='';select.append(none);
    for(const [id,o] of CRED_ORIGINS){const op=el('option',o.label+(org.implied&&org.id===id?' (from its type)':''));op.value=id;select.append(op)}
    if(org.raw){const op=el('option',org.raw);op.value='raw';select.append(op)}
    select.value=org.raw?'raw':org.id;
    select.onchange=()=>{
      if(select.value==='raw')return;
      if(select.value)cred.origin=select.value;else delete cred.origin;
      delete cred.evidenceOrigin;
      save();renderAll();
    };
    row.append(select);
  }else{
    const o=CRED_ORIGINS.get(org.id);
    row.append(el('span',o?o.label+(org.implied?' (from its type)':''):(org.raw||'not recorded'),o||org.raw?'cred-ev-val':'cred-ev-miss'));
    if(!o&&!org.raw){
      const set=el('button','Set it on Spray & Paths →','pb-btn pb-link');set.type='button';
      set.onclick=()=>{setPhase('AD Set: 6 Spray & Paths');renderAll();window.scrollTo(0,0)};
      row.append(set);
    }
  }
  const to=(CRED_ORIGINS.get(org.id)||CRED_ORIGINS.get('other')).to;
  if(data.some(i=>i.id===to[0])){
    const next=el('button','What it opens: Credential Trail →','pb-btn pb-link cred-ev-trail');next.type='button';
    next.onclick=()=>{
      if(to[1])try{localStorage.setItem('oscp-atlas-leadgroup-'+to[0],to[1])}catch(e){}
      jumpToCard(to[0]);
    };
    row.append(next);
  }
  row.append(goLoot);
  wrap.append(row);
  if(org.id==='briefing'&&lootScope(cred)==='local')
    wrap.append(el('div','Given credential marked Local. If this is the AD account, change Scope to Domain account above.','cred-ev-scope-hint'));

  // one line per host in the set: the four facts, left to right in the order they are proved
  const set=(state.workspaces||[]).filter(m=>m.role==='dc'||m.role==='member');
  const hosts=(set.length?set:(state.workspaces||[])).slice().sort((a,b)=>(a.role==='dc'?0:1)-(b.role==='dc'?0:1));
  const tbl=el('table',null,'cred-ev-table');
  const hr=el('tr');
  for(const [h,tip] of [['Host',''],['Reachable','The host answered: open ports in its workbook, or any service result'],
    ['Login accepted','A service accepted this credential. Not a shell'],
    ['Access reported','Protocol-specific access reported by the tool; WinRM access is not local admin'],
    ['Host proof','Workbook proof for this host, which may have used another account']]){const th=el('th',h);if(tip)th.title=tip;hr.append(th)}
  tbl.append(hr);
  const cur=current();let curEvidence=null,recorded=0;
  for(const m of hosts){
    const e=credEvidenceOn(cred,m);
    if(m===cur)curEvidence=e;
    const tr=el('tr',null,'cred-ev-row'+(m===cur?' is-current':''));tr.dataset.host=m.name||'';
    const cell=(v,miss)=>el('td',v||miss,v?'cred-ev-val':'cred-ev-miss');
    const login=cell(e.login,e.rejected?'rejected: '+e.rejected:'not recorded');
    if(e.login&&e.rejected)login.append(el('small',' · rejected: '+e.rejected,'cred-ev-miss'));
    tr.append(el('td',hostDisplayName(m)+(m.target?' · '+m.target:''),'cred-ev-host'),cell(e.reach,'not recorded'),login,
      cell(e.access,'not recorded'),cell(e.hostProof,'not recorded'));
    tbl.append(tr);
    if(e.login||e.rejected||e.access)recorded++;
  }
  if(curEvidence&&cur){
    const focus=el('div',null,'cred-ev-focus');
    focus.append(el('strong',hostDisplayName(cur)+(cur.target?' · '+cur.target:''),'cred-ev-focus-host'));
    for(const [label,value] of [['Reachable',curEvidence.reach],['Login',curEvidence.login||
      (curEvidence.rejected?'rejected: '+curEvidence.rejected:'')],['Access',curEvidence.access],['Host proof',curEvidence.hostProof]]){
      const bit=el('span',null,'cred-ev-focus-bit');bit.append(el('small',label),el('b',value||'not recorded'));focus.append(bit);
    }
    wrap.append(focus);
  }
  const more=el('details',null,'cred-ev-more');
  more.append(el('summary','All assigned hosts · '+recorded+' of '+hosts.length+' credential results recorded'),tbl);
  wrap.append(more);
  return wrap;
}

/* A one-line banner over a tab's cards. go: a tab to switch to; links: cards
   (in any tab) to open. adOnly: only when this box is in the AD set. */
const PHASE_BANNERS={
  /* 2026-12-12 (v9): Reference: Pivoting & Tunneling merged into this tab -
     the pivot refs are not in a separate Reference tab any more. */
  'AD Set: 1 Breach':{text:'Starting credential in hand? The Credential Trail runs it from the first login to the DC, one step at a time.',
    go:['Reference: Credential Trail','Credential Trail →']},
  'AD Set: 4 Pivot':{text:'Dual-homed host? Tunnel before you look for the next one. Ligolo first; chisel is the SOCKS fallback; the rest of the chains sit below.',portTip:true},
  'AD Set: 5 Find next host':{text:'Choose a host below. Run host checks against its selected IP; DC-only commands still use the recorded DC address. Card order is the order of checks on this host.',hostOrder:true,credentialEvidence:true},
  'AD Set: 6 Spray & Paths':{text:'For each new credential, check where it works and what it unlocks. Then use its origin and BloodHound paths to choose the next move.',credentialEvidence:true,editOrigin:true},
  'AD Set: 8 Move to next host':{text:'Loop: once you are on the new host, switch the workbook to it and go back to 2 Escalate. A login a service accepted is not a session: tick the shell in that host\'s workbook once you are on it.',
    go:['Standalone: Windows Privilege Escalation','↻ Back to 2 Escalate'],cls:'loop',credentialEvidence:true},
  'Reference: Credential Trail':{text:'Choose a credential, then use its source and observed access to decide what to try next.',credentialEvidence:true},
  /* 2026-12-16: prereq = what a credential has to be for this tab, shown on
     the standalone and the AD view alike (the text line stays AD-only). */
  'Standalone: Service Enumeration':{text:'Fallback: if no credential opens the next host, enumerate its services directly.',adOnly:true,
    prereq:'Most of this tab needs no credential - null sessions and anonymous reads come first. Where a line takes one, ANY valid credential works - standard user is enough. For admin-level actions (run commands, dump SAM, PtH exec), see Service Exploitation.',
    prereqGo:['Standalone: Service Exploitation','Service Exploitation →']},
  'Standalone: Web Attacks':{text:'Fallback: if no credential opens the next host, examine its web app directly.',adOnly:true},
  'Standalone: Service Exploitation':{text:'Fallback: exploit a service you confirmed. A shell goes to Move to next host, then back to Escalate.',adOnly:true,
    prereq:"Lines tagged NEEDS LOCAL ADMIN (psexec, smbexec, wmiexec, nxc -x) require LOCAL ADMIN on the target - Pwn3d! on SMB/WMI in Loot. If the cred has only a valid login there, not Pwn3d!, you'll get 'ADMIN$ is not writable' or rpc_s_access_denied. The rest of the tab needs no admin (NFS, Redis, Tomcat, anonymous FTP, EternalBlue). For enumeration with a non-admin cred, see Service Enumeration.",
    prereqGo:['Standalone: Service Enumeration','← Service Enumeration']},
};
function jumpToCard(id){
  const hit=data.find(i=>i.id===id);if(!hit)return;
  if(typeof rememberCollapse==='function')rememberCollapse(id,false);
  setPhase(hit.phase);if(page!=='checklist')setPage('checklist');else renderAll();
  flashCard(id,false);
}
/* One painter per command preview, so an edit and a reset redraw the same way. */
function previewControls(code,controls,getText){
  return ()=>{code.replaceChildren(highlightCmd(getText()))};
}
function hostDisplayName(w){
  return (w.name||'').replace(/^\s*(?:IP|P)\s*\d+\s*[-–]\s*/i,'')||'Unnamed host';
}
function renderPhaseBanner(checks,w){
  let pb=$('phase-banner');
  if(!pb){pb=el('div',null,'phase-banner');pb.id='phase-banner';(checks.closest('.content-wrap')||checks).before(pb)}
  pb.style.backgroundColor='';
  const b=PHASE_BANNERS[phase];
  const ad=!!w&&(w.role==='member'||w.role==='dc');
  const showText=!!b&&!(b.adOnly&&!ad);
  if(!b||(!showText&&!b.prereq)){pb.hidden=true;pb.replaceChildren();return}
  pb.hidden=false;pb.className='phase-banner'+(b.cls?' pb-'+b.cls:'')
    +(b.credentialEvidence?' pb-evidence':'')+(phase.startsWith('Reference:')?' pb-reference':'');
  const kids=[];
  if(b.prereq){
    const pr=el('div',null,'pb-prereq');
    pr.append(el('span','PREREQUISITE','pb-prereq-tag'),el('span',b.prereq,'pb-prereq-text'));
    if(b.prereqGo){const g=el('button',b.prereqGo[1],'pb-btn');g.type='button';g.onclick=()=>{setPhase(b.prereqGo[0]);renderAll();window.scrollTo(0,0)};pr.append(g)}
    kids.push(pr);
  }
  if(!showText){pb.replaceChildren(...kids);return}
  kids.push(el('span',renumberText(b.text),'pb-text'));
  if(b.hostOrder){
    const hosts=(state.workspaces||[]).filter(m=>m.role==='dc'||m.role==='member');
    hosts.sort((a,c)=>(a.role==='dc'?0:1)-(c.role==='dc'?0:1));
    const row=el('div',null,'pb-host-order');
    row.append(el('strong','Host order','pb-host-label'));
    hosts.forEach(m=>{
      const selected=m===w;
      const label=hostDisplayName(m)+(m.target?' · '+m.target:' · IP needed');
      const btn=el('button',label,'pb-btn pb-host'+(selected?' is-current':''));
      btn.type='button';btn.setAttribute('aria-pressed',String(selected));
      btn.onclick=()=>{state.active=state.workspaces.indexOf(m);save();fields()};
      row.append(btn);
    });
    if(hosts.length)kids.push(row);
  }
  if(b.credentialEvidence)kids.push(credentialEvidenceBlock(b.editOrigin));
  if(b.portTip){
    const tip=el('details',null,'pb-port-tip');
    tip.append(el('summary','Tip · find the PID listening on a port'));
    const kali=el('div',null,'pb-port-row');
    kali.append(el('strong','Kali'),el('code',"sudo ss -ltnp | grep ':80 '"));
    const windows=el('div',null,'pb-port-row');
    windows.append(el('strong','Windows PowerShell'),el('code','Get-NetTCPConnection -LocalPort 443 -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess'));
    tip.append(kali,windows,el('small','Replace 80 or 443 with your port. The space after 80 keeps grep on the local port column. OwningProcess is the Windows PID.'));
    kids.push(tip);
  }
  if(b.go){const g=el('button',renumberText(b.go[1]),'pb-btn');g.type='button';g.onclick=()=>{setPhase(b.go[0]);renderAll();window.scrollTo(0,0)};kids.push(g)}
  for(const [id,lab] of (b.links||[])){const l=el('button',lab,'pb-btn pb-link');l.type='button';l.onclick=()=>jumpToCard(id);kids.push(l)}
  pb.replaceChildren(...kids);
}
const AD_SHARED_PHASES=[
  /* The exam loop (see PHASE_RENAMES, 2026-12-10): 1 Breach, 2 Escalate (the
     shared Windows PE tab), 3 Post-Exploitation, 4 Pivot, 5 Find next host,
     6 Spray & Paths, 7 If spray fails (the three shared service tabs, drawn
     as one branch - AD_BRANCH), 8 Move to next host - back to 2 on the new
     workspace - and 9 Domain Takeover. */
  {phase:'Standalone: Windows Privilege Escalation',after:'AD Set: 1 Breach'},
  {phase:'Standalone: Service Enumeration',after:'AD Set: 6 Spray & Paths'},
  {phase:'Standalone: Web Attacks',after:'Standalone: Service Enumeration'},
  {phase:'Standalone: Service Exploitation',after:'Standalone: Web Attacks'},
];

/* Merge anything the user defined in custom-methodology.js into the curriculum.
   Their items are then searched, filtered, counted and tracked exactly like the
   built-ins. A phase whose title matches a built-in one is appended into it;
   anything else becomes its own phase under "My Methodology". */
function mergeCustomPhases(){
  const custom=window.CUSTOM_PHASES;
  if(!Array.isArray(custom)||!custom.length)return 0;
  const existing={};
  data.forEach(i=>{existing[i.phase.toLowerCase()]=i.phase});
  const slug=s=>String(s).toLowerCase().replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'');
  let added=0;

  for(const ph of custom){
    if(!ph||!ph.title)continue;
    const match=existing[String(ph.title).toLowerCase()];
    const target=match||('My: '+ph.title);
    const groups=Array.isArray(ph.groups)?ph.groups:[];
    for(const g of groups){
      for(const raw of (g&&g.items)||[]){
        const text=typeof raw==='string'?raw:(raw&&raw.text);
        if(!text)continue;
        const id=(raw&&raw.id)||('my-'+slug(ph.title)+'-'+slug(text).slice(0,40));
        if(data.some(x=>x.id===id))continue;
        const item={
          id:id,
          phase:target,
          title:text,
          description:[g&&g.label,raw&&raw.p?('Priority: '+String(raw.p).toUpperCase()):'']
            .filter(Boolean).join(' · '),
          custom:true
        };
        if(raw&&raw.note)item.note=String(raw.note);
        if(raw&&raw.flow&&Array.isArray(raw.flow.steps))item.flow=raw.flow;
        if(raw&&Array.isArray(raw.commands))item.commands=raw.commands;
        if(raw&&Array.isArray(raw.links))item.links=raw.links;
        // Drop it in beside the phase it belongs to so tabs stay coherent
        const last=data.map(x=>x.phase).lastIndexOf(target);
        if(last>=0)data.splice(last+1,0,item); else data.push(item);
        added++;
      }
    }
  }
  return added;
}
/* V4 statuses. 'todo'/'working'/'done'/'blocked' are the original four and keep
   their stored meaning, so v3 state loads unchanged; the rest are additive.
   A successful check that found nothing is done_none — a real result, not a failure. */
const STATUS_LABELS={todo:'Not started',working:'In progress',done:'Complete',
  done_find:'Complete — findings',done_none:'Complete — no findings',
  na:'Not applicable',blocked:'Blocked',review:'Requires review'};
const STATUS_ORDER=Object.keys(STATUS_LABELS);
const ENV_LABELS={kali:'Run on Kali',windows:'Run on Windows host',either:'Kali or Windows',mixed:'Windows or Linux'};
/* Is a task's prerequisite already satisfied by the current lab state? Keeps the
   prerequisite ticks honest instead of decorative. */
function prereqMet(need,w){
  w=w||current();
  const dc=state.workspaces.find(m=>m.role==='dc'&&(m.target||'').trim());
  switch(need){
    case 'target':  return !!(w.target||'').trim();
    case 'domain':  return !!(w.domain||'').trim();
    case 'dc':      return !!dc;
    case 'cred':    return !!activeCred();
    case 'hosts':   return (state.workspaces||[]).filter(m=>(m.target||'').trim()).length>1;
    case 'scan':    return ((w.ports||[]).filter(p=>p.open).length>0);
    default:        return null;
  }
}
/* Counts as finished work for progress bars and phase completion. */
const DONE_STATUSES=new Set(['done','done_find','done_none']);
/* Needs no further action: finished, or ruled out as not applicable. */
const CLOSED_STATUSES=new Set(['done','done_find','done_none','na']);
function isDone(s){return DONE_STATUSES.has(s)}
function isClosed(s){return CLOSED_STATUSES.has(s)}
function isDoneId(w,id){return isDone(chk(w,id).status)}

/* Card collapse state - remembered per card across refresh. Lives in
   localStorage, never in state.json, so the server-side storage stays
   v2-compatible and a second browser is not told what this one had open. */
const COLLAPSE_KEY='oscp-atlas-card-open';
const collapseOverride=new Map((()=>{
  try{return Object.entries(JSON.parse(localStorage.getItem(COLLAPSE_KEY)||'{}'))}catch(e){return []}
})());
function rememberCollapse(id,collapsed){
  collapseOverride.set(id,collapsed);
  try{localStorage.setItem(COLLAPSE_KEY,JSON.stringify(Object.fromEntries(collapseOverride)))}catch(e){}
}
/* Every card starts collapsed to its header. The tab is then a checklist -
   a column of titles with their status - and you open the one you are on.
   Before, a card expanded or not according to its status, so landing on a
   tab of twenty todo cards drew twenty full bodies down the page. The toggle
   is remembered per card for the session, and navigating to a card by a
   decision row, a see-also or a loose-end opens it. The toggle survives a
   refresh: the page is reloaded constantly while a shell is being worked,
   and re-opening the same card every time was the complaint. */
function isCollapsed(id,status){
  return collapseOverride.has(id)?collapseOverride.get(id):true;
}

/* Minimal dependency-free shell tokeniser. Builds DOM nodes, never innerHTML. */
/* Unfilled placeholders inside a quoted string or a word ('<PASS>', //$IP/<SHARE>)
   still need to stand out, so they are split out of the surrounding token. */
const UNSET_RE=/<[A-Z][A-Z0-9_]*>|\$(?:IP|DC_IP|DC_HOST|HOSTNAME|SUBNET|ALL_IPS_CSV|ALL_IPS|PORT)\b|\bATTACKER_IP\b/g;
function unsetTok(t){const n=el('span',t,'tok-unset');n.title='Not set yet - fill it in on the machine or in Loot';return n}
function highlightUnsetIn(text,cls){
  const wrap=el('span',null,cls||undefined);
  let last=0,m;UNSET_RE.lastIndex=0;
  while((m=UNSET_RE.exec(text))!==null){
    if(m.index>last)wrap.append(document.createTextNode(text.slice(last,m.index)));
    wrap.append(unsetTok(m[0]));last=m.index+m[0].length;
  }
  if(last<text.length)wrap.append(document.createTextNode(text.slice(last)));
  return wrap;
}
function highlightCmd(text){
  const frag=document.createDocumentFragment();
  text.split('\n').forEach((line,li)=>{
    if(li)frag.append(document.createTextNode('\n'));
    if(line.trim().startsWith('#')){frag.append(el('span',line,'tok-note'));return}
    const re=/(\s+)|(<[A-Z][A-Z0-9_]*>|\$(?:IP|DC_IP|DC_HOST|HOSTNAME|SUBNET|ALL_IPS_CSV|ALL_IPS|PORT)\b|\bATTACKER_IP\b)|("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|(\$\{?[A-Za-z_][A-Za-z0-9_]*\}?)|(\|\||&&|[|;><]+)|(--?[A-Za-z][A-Za-z0-9_-]*)|([^\s|;><]+)/g;
    let m,expectCmd=true;
    while((m=re.exec(line))!==null){
      if(m[1]){frag.append(document.createTextNode(m[1]));continue}
      if(m[2]){frag.append(unsetTok(m[2]));expectCmd=false;continue}
      if(m[3]){frag.append(highlightUnsetIn(m[3],'tok-str'));expectCmd=false;continue}
      if(m[4]){frag.append(el('span',m[4],'tok-var'));expectCmd=false;continue}
      if(m[5]){frag.append(el('span',m[5],'tok-op'));expectCmd=true;continue}
      if(m[6]){frag.append(el('span',m[6],'tok-flag'));expectCmd=false;continue}
      if(m[7]){frag.append(highlightUnsetIn(m[7],expectCmd?'tok-cmd':null));expectCmd=false}
    }
  });
  return frag;
}
function shortLabel(p){
  return p
    .replace(/^Exam Rules & Strategy$/,'Exam Rules')
    .replace(/^Standalone: /,'')
    .replace(/^AD Set: /,'')
    .replace(/^Reference: /,'');
}
/* Initials for the collapsed icon rail: "Windows Privilege Escalation" -> "WPE" */
function abbrev(p){
  const words=shortLabel(p).replace(/[^\w\s&]/g,' ').split(/\s+/)
    .filter(w=>w&&!['the','and','of','to','a','only','support','&'].includes(w.toLowerCase()));
  return words.slice(0,3).map(w=>w[0].toUpperCase()).join('')||'?';
}
function setStatus(id,status){const w=current();putChk(w,id,{...chk(w,id),status});save();renderAll()}
function toggleFlag(id){const w=current();const c=chk(w,id);putChk(w,id,{...c,flagged:!c.flagged});save();renderAll()}

/* ---------- Page routing ---------- */
function loot(){if(!state.loot)state.loot={creds:[],flags:[]};if(!Array.isArray(state.loot.creds))state.loot.creds=[];if(!Array.isArray(state.loot.flags))state.loot.flags=[];return state.loot}

/* Which page and phase you were last looking at, so a refresh puts you back */
const VIEW_KEY='oscp-atlas-view';
function saveView(){
  try{localStorage.setItem(VIEW_KEY,JSON.stringify({page:page,phase:phase}))}catch(e){}
}
function loadView(){
  try{return JSON.parse(localStorage.getItem(VIEW_KEY)||'null')}catch(e){return null}
}
function setPhase(p){phase=p;saveView()}

function setPage(p){
  page=p;
  saveView();
  for(const name of ['checklist','findings','summary','workbook','loot','paths']){
    const node=$('page-'+name);if(node)node.hidden=(name!==p);
  }
  document.querySelectorAll('.page-btn').forEach(b=>b.classList.toggle('active',b.dataset.page===p));
  renderAll();
}
function gotoCheck(targetPhase){
  setPhase(targetPhase);
  setPage('checklist');
}

/* ═══════════════ Atlas Paths ═══════════════
   An OSCP-sized BloodHound viewer: import a SharpHound / bloodhound-python
   zip, see paths from Owned (domain creds in Loot) to Domain Admin. Behind
   the "Paths" switch in the config bar (state.paths.enabled). Its code
   - JSZip, Cytoscape and paths/*.js, ~600 KB - loads only the first time the
   tab opens, so a cold start costs nothing. The graph itself is stored by
   the server in paths.json (/api/paths), never in state. state.paths keeps
   the switch and the manual Owned marks {nodeId: true|false}. */
const PATHS_FILES=['vendor/jszip.min.js','vendor/cytoscape.min.js','paths/parser.js','paths/graph.js','paths/queries.js','paths/icons.js',
  'paths/state-adapter.js','paths/rules.js','paths/probe-import.js','paths/next-ui.js','paths/ui.js'];
let pathsReady=null;
function pathsV(){const m=document.querySelector('meta[name="atlas-paths-v"]');return m?m.content:'0'}
function pathsState(){
  if(!state.paths||typeof state.paths!=='object')state.paths={};
  if(!state.paths.manual||typeof state.paths.manual!=='object')state.paths.manual={};
  return state.paths;
}
function pathsEnabled(){return !!(state.paths&&state.paths.enabled)}
function pathsHost(){
  return {
    creds:()=>loot().creds.map(c=>({user:c.user,scope:lootScope(c),domain:c.domain||'',kind:c.kind||c.type||''})),
    // every box, with whether its proof is captured: admin there owns its computer node
    boxes:()=>state.workspaces.map(w=>({name:w.name||'',target:w.target||'',role:w.role||'',root:!!(w.owned&&w.owned.root)})),
    // the secrets, for the copy-ready step commands (filled the way every card fills <PASS>)
    secrets:()=>loot().creds.map(c=>({user:c.user,scope:lootScope(c),domain:c.domain||'',kind:c.kind||c.type||'',secret:c.secret||''})),
    dcIp:()=>((state.workspaces.find(w=>w.role==='dc')||{}).target||''),
    activeCred:()=>{const c=activeCred();return c?{user:c.user,scope:lootScope(c),domain:c.domain||'',kind:c.kind||c.type||''}:null},
    copy:(t,node)=>copyText(t,node),
    /* Next Moves reads (never writes) these: every Loot row with its scope, the boxes, the validity grid */
    lootFull:()=>loot().creds.map(c=>Object.assign({},c,{scope:lootScope(c)})),
    workspaces:()=>state.workspaces,
    credVal:()=>credVal(),
    // a suggestion's command: the rule's own cred (undefined -> the active one), never rewritten to the spray lists
    subRule:(t,c)=>sub(t,c,undefined,{noSpray:true}),
    importProbes,
    importLoot,
    hidden:()=>pathsState().nextHidden||null,
    setHidden:v=>{pathsState().nextHidden=v;save()},
    manual:()=>pathsState().manual,
    setManual:(id,on)=>{const m=pathsState().manual;if(on===undefined)delete m[id];else m[id]=!!on;save()},
    serverSync:()=>serverSync,headers:apiHeaders,jumpToCard,notify,sub:t=>sub(t)};
}
/* ── Next Moves login probes ─────────────────────────────────────────────
   cred.probes = [{host, hostname?, proto, result: login|admin|fail, src, t}]:
   the logins a cred is known to have. Fed by an nxc_plus import (text log or
   --json-output, parsed by paths/probe-import.js) and by "+ login" on a Loot
   row. A login whose cred is not in Loot yet adds it (nxc found it). */
function addProbe(c,p){
  if(!Array.isArray(c.probes))c.probes=[];
  const same=x=>x.host===p.host&&x.proto===p.proto;
  if(p.result==='fail'){
    // a refusal never overrides a login already known on that box and protocol
    if(c.probes.some(x=>same(x)))return false;
  }else{
    if(c.probes.some(x=>same(x)&&x.result===p.result))return false;
    // a login replaces an older refusal there (the other scope, or the password changed)
    c.probes=c.probes.filter(x=>!(same(x)&&x.result==='fail'));
    // admin and plain login on one box and protocol: keep the stronger
    if(p.result==='login'&&c.probes.some(x=>same(x)&&x.result==='admin'))return false;
    c.probes=c.probes.filter(x=>!(same(x)&&p.result==='admin'&&x.result==='login'));
  }
  c.probes.push({host:p.host,hostname:p.hostname||'',proto:p.proto,result:p.result,src:p.src||'manual',t:new Date().toISOString()});
  return true;
}
/* Which Loot rows an nxc result belongs to: same bare user, and the same
   secret (or the same NT hash against an LM:NT pair). */
function probeCreds(L,s){
  const nt=s.hash?String(s.secret).split(':').pop().toLowerCase():'';
  return L.creds.filter(c=>lootBareUser(c.user).toLowerCase()===String(s.user).toLowerCase()
    &&((c.secret||'').trim()===s.secret||(nt&&String(c.secret||'').trim().toLowerCase().split(':').pop()===nt)));
}
function importProbes(successes,failures){
  const L=loot();let probes=0,fails=0,newCreds=0,unmatched=0,matched=new Set();
  // what happened, line by line, for the result panel under the import buttons
  const added=[],refused=[],credsAdded=[],noCred=new Set(),known={logins:0,refusals:0},otherScope={n:0,users:new Set(),local:false};
  const where=s=>(s.host&&s.host!==s.ip?s.host:s.ip||s.host);
  for(const s of successes){
    let hit=probeCreds(L,s);
    if(!hit.length){
      const c={user:s.user,secret:s.secret,kind:s.hash?'ntlm':'password',scope:s.local?'local':'domain',domain:s.local?'':(s.domain||''),
        machine:s.local?(s.host||''):'',source:s.src||'nxc_plus'};
      L.creds.push(c);hit=[c];newCreds++;credsAdded.push(s.user);
    }
    for(const c of hit){matched.add(c);
      if(addProbe(c,{host:s.ip||s.host,hostname:s.host,proto:s.proto,result:s.admin?'admin':'login',src:s.src})){probes++;added.push({user:c.user,box:where(s),proto:s.proto,admin:!!s.admin})}
      else known.logins++}
  }
  /* A refusal lands only on a cred of the same scope: nxc_plus tries every
     account both as a domain and a local login, and "MS01\celia refused"
     says nothing about CORP\celia. SSH and the console summary's "no auth
     on" rows carry no scope, so they land on either. Never a new cred. */
  for(const f of (failures||[])){
    const WIN=['smb','winrm','wmi','rdp','mssql','ldap'].includes(f.proto);
    const same=probeCreds(L,f);
    const hit=same.filter(c=>f.anyScope||!WIN||(lootScope(c)==='local')===!!f.local);
    if(!hit.length){
      // the cred is in Loot, but as the other scope: nxc_plus's local try of a domain account (or the reverse)
      if(same.length){otherScope.n++;otherScope.users.add(f.user);otherScope.local=!!f.local}
      else{unmatched++;noCred.add(f.user)}
      continue}
    for(const c of hit){matched.add(c);
      if(addProbe(c,{host:f.ip||f.host,hostname:f.host,proto:f.proto,result:'fail',src:f.src})){fails++;refused.push({user:c.user,box:where(f),proto:f.proto})}
      else known.refusals++}
  }
  save();
  return {probes,fails,newCreds,unmatched,creds:matched.size,added,refused,credsAdded,noCred:[...noCred],known,otherScope:{n:otherScope.n,users:[...otherScope.users],local:otherScope.local}};
}
/* 2026-12-16: nxc_plus loot -> Loot rows and workspace intel. parse().loot
   (paths/probe-import.js) is applied here: SAM NT hashes and LSA / GPP
   plaintexts become Loot rows (merged into a row that already holds the same
   user + scope + secret, the key Loot itself dedupes on), logged-on users go
   to the box's w.sessions, dual-homed subnets to its w.pivots. A host is
   matched to a workspace the way Next Moves matches probes: by name, by any
   of its IPs, or by a word of the name ("MS01" finds "IP 2 - MS01"). */
function wsForHost(host,ip){
  const ws=state.workspaces||[];
  const hl=String(host||'').trim().toLowerCase(),short=hl.split('.')[0],ipv=String(ip||'').trim();
  const ips=w=>[w.target,...((w.ifaces||[]).map(f=>f&&f.ip))].map(x=>String(x||'').trim()).filter(Boolean);
  return (hl&&ws.find(w=>String(w.name||'').trim().toLowerCase()===hl))||(ipv&&ws.find(w=>ips(w).includes(ipv)))
    ||(short&&ws.find(w=>String(w.name||'').toLowerCase().split(/[^a-z0-9-]+/).includes(short)))||null;
}
function importLoot(lt){
  const L=loot();
  const out={hashes:{n:0,added:0},secrets:{n:0,added:0},sessions:{n:0,added:0,boxes:[]},pivots:[],unplaced:new Set(),addedUsers:[]};
  if(!lt)return out;
  const keyOf=c=>lootBareUser(c.user).toLowerCase()+'|'+lootScope(c)+'|'+(lootShownSecret(c)||'').toLowerCase();
  const have=new Map(L.creds.map(c=>[keyOf(c),c]));
  const place=x=>{const w=wsForHost(x.host,x.ip);if(!w&&(x.host||x.ip))out.unplaced.add(x.host||x.ip);return w};
  const add=(x,kind,bucket)=>{
    bucket.n++;
    const w=place(x);
    const c={user:x.user,secret:x.secret,kind:kind,scope:x.scope,domain:x.domain||'',machine:w?w.name:(x.host||''),source:w?w.name:(x.host||''),
      works:'',via:'',time:new Date().toISOString(),from:'nxc_plus '+x.from};
    const k=keyOf(c),old=have.get(k);
    if(old){if(!old.machine&&c.machine){old.machine=c.machine;old.source=old.source||c.source}return}
    L.creds.push(c);have.set(k,c);bucket.added++;out.addedUsers.push(x.user);
  };
  for(const h of lt.hashes||[])add(h,'ntlm',out.hashes);
  for(const p of lt.secrets||[])add(p,'password',out.secrets);
  const t=new Date().toISOString(),sessBoxes=new Set();
  for(const x of lt.sessions||[]){
    const w=place(x);if(!w)continue;
    if(!x.isMachine)out.sessions.n++;
    if(!Array.isArray(w.sessions))w.sessions=[];
    const k=(x.domain+'\\'+x.user).toLowerCase();
    if(w.sessions.some(y=>(y.domain+'\\'+y.user).toLowerCase()===k))continue;
    w.sessions.push({user:x.user,domain:x.domain,logonServer:x.logonServer||'',isDomain:!!x.isDomain,isMachine:!!x.isMachine,src:x.src||'nxc_plus',t});
    if(!x.isMachine){out.sessions.added++;sessBoxes.add(w.name)}
  }
  for(const x of lt.sessions||[]){const w=wsForHost(x.host,x.ip);if(w&&!x.isMachine)sessBoxes.add(w.name)}
  out.sessions.boxes=[...sessBoxes];
  for(const x of lt.pivots||[]){
    const w=place(x);if(!w)continue;
    if(!Array.isArray(w.pivots))w.pivots=[];
    const old=w.pivots.find(y=>y.subnet===x.subnet);
    if(old){if(!old.via&&x.via)old.via=x.via;out.pivots.push({subnet:x.subnet,box:w.name,added:false});continue}
    w.pivots.push({subnet:x.subnet,via:x.via||'',src:x.src||'nxc_plus',t});
    out.pivots.push({subnet:x.subnet,box:w.name,added:true});
  }
  reconcileLootScopes();
  save();
  out.unplaced=[...out.unplaced];
  return out;
}
function loadPaths(){
  if(pathsReady)return pathsReady;
  window.AtlasPathsHost=pathsHost();
  pathsReady=PATHS_FILES.reduce((p,f)=>p.then(()=>new Promise((ok,fail)=>{
    const s=document.createElement('script');s.src=f+'?v='+pathsV();
    s.onload=ok;s.onerror=()=>fail(new Error('could not load '+f));document.head.append(s);
  })),Promise.resolve())
    // Next Moves' rules are data: fetched once with the same version as the code
    .then(()=>fetch('paths/rules.json?v='+pathsV()).then(r=>r.ok?r.json():[]).then(j=>{window.AtlasPaths.rulesData=j},()=>{window.AtlasPaths.rulesData=[]}));
  pathsReady.catch(()=>{pathsReady=null});
  return pathsReady;
}
function renderPaths(){
  const body=$('paths-body');if(!body)return;
  if(!pathsEnabled()){body.replaceChildren(el('p','Paths is off - switch on "Paths" in the ⚙ config bar.','paths-muted'));return}
  if(!window.AtlasPaths||!window.AtlasPaths.ui)body.replaceChildren(el('p','Loading Paths…','paths-muted'));
  loadPaths().then(()=>window.AtlasPaths.ui.render(body),e=>body.replaceChildren(el('p','Paths could not load: '+e.message,'paths-banner paths-warn')));
}
/* Loot <-> Paths. Loot calls pathsForLoot() while it renders: null until the
   Paths code and the imported graph are in (it starts that once, then
   re-renders Loot), so Loot never waits on it. */
let pathsLootPending=false;
function pathsForLoot(){
  if(!pathsEnabled())return null;
  const ui=window.AtlasPaths&&window.AtlasPaths.ui;
  if(ui&&ui.ready())return ui.hasGraph()?ui:null;
  if(!pathsLootPending){
    pathsLootPending=true;
    loadPaths().then(()=>window.AtlasPaths.ui.ensure())
      .then(()=>{pathsLootPending=false;if(page==='loot')renderLoot()},()=>{pathsLootPending=false});
  }
  return null;
}
/* The top HIGH Next Move as one line in the loose-ends strip on the card
   tabs, so the strongest lead shows where the work happens, not only at the
   foot of the Paths page. Like pathsForLoot(): null until the Paths code and
   the graph are in (it starts that once, then redraws the strip), so the
   strip never waits on it. Hide on the Paths page hides it here too. */
let pathsTopPending=false;
function pathsTopNext(){
  if(!pathsEnabled())return null;
  const ui=window.AtlasPaths&&window.AtlasPaths.ui;
  if(ui&&ui.ready()){try{return ui.topNext()}catch(e){return null}}
  if(!pathsTopPending){
    pathsTopPending=true;
    loadPaths().then(()=>window.AtlasPaths.ui.ensure())
      .then(()=>{pathsTopPending=false;renderLooseEnds()},()=>{pathsTopPending=false});
  }
  return null;
}
/* the strip's ⚡ line: open Paths and bring that suggestion into view */
function openNextMove(key){
  setPage('paths');
  let n=0;
  const find=()=>{
    const row=[...document.querySelectorAll('#paths-body .next-row')].find(r=>r.dataset.key===key);
    if(!row){if(++n<30)setTimeout(find,100);return}
    for(let d=row.closest('details');d;d=d.parentElement&&d.parentElement.closest('details'))d.open=true;
    row.scrollIntoView({block:'center'});
    row.classList.add('next-flash');setTimeout(()=>row.classList.remove('next-flash'),2000);
  };
  /* setPage redraws Paths asynchronously. Look only after that redraw: a row
     left from an earlier visit would be flashed and then replaced. */
  loadPaths().then(()=>setTimeout(find,0),()=>{});
}
function openPathsFor(c){
  loadPaths().then(()=>window.AtlasPaths.ui.ensure()).then(()=>{
    const ui=window.AtlasPaths.ui;
    if(!ui.hasGraph()){notify('Paths: import a BloodHound zip first');setPage('paths');return}
    if(!ui.openFor({user:c.user,scope:lootScope(c),domain:c.domain||'',kind:c.kind||c.type||''})){
      notify('Paths: '+(c.user||'this account')+' is not in the imported BloodHound graph');return}
    setPage('paths');window.scrollTo(0,0);
  },e=>notify('Paths could not load: '+e.message));
}
function applyPathsFlag(){
  const on=pathsEnabled();
  const b=document.querySelector('.page-btn[data-page="paths"]');if(b)b.hidden=!on;
  const cb=$('cfg-paths');if(cb)cb.checked=on;
  if(!on&&page==='paths')setPage('checklist');
}

/* ---------- Config fields ---------- */
function fields(){
  migrateWorkspaceIds(state.workspaces);
  state.workspaces.forEach(ensureMachineFields);
  const w=current();
  applyPathsFlag();
  const ws=$('workspace');
  if(ws){ws.replaceChildren(...state.workspaces.map((x,i)=>{const o=el('option',x.name);o.value=i;return o}));ws.value=state.active}
  const t=$('target');if(t)t.value=w.target||'';
  const a=$('attacker');if(a)a.value=w.attacker||'';
  const d=$('domain');
  if(d){
    let domVal=w.domain||'';
    if(!domVal&&(w.role==='member'||w.role==='dc')){
      const adDomain=state.workspaces.find(m=>m!==w&&(m.role==='member'||m.role==='dc')&&(m.domain||'').trim());
      if(adDomain)domVal=adDomain.domain;
    }
    d.value=domVal;
    if(domVal&&!w.domain){w.domain=domVal;save();}
  }
  const sc=$('scope');if(sc)sc.value=w.scope;
  const nb=$('notebook-name');if(nb)nb.value=state.notebookName||'';
  populateCredSelect();
  renderAll();
}
// Fill the config-bar "Active cred" dropdown from the vault and reflect the active one.
// One optgroup per CRED_GROUPS entry that has creds, in that order, then the list pairs.
function lootIsServiceAccount(c){return /(^|[_\-.])(svc|srv|service)([_\-.]|$)/i.test(lootBareUser(c.user))}
function populateCredSelect(){
  const sel=$('cfg-cred');if(!sel)return;
  const creds=(state.loot&&state.loot.creds)||[];
  const act=activeCred();
  sel.replaceChildren();
  const blank=el('option',creds.length?'— pick cred —':'no creds yet');blank.value='';sel.append(blank);
  const dups=lootDupUsers();
  const sections=[
    {label:'Passwords',ids:['dom-pw','loc-pw']},
    {label:'NT hashes',ids:['dom-nt','loc-nt']},
    ...CRED_GROUPS.filter(g=>!['dom-pw','loc-pw','dom-nt','loc-nt'].includes(g.id)).map(g=>({label:g.label,ids:[g.id],sub:g.sub}))
  ];
  for(const group of sections){
    const entries=creds.map((c,idx)=>[c,idx]).filter(([c])=>group.ids.includes(credGroup(c)));
    if(!entries.length)continue;
    const og=document.createElement('optgroup');og.label=group.label;
    if(group.sub){const sub=el('option',group.sub,'cred-grp-sub');sub.value='__sub';sub.disabled=true;og.append(sub)}
    for(const [c,idx] of entries){
      const isH=(c.kind==='hash'||c.type==='hash')&&!dups.has(lootBareUser(c.user).toLowerCase());
      const domain=lootScope(c)==='domain';
      const service=lootIsServiceAccount(c);
      const label=(idx+1)+' · '+(domain?'🟡 ':'')+(service?'🔵 ':'')+lootCredLabel(c,dups)+(isH?' · hash':'')+(c.works&&c.works!=='unknown'?' → '+c.works:'');
      const o=el('option',label);o.value=String(idx);
      if(domain){o.title='Domain account';o.classList.add('cred-opt-domain')}
      if(service){o.title=(domain?'Domain service account':'Service account');o.classList.add('cred-opt-service')}
      if(credGroup(c)==='crack'){o.className='cred-opt-crack';o.title=credCrackTip(c)}
      if(act&&c===act)o.selected=true;
      og.append(o);
    }
    sel.append(og);
  }
  // Spray list pairs - picking one sprays the list files on every nxc line
  const sp=sprayPair();
  const og=document.createElement('optgroup');og.label='Bulk spray lists';og.dataset.group='lists';og.className='cred-grp cred-grp-lists';
  for(const p of SPRAY_PAIRS){
    const o=el('option',p.users+' + '+p.secrets);o.value='L:'+p.id;
    if(sp&&sp.id===p.id)o.selected=true;og.append(o);
  }
  sel.append(og);
  const crack=credIsCrackOnly(act);
  sel.classList.toggle('cred-crack-active',crack);
  sel.classList.toggle('cred-domain-active',!!act&&lootScope(act)==='domain');
  sel.title=crack?credCrackTip(act):'The credential all commands fill with - or a spray list pair';
}

function renderAll(){
  populateCredSelect();
  if(page==='checklist')renderChecklist();
  else if(page==='summary')renderSummary();
  else if(page==='workbook')renderWorkbook();
  else if(page==='loot')renderLoot();
  else if(page==='findings')renderFindings();
  else if(page==='paths')renderPaths();
  renderTabsAndProgress();
  renderLooseEnds();
  updateExamBadge();
}

/* ---------- Tabs + progress (shared) ---------- */
/* Whether tabs with nothing applicable are on screen. Session-only on
   purpose: it is a "let me look at everything for a moment" switch, not a
   preference, and it should not survive into the next box. */
let showAllTabs=false;
/* The checklist's services panel shows only the ports recorded open. The full
   common-port grid is for RECORDING, which is the workbook's job; on the
   walk-through pages forty grey chips were noise around the handful that
   matter. "Record more" opens the grid in place; session-only, like the
   other view switches. */
let showAllPorts=false;

/* ── Loose ends ────────────────────────────────────────────────────────────
   The mistakes a review of a real workbook turned up were not missing
   knowledge - every one had a card. They were things the STATE already knew
   and nobody looked at: a credential dumped and never tried anywhere, a
   machine with a working credential and nothing started on it, an edited
   command frozen with another host's address in it, open ports no card
   claims, a second subnet recorded and no tunnel begun. So the tool says them.
   Each is computed from the workspaces and the loot on every render, names
   the thing by what it is on THIS box, and offers one click to the place you
   deal with it. Nothing here is specific to any lab. */
const IPV4=/\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
/* The domain-takeover tell. One line that answers the question every
   post-exploitation card raises and none of them used to answer: does what I
   hold reach the Domain Controller. It reads the role field on the machines,
   the Loot "works on" column and the per-host validity grid, and says one of
   four things: this IS the DC; this credential works on the DC, go; these
   credentials were never tried on the DC, try them; nothing reaches it yet.
   kind: 'dc' | 'go' | 'try' | 'none' | 'norole'. */
function takeoverTell(w){
  const ws=state.workspaces||[];
  const creds=((state.loot&&state.loot.creds)||[]).filter(c=>(c.secret||'').trim());
  const ad=ws.some(m=>m.role&&m.role!=='standalone')||!!(w.domain||'').trim();
  if(!ad)return null;
  const dc=ws.find(m=>m.role==='dc');
  if(!dc)return {kind:'norole',lead:'Which box is the DC?',
    text:'No machine is marked Domain Controller. Set its role in the workbook and this line will tell you when a credential reaches it.',
    btn:'Open workbook',act:()=>setPage('workbook')};
  const dcName=dc.name||dc.target||'the DC';
  const dcIdx=ws.indexOf(dc);
  if(w===dc){
    if(w.owned?.root||credAccessOn(activeCred(),dc)==='admin')return {kind:'dc',lead:'Domain Controller admin recorded.',
      text:'Record the DC proof and verify replication rights before any DCSync step.',
      btn:'Domain takeover',act:()=>gotoTaskById('v4-ad-takeover')};
    return {kind:'dc',lead:'This is the Domain Controller.',
      text:'Test the selected credential on its open services. A valid login alone does not establish admin access.'};
  }
  const reach=creds.filter(c=>!!credAccessOn(c,dc));
  if(reach.length){
    const c=reach[0];
    const admin=credAccessOn(c,dc)==='admin';
    return {kind:'go',lead:admin?'DC admin access recorded:':'Credential accepted on DC:',
      text:(c.user||'?')+' works on '+dcName+'. '+(admin?'Verify takeover requirements and collect proof.':'Check which service accepts it and what access it grants.'),
      btn:'Go to '+dcName,act:()=>{state.active=dcIdx;save();fields();setPage('checklist');gotoTaskById(admin?'v4-ad-takeover':'v4-ad-12-services')}};
  }
  const untried=creds.filter(c=>getCredVal(c,dc.name||dc.target)==='untested'&&!credAccessOn(c,dc));
  if(untried.length)return {kind:'try',lead:'DC credential check pending.',
    text:untried.length+' credential'+(untried.length>1?'s':'')+' ('+untried.map(c=>c.user||'?').slice(0,3).join(', ')+(untried.length>3?' …':'')
      +') with no result recorded on '+dcName+'.',
    btn:'Spray loop',act:()=>gotoTaskById('v3-ad-newcred-loop')};
  return {kind:'none',lead:'Nothing reaches '+dcName+' yet.',
    text:creds.length?'Every credential you hold was rejected there. Whatever this box gives up goes straight at '+dcName+' first.'
      :'No credentials filed yet. Whatever this box gives up goes straight at '+dcName+' first.'};
}
function tellApplies(i,w){
  if(i.phase==='AD Set: 1 Breach')return false;
  if(/^AD Set: \d /.test(i.phase))return true;
  return /Post-Exploitation$|Loot & (State|Proof)/.test(i.phase)&&((state.workspaces||[]).some(m=>m.role&&m.role!=='standalone')||!!(w.domain||'').trim());
}
function looseEnds(){
  const out=[];
  const ws=state.workspaces||[];
  const names=new Set(ws.map(w=>w.name));
  const creds=(state.loot&&state.loot.creds)||[];
  const w=current();
  const go=id=>()=>gotoTaskById(id);
  const sw=idx=>()=>{state.active=idx;save();fields();setPage('checklist')};

  // 0. The top HIGH Next Move (Paths switched on): the strongest lead the
  //    state gives, one click from the Paths section that explains it.
  const nm=pathsTopNext();
  if(nm&&nm.short)out.push({text:'⚡ '+nm.short+' (Paths)',act:()=>openNextMove(nm.key),cls:'loose-end-next'});

  // 1. Credentials never tested anywhere. The single most common unplayed
  //    move: you dumped it, filed it, and moved on.
  const untested=creds.filter(c=>(c.secret||'').trim()&&!((c.works||'').trim())||c.works==='unknown');
  if(untested.length)out.push({
    text:untested.length+' credential'+(untested.length>1?'s':'')+' never tested anywhere — '
      +untested.map(c=>c.user).slice(0,3).join(', ')+(untested.length>3?' …':'')
      +'. Spray before you do anything else.',
    act:go(ws.some(x=>x.role&&x.role!=='standalone')?'v3-ad-newcred-loop':'v3-ad-5')});

  // 1b. The takeover tell, when it is actionable: a credential that works
  //     on the DC and has not been used there, or credentials never tried
  //     against it. The quiet states stay on the cards only.
  const tell=takeoverTell(w);
  if(tell&&(tell.kind==='go'||tell.kind==='try'))out.push({text:tell.lead+' '+tell.text,act:tell.act});

  // 2. A machine you hold a working credential for, with nothing started.
  for(const [idx,m] of ws.entries()){
    const has=creds.some(c=>(c.works||'')===m.name);
    const started=Object.values(m.checks||{}).some(c=>c.status&&c.status!=='todo');
    if(has&&!started)out.push({text:m.name+' has a working credential and nothing started on it.',act:sw(idx)});
  }

  // 2b. An AD set with scanning under way and no domain recorded anywhere:
  //     every <DOMAIN> command is still carrying the placeholder.
  const adWs=ws.filter(m=>m.role==='member'||m.role==='dc');
  if(adWs.length&&!adWs.some(m=>(m.domain||'').trim())
     &&adWs.some(m=>(m.ports||[]).some(p=>p.open))){
    out.push({text:'No domain recorded for the AD set — the SMB banner gives it. Put it in the DOMAIN field so every command fills in the real name.',
      act:go('v4-ad-02-dc')});
  }

  // 3. An edited command carrying an address that is not this machine's.
  //    Edits are verbatim, so substitution cannot rescue a typo in one.
  //    Domain-wide cards keep their edits in state.domainChecks, so those
  //    are read too - a stale subnet from the last lab lives there just as easily.
  const known=new Set(ws.flatMap(m=>[m.target,m.attacker]).filter(Boolean).map(s=>s.trim()));
  for(const [cid,c] of [...Object.entries(w.checks||{}),...Object.entries(state.domainChecks||{})]){
    for(const txt of Object.values(c.edit||{})){
      const ips=[...new Set((String(txt).match(IPV4)||[]))].filter(ip=>!known.has(ip)&&!/^127\./.test(ip));
      if(ips.length){
        const card=data.find(i=>i.id===baseId(cid));
        out.push({text:'Edited command on "'+(card?card.title.replace(/\s*\([^)]*\)\s*$/,''):cid)
          +'" targets '+ips[0]+' — this machine is '+(w.target||'unset')+'.',act:go(baseId(cid))});
        break;
      }
    }
  }

  // 4. Open ports no card claims: the high-port service nmap could not name.
  //    "Claimed" means declared on a card OR routed by the port-chip table -
  //    47001 is WinRM by the table even though only 5985/5986 are on the card.
  //    Two ports are skipped as Windows background noise on every modern
  //    build: 5040 (Connected Devices Platform) and 7680 (Update Delivery
  //    Optimisation). Neither has anything to enumerate, and listing them
  //    buries the three that matter.
  const claimed=new Set(Object.keys(PORT_TASK));
  for(const t of data)for(const p of (t.ports||[]))claimed.add(String(p));
  const NOISE=new Set(['5040','7680']);
  const orphan=(w.ports||[]).filter(p=>p.open&&!claimed.has(String(p.port))
    &&!NOISE.has(String(p.port))&&!(parseInt(p.port,10)>=49152)).map(p=>String(p.port));
  if(orphan.length)out.push({
    text:orphan.length+' open port'+(orphan.length>1?'s':'')+' no card covers — '
      +orphan.slice(0,5).join(', ')+(orphan.length>5?' …':'')+'. Identify them before moving on.',
    act:go('v3-sa-14e')});

  // 5. A second subnet recorded and no tunnel started anywhere.
  const PIVOT=['v3-ad-9','v3-pivot-0'];  // 2026-12-12: v3-ad-8 stub removed, v3-pivot-0 lives in 4 Pivot now
  const tunnelled=ws.some(m=>PIVOT.some(id=>((m.checks||{})[id]||{}).status&&(m.checks||{})[id].status!=='todo'));
  for(const m of ws){
    const sub=(m.subnets||[]).map(x=>x.cidr).filter(Boolean);
    if(sub.length&&!tunnelled){
      out.push({text:m.name+' sees '+sub[0]+' and no tunnel is started.',act:go('v3-pivot-0')});break;
    }
  }

  // 6. Credentials tagged to a machine that no longer exists - usually a
  //    rename that happened after the credential was filed.
  const ghost=creds.filter(c=>c.machine&&!names.has(c.machine));
  if(ghost.length)out.push({
    text:ghost.length+' credential'+(ghost.length>1?'s':'')+' tagged to a machine that no longer exists ('
      +[...new Set(ghost.map(c=>c.machine))].join(', ')+'). Retag them in Loot.',
    act:()=>setPage('loot')});

  return out.slice(0,6);
}
function renderLooseEnds(){
  const host=$('loose-ends');if(!host)return;
  const items=looseEnds();
  host.replaceChildren(...items.map(it=>{
    const li=el('li',null,'loose-end');
    const b=el('button',it.text,'loose-end-btn'+(it.cls?' '+it.cls:''));
    b.onclick=it.act;
    li.append(b);
    return li;
  }));
  host.hidden=!items.length;
}

/* 2026-12-12: the tab buttons drag and drop like the cards and commands.
   The order lives in state.layout.tabs[group] (a list of phases, the user's
   layer like card order), and the numbers on a numbered group (the AD set:
   1 Breach .. 9 Domain Takeover) follow the position, so dragging Pivot in
   front of High priv acc makes it "3 Pivot". The "If spray fails" branch
   counts as one tab and moves as one block; its three tabs reorder inside it.
   Phase names keep their old number - only the label is renumbered - so
   saved card layouts, banners and the remembered tab keep working. */
function defaultTabGroups(){
  const groups={exam:[],standalone:[],ad:[],reference:[],custom:[]};
  for(const p of phaseOrderList())groups[classifyPhase(p)].push(p);
  // The Pivot cards are stored later in the curriculum file, but their tab
  // must precede the internal-host and credential-path phases in the AD flow.
  const adOrder=['AD Set: 1 Breach','AD Set: 3 High priv acc','AD Set: 4 Pivot',
    'AD Set: 5 Find next host','AD Set: 6 Spray & Paths',
    'AD Set: 8 Move to next host','AD Set: 9 Domain Takeover'];
  groups.ad.sort((a,b)=>{
    const ai=adOrder.indexOf(a),bi=adOrder.indexOf(b);
    return (ai<0?adOrder.length:ai)-(bi<0?adOrder.length:bi);
  });
  for(const {phase:p,after} of AD_SHARED_PHASES){
    if(!groups.standalone.includes(p)||groups.ad.includes(p))continue;
    const at=groups.ad.indexOf(after);
    if(at===-1)groups.ad.push(p); else groups.ad.splice(at+1,0,p);
  }
  return groups;
}
/* Saved order first; a tab the save does not know (new in the curriculum,
   or a tab the user just created) sits after its default neighbour. */
function applyTabOrder(key,list){
  const saved=layout().tabs[key];
  if(!Array.isArray(saved)||!saved.length)return list;
  const out=saved.map(migratePhase).filter((p,n,a)=>list.includes(p)&&a.indexOf(p)===n);
  list.forEach((p,n)=>{
    if(out.includes(p))return;
    let at=0;for(let k=n-1;k>=0;k--){const j=out.indexOf(list[k]);if(j!==-1){at=j+1;break}}
    out.splice(at,0,p);
  });
  return out;
}
/* A group as the units you see: one per tab, the AD branch as one unit
   (its tabs kept together where the first of them sits). */
function tabUnits(key,order){
  const units=[];let br=null;
  for(const p of order){
    if(key==='ad'&&AD_BRANCH.phases.includes(p)){if(!br){br={branch:true,phases:[]};units.push(br)}br.phases.push(p)}
    else units.push({phases:[p]});
  }
  return units;
}
function unitBaseLabel(key,u){return u.branch?AD_BRANCH.label:((key==='ad'&&AD_TAB_LABELS[u.phases[0]])||shortLabel(u.phases[0]))}
/* groups: key -> ordered phases. labels: key -> phase (or '@branch') ->
   label, renumbered by position in the groups whose default labels are all
   numbered. */
function tabModel(){
  const groups=defaultTabGroups(),labels={};
  for(const key of Object.keys(groups)){
    const units=tabUnits(key,applyTabOrder(key,groups[key]));
    groups[key]=units.flatMap(u=>u.phases);
    const numbered=units.length>0&&units.every(u=>/^\d+\s/.test(unitBaseLabel(key,u)));
    units.forEach((u,n)=>{
      const base=unitBaseLabel(key,u),lab=numbered?(n+1)+' '+base.replace(/^\d+\s+/,''):base;
      const L=labels[key]||(labels[key]={});
      if(u.branch)L['@branch']=lab;
      else{L[u.phases[0]]=lab}
    });
  }
  return {groups,labels};
}
/* Banner text names AD steps by number ("back to 2 Escalate", "7 If spray
   fails"); rewrite those numbers to the current order. */
function renumberText(t){
  if(!t||!/\d/.test(t))return t;
  const {groups,labels:all}=tabModel(),labels=all.ad||{},names=[];
  for(const p of groups.ad){const l=labels[p];if(l)names.push([l.replace(/^\d+\s+/,''),l.match(/^\d+/)])}
  if(labels['@branch'])names.push([labels['@branch'].replace(/^\d+\s+/,''),labels['@branch'].match(/^\d+/)]);
  const pe=labels['Standalone: Windows Privilege Escalation'];if(pe)names.push(['Escalate',pe.match(/^\d+/)]);
  for(const [name,m] of names){if(!m)continue;
    const esc=name.replace(/[.*+?^${}()|[\]\\]/g,'\\$&');
    t=t.replace(new RegExp('(^|[^\\w])\\d+ ('+esc+')','g'),'$1'+m[0]+' $2');
  }
  return t;
}
let TAB_ORDER={},dragTab=null;
function clearTabDrop(){document.querySelectorAll('.tab-btn.drop-before,.tab-btn.drop-after,.tab-branch.drop-before,.tab-branch.drop-after')
  .forEach(n=>n.classList.remove('drop-before','drop-after'))}
function armTabDrag(node,key,phases,member){
  node.draggable=true;
  node.addEventListener('dragstart',ev=>{
    if(dragId||dragCmd!==null)return;
    ev.stopPropagation();dragTab={key,phases,member};node.classList.add('dragging');
    try{ev.dataTransfer.setData('text/plain','tab:'+phases[0]);ev.dataTransfer.effectAllowed='move'}catch(e){}
  });
  node.addEventListener('dragend',()=>{dragTab=null;node.classList.remove('dragging');clearTabDrop()});
}
/* Where a dragged tab may land: anywhere in its own group; a branch tab only
   inside the branch; a plain tab dropped on a branch tab lands beside the
   whole branch (the event goes on up to the branch box). */
function tabDropOver(ev,node,key,phases,member){
  if(!dragTab||dragTab.key!==key)return false;
  if(dragTab.phases.includes(phases[0]))return false;
  if(member&&!dragTab.member)return false;
  if(!member&&dragTab.member&&dragTab.phases.length===1)return false;
  ev.preventDefault();ev.stopPropagation();ev.dataTransfer.dropEffect='move';
  const r=node.getBoundingClientRect();
  const after=document.body.classList.contains('tabs-side')?ev.clientY>r.top+r.height/2:ev.clientX>r.left+r.width/2;
  clearTabDrop();node.classList.add(after?'drop-after':'drop-before');
  return true;
}
function tabDrop(ev,node,key,phases){
  if(!dragTab||dragTab.key!==key||!node.classList.contains('drop-before')&&!node.classList.contains('drop-after'))return;
  ev.preventDefault();ev.stopPropagation();
  const after=node.classList.contains('drop-after'),moving=dragTab.phases;
  clearTabDrop();dragTab=null;
  const order=(TAB_ORDER[key]||[]).filter(p=>!moving.includes(p));
  const at=after?order.indexOf(phases[phases.length-1])+1:order.indexOf(phases[0]);
  if(at<0)return;
  order.splice(at,0,...moving);
  layout().tabs[key]=order;save();renderAll();
}
function renderTabsAndProgress(){
  const w=current();
  const model=tabModel(),groups=model.groups;
  TAB_ORDER=groups;

  /* Progress is scoped to the ports ticked on the CURRENT workspace. A card
     gated on a port this box does not run is not outstanding work, and the
     checklist already folds it away — counting it would contradict the list
     being looked at. Before any scan is recorded, nothing is gated. */
  const openPorts=new Set((w.ports||[]).filter(p=>p.open).map(p=>String(p.port)));
  const scanned=openPorts.size>0;
  const webOK=webConfirmed(w);
  const applies=i=>{
    if(osExcludes(w,i.phase)||roleExcludes(w,i))return false;
    if(!scanned)return true;
    // Same gate as the checklist, so the tab percentage describes the list.
    if(i.phase==='Standalone: Web Attacks')return webOK;
    const req=requiredPorts(i);
    return !req||req.some(p=>openPorts.has(p));
  };

  const TG_KEY='oscp-atlas-tg-open';
  let tgState={};
  try{tgState=JSON.parse(localStorage.getItem(TG_KEY)||'{}')}catch(e){}

  for(const [key,phases] of Object.entries(groups)){
    const container=$('tab-group-'+key);
    if(!container)continue;
    container.setAttribute('data-label',GROUP_LABELS[key]);
    if(!phases.length){container.style.display='none';continue}
    container.style.display='';
    // Is every phase in this group fully complete?
    const groupDone=phases.length>0&&phases.every(p=>{
      const t=data.filter(i=>i.phase===p&&applies(i));
      return t.length>0&&t.every(i=>isClosed(chk(w,i.id).status));
    });
    container.classList.toggle('group-complete',groupDone);
    const head=container.querySelector('.tab-group-head');
    if(head){head.textContent=GROUP_LABELS[key];if(groupDone)head.append(el('span',' ✓','tg-tick'))}
    if(tgState[key]!==undefined){container.open=tgState[key]}
    container.ontoggle=()=>{tgState[key]=container.open;try{localStorage.setItem(TG_KEY,JSON.stringify(tgState))}catch(e){}};
    const body=container.querySelector('.tab-group-body')||container;
    /* A tab with nothing applicable on this box is hidden, not shown at 0%.
       Once a scan is recorded, a phase whose every card is gated on a port
       this host does not run is not outstanding work - it is a row of tabs
       to scroll past on a half-width window. The phase you are currently
       looking at is never hidden out from under you, and the count below
       puts them all back in one click, so nothing becomes unreachable. */
    const osKnown=(w.os==='linux'||w.os==='windows');
    const hidden=(scanned||osKnown)?phases.filter(p=>
      p!==phase&&!showAllTabs&&!data.some(i=>i.phase===p&&applies(i))):[];
    const visible=phases.filter(p=>!hidden.includes(p));

    const tabBtns=visible.map(p=>{
      const done=data.filter(i=>i.phase===p&&applies(i)&&isDone(chk(w,i.id).status)).length;
      const total=data.filter(i=>i.phase===p&&applies(i)).length;
      const pct=total?Math.round(done/total*100):0;
      const full=done===total&&total>0;
      const b=el('button',null,'tab-btn'+(p===phase?' active':'')+(full?' complete':''));
      b.title=p;b.dataset.phase=p;
      const lab=(model.labels[key]||{})[p]||(key==='ad'&&AD_TAB_LABELS[p])||shortLabel(p);
      b.append(el('span',lab,'tab-label'));
      b.append(el('span',abbrev(lab),'tab-abbr'));
      const badge=el('span',full?'✓ Done':pct+'%','tab-badge'+(full?' complete':''));
      b.append(badge);
      b.onclick=()=>{setPhase(p);if(page!=='checklist')setPage('checklist');else renderAll()};
      const member=key==='ad'&&AD_BRANCH.phases.includes(p);
      armTabDrop(b,p,key,member);
      armTabDrag(b,key,[p],member);
      return b;
    });
    if(Array.isArray(layout().tabs[key])&&layout().tabs[key].length){
      const rs=el('button','↺ Reset tab order','tab-btn tab-ghost tab-reset');
      rs.title='Put this group\'s tabs back in the default order';
      rs.onclick=()=>{delete layout().tabs[key];save();renderAll()};
      tabBtns.push(rs);
    }
    if(hidden.length){
      const more=el('button',hidden.length+' hidden — show','tab-btn tab-ghost');
      more.title='Show '+hidden.map(shortLabel).join(', ');
      more.onclick=()=>{showAllTabs=true;renderAll()};
      tabBtns.push(more);
    }else if(showAllTabs&&scanned&&key==='standalone'){
      const less=el('button','Hide what does not apply','tab-btn tab-ghost');
      less.onclick=()=>{showAllTabs=false;renderAll()};
      tabBtns.push(less);
    }
    if(key==='ad'){
      const inBr=tabBtns.filter(b=>AD_BRANCH.phases.includes(b.dataset.phase));
      if(inBr.length){
        const br=el('details',null,'tab-branch');
        const branchKey='oscp-atlas-ad-fallback-open';
        br.open=AD_BRANCH.phases.includes(phase)||localStorage.getItem(branchKey)==='1';
        const summary=el('summary',(model.labels.ad||{})['@branch']||AD_BRANCH.label,'tab-branch-lab');
        summary.title='Other routes when no credential opens the next host';
        const branchBody=el('div',null,'tab-branch-body');
        branchBody.append(...inBr);
        br.append(summary,branchBody);
        br.addEventListener('toggle',()=>{try{localStorage.setItem(branchKey,br.open?'1':'0')}catch(e){}});
        const brPh=groups.ad.filter(p=>AD_BRANCH.phases.includes(p));
        armTabDrag(br,'ad',brPh,false);
        br.addEventListener('dragover',ev=>tabDropOver(ev,br,'ad',brPh,false));
        br.addEventListener('dragleave',ev=>{if(!br.contains(ev.relatedTarget))br.classList.remove('drop-before','drop-after')});
        br.addEventListener('drop',ev=>tabDrop(ev,br,'ad',brPh));
        const at=tabBtns.indexOf(inBr[0]);
        const rest=tabBtns.filter(b=>!inBr.includes(b));rest.splice(at,0,br);
        tabBtns.length=0;tabBtns.push(...rest);
      }
    }
    body.replaceChildren(...tabBtns);
  }

  const scope=data.filter(applies);
  const totalDone=scope.filter(i=>isDone(chk(w,i.id).status)).length;
  const totalWorking=scope.filter(i=>chk(w,i.id).status==='working').length;
  const folded=data.length-scope.length;
  const prog=$('progress');
  if(prog)prog.textContent=`${totalDone} done · ${totalWorking} in progress · `
    +`${scope.length-totalDone-totalWorking} remaining`
    +(folded?` · ${folded} not applicable to this box`:'');
  const bar=$('bar');if(bar)bar.value=scope.length?totalDone/scope.length*100:0;
}

function hlNodes(root,q){
  if(!q)return;
  const walk=document.createTreeWalker(root,NodeFilter.SHOW_TEXT);
  const hits=[];
  while(walk.nextNode()){
    const t=walk.currentNode;
    if(t.parentElement?.closest('mark,script,style'))continue;
    if(t.textContent.toLowerCase().includes(q))hits.push(t);
  }
  hits.forEach(tn=>{
    const text=tn.textContent,lc=text.toLowerCase(),frag=document.createDocumentFragment();
    let pos=0;
    while(true){
      const idx=lc.indexOf(q,pos);
      if(idx===-1){frag.append(document.createTextNode(text.slice(pos)));break}
      if(idx>pos)frag.append(document.createTextNode(text.slice(pos,idx)));
      const m=document.createElement('mark');
      m.textContent=text.slice(idx,idx+q.length);
      m.style.cssText='background:var(--brand);color:#000;border-radius:2px;padding:0 2px';
      frag.append(m);
      pos=idx+q.length;
    }
    tn.parentNode.replaceChild(frag,tn);
  });
}
function hlText(text,q){
  if(!q||!text)return document.createTextNode(text||'');
  const frag=document.createDocumentFragment();
  const lc=text.toLowerCase();let pos=0;
  while(true){
    const idx=lc.indexOf(q,pos);
    if(idx===-1){frag.append(document.createTextNode(text.slice(pos)));break}
    if(idx>pos)frag.append(document.createTextNode(text.slice(pos,idx)));
    const mark=document.createElement('mark');
    mark.textContent=text.slice(idx,idx+q.length);
    mark.style.cssText='background:var(--brand);color:#000;border-radius:2px;padding:0 2px';
    frag.append(mark);
    pos=idx+q.length;
  }
  return frag;
}
function cardSearchText(value){
  if(typeof value==='string')return value;
  if(Array.isArray(value))return value.map(cardSearchText).join(' ');
  if(value&&typeof value==='object')return Object.values(value).map(cardSearchText).join(' ');
  return '';
}

/* ---------- Checklist page ---------- */
/* Task numbers restart per SECTION, where a section is the tab group - so the
   whole AD Set numbers 1..n across all of its phases, not per phase, and a
   flat "Task 179" never appears. */
let TASK_NO={};
function indexTaskNumbers(){
  /* 2026-12-10 (v9): numbered per tab - every tab starts at Task 1 and runs
     1..N in the order the tab shows its cards (your drag order; port order on
     the service tabs). Cards this box never shows - the other role's twin
     (forRole) or the other OS's tabs - take no number, so there are no gaps.
     Re-indexed on every checklist render, because switching workspace can
     change role and OS. */
  TASK_NO={};
  const w=(typeof current==='function'&&state&&state.workspaces)?current():null;
  const skip=it=>!!w&&(roleExcludes(w,it)||osExcludes(w,it.phase));
  const phases=(typeof phaseOrderList==='function')?phaseOrderList():[...new Set(data.map(i=>i.phase))];
  for(const ph of phases){
    let list=data.filter(i=>i.phase===ph);
    if(typeof applyUserOrder==='function'&&typeof layout==='function'&&state&&state.layout)list=applyUserOrder(list,ph);
    if(isServicePhase(ph)){const r=new Map(list.map((i,n)=>[i.id,n]));list=list.slice().sort((a,b)=>firstPort(a)-firstPort(b)||r.get(a.id)-r.get(b.id))}
    let n=0;
    for(const it of list)TASK_NO[it.id]=skip(it)?0:++n;
  }
}
function taskNo(it){
  // Instances share their card's number; the port beside the title tells them
  // apart, and renumbering per port would make the same guide a different
  // task on every box.
  const id=baseId(it.id);
  if(TASK_NO[id]===undefined)indexTaskNumbers();
  return TASK_NO[id]||0;
}

/* ═══════════════ Card layout and text edits (user-owned) ═══════════════
   Two overrides that make the curriculum yours without forking it:
     state.layout.order[phase] = [ids]   the order you dragged a tab into
     state.layout.phase[id]    = phase   a card you dragged onto another tab
     state.edits[id]           = {title, description, objective}
   They live in state.json, so they deploy with a backup and survive a
   refresh and a second browser. Applied by mutating `data` in place, with the
   original kept on the item, so every reader of i.phase / i.title - tabs,
   gating, progress, report, search - sees the same thing. Gating is never
   changed by a drag: a card's ports and OS go with it. */
function layout(){
  if(!state.layout||typeof state.layout!=='object'||Array.isArray(state.layout))state.layout={};
  if(!state.layout.order||typeof state.layout.order!=='object')state.layout.order={};
  if(!state.layout.phase||typeof state.layout.phase!=='object')state.layout.phase={};
  if(!state.layout.tabs||typeof state.layout.tabs!=='object'||Array.isArray(state.layout.tabs))state.layout.tabs={};
  return state.layout;
}
function edits(){
  if(!state.edits||typeof state.edits!=='object'||Array.isArray(state.edits))state.edits={};
  return state.edits;
}
const EDITABLE=['title','description','objective','install'];
function applyUserLayout(){
  const L=layout(),E=edits();
  for(const [id,ph] of Object.entries(L.phase))L.phase[id]=migratePhase(ph);
  for(const ph of Object.keys(L.order)){const m=migratePhase(ph);if(m!==ph){L.order[m]=(L.order[m]||[]).concat(L.order[ph]);delete L.order[ph]}}
  const known=new Set(data.map(i=>i.phase));
  for(const i of data){
    if(!i._orig)i._orig={phase:i.phase,title:i.title,description:i.description,objective:i.objective,install:i.install};
    const ph=L.phase[i.id];
    i.phase=(ph&&typeof ph==='string')?ph:i._orig.phase;
    const e=E[i.id]||{};
    for(const k of EDITABLE)i[k]=(typeof e[k]==='string'&&e[k].trim())?e[k]:i._orig[k];
  }
  // A phase that exists only because a card was dragged there is still a
  // phase: it keeps its tab. One that lost its last card loses its tab, and
  // the card's own "return to original tab" is the way back.
  indexTaskScope();
  try{reconcileLootScopes()}catch(e){}
}
function cardMoved(i){return !!(i._orig&&i._orig.phase!==i.phase)}
function cardEdited(i){return !!edits()[baseId(i.id)]}
/* Order inside a tab: the cards you placed come first in the order you placed
   them; anything you never touched follows in its computed order. */
function applyUserOrder(list,ph){
  const ord=layout().order[ph];
  // A card moved onto this tab with no order set lands at the end, after the
  // tab's own cards, whatever its curriculum priority says.
  if(!Array.isArray(ord)||!ord.length)
    return list.filter(i=>!cardMoved(i)).concat(list.filter(i=>cardMoved(i)));
  const pos=new Map(ord.map((id,n)=>[id,n]));
  return list.map((i,n)=>({i,k:pos.has(baseId(i.id))?pos.get(baseId(i.id)):ord.length+n}))
             .sort((a,b)=>a.k-b.k).map(x=>x.i);
}
/* Reorder within the current tab: `ids` is the full visible order. */
function setCardOrder(ph,ids){
  layout().order[ph]=ids.map(baseId).filter((id,n,a)=>a.indexOf(id)===n);
  save();indexTaskNumbers();renderChecklist();
}
function moveCardInTab(id,dir){
  const ids=[...document.querySelectorAll('#checks .task-card')].map(c=>baseId(c.dataset.id))
    .filter((x,n,a)=>a.indexOf(x)===n);
  const n=ids.indexOf(baseId(id));if(n<0)return;
  const m=n+dir;if(m<0||m>=ids.length)return;
  ids.splice(n,1);ids.splice(m,0,baseId(id));
  setCardOrder(phase,ids);
}
function moveCardToPhase(id,ph){
  id=baseId(id);
  const it=data.find(i=>i.id===id);if(!it)return;
  const L=layout();
  for(const [p,ord] of Object.entries(L.order))L.order[p]=ord.filter(x=>x!==id);
  if(ph===it._orig.phase)delete L.phase[id];else L.phase[id]=ph;
  if(Array.isArray(L.order[ph]))L.order[ph].push(id);
  applyUserLayout();save();indexTaskNumbers();
  notify('Moved "'+it.title+'" to '+ph+(ph===it._orig.phase?' (its original tab)':''));
  renderAll();
}
function resetCardOrder(ph){delete layout().order[ph];save();indexTaskNumbers();renderChecklist()}
function setCardEdits(id,vals){
  id=baseId(id);
  const it=data.find(i=>i.id===id);if(!it)return;
  const prev=edits()[id]||{};
  const e={};
  for(const k of EDITABLE){
    const v=(k in vals)?String(vals[k]||'').trim():(prev[k]||'');
    if(v&&v!==(it._orig[k]||''))e[k]=v;
  }
  // command text and order edits live on the same record and are kept
  if(prev.cmds&&Object.keys(prev.cmds).length)e.cmds=prev.cmds;
  if(Array.isArray(prev.cmdOrder)&&prev.cmdOrder.length)e.cmdOrder=prev.cmdOrder;
  if(Object.keys(e).length)edits()[id]=e;else delete edits()[id];
  applyUserLayout();save();indexTaskNumbers();renderAll();
}
/* Per-command overrides: the explanation above a command, and the order of
   the command blocks inside the card. Keys are the command's stable key:
   its index for a primary, w<n> for a workflow step, c<k> for your own. */
function cmdEdits(id){return (edits()[baseId(id)]||{}).cmds||{}}
function setCmdEdit(id,key,text){
  id=baseId(id);
  const E=edits();const e=E[id]||(E[id]={});
  const cm=e.cmds||(e.cmds={});
  text=(text||'').trim();
  if(text)cm[key]={...(cm[key]||{}),explanation:text};
  else{if(cm[key])delete cm[key].explanation;if(cm[key]&&!Object.keys(cm[key]).length)delete cm[key]}
  if(!Object.keys(cm).length)delete e.cmds;
  if(!Object.keys(e).length)delete E[id];
  save();renderChecklist();
}
function setCmdOrder(id,keys){
  id=baseId(id);
  const E=edits();const e=E[id]||(E[id]={});
  if(Array.isArray(keys)&&keys.length)e.cmdOrder=keys.map(String);else delete e.cmdOrder;
  if(!Object.keys(e).length)delete E[id];
  save();renderChecklist();
}
/* A command can live on another card. The source record remembers where it
   went (cmds[key].movedTo); the target gathers every command pointed at it.
   Its explanation edits stay keyed on the source, so they follow it. */
function moveCmdToCard(srcId,key,targetId){
  srcId=baseId(srcId);targetId=baseId(targetId);
  const E=edits();const e=E[srcId]||(E[srcId]={});
  const cm=e.cmds||(e.cmds={});
  if(targetId===srcId){if(cm[key])delete cm[key].movedTo}
  else cm[key]={...(cm[key]||{}),movedTo:targetId};
  if(cm[key]&&!Object.keys(cm[key]).length)delete cm[key];
  if(!Object.keys(cm).length)delete e.cmds;
  if(Array.isArray(e.cmdOrder))e.cmdOrder=e.cmdOrder.filter(k=>k!==String(key));
  if(!Object.keys(e).length)delete E[srcId];
  const t=data.find(i=>i.id===targetId);
  notify(targetId===srcId?'Command returned to its own card':'Command moved to "'+(t?t.title:targetId)+'"');
  save();renderChecklist();
}
function cmdMovedTo(id,key){return ((cmdEdits(id)[String(key)]||{}).movedTo)||''}
function cmdsMovedInto(targetId){
  targetId=baseId(targetId);const out=[];
  for(const [src,e] of Object.entries(edits())){
    for(const [k,v] of Object.entries((e&&e.cmds)||{})){
      if(v&&v.movedTo===targetId){
        const it=data.find(i=>i.id===src);if(!it)continue;
        const cmd=cmdObjForKey(it,k);
        if(!cmd)continue;
        out.push({key:'m:'+src+':'+k,cmd:{...cmd,editOwner:src,editKey:k,fromTitle:it.title,fromId:src},custom:false,moved:true});
      }
    }
  }
  return out;
}
function applyCmdOrder(entries,id){
  const ord=(edits()[baseId(id)]||{}).cmdOrder;
  if(!Array.isArray(ord)||!ord.length)return entries;
  const pos=new Map(ord.map((k,n)=>[String(k),n]));
  return entries.map((e,n)=>({e,k:pos.has(String(e.key))?pos.get(String(e.key)):ord.length+n}))
                .sort((a,b)=>a.k-b.k).map(x=>x.e);
}
let dragCmd=null;
function armCmdDrag(block,grip,key,list,cardId){
  grip.draggable=true;
  grip.ondragstart=ev=>{dragCmd=String(key);block.classList.add('dragging');ev.stopPropagation();
    try{ev.dataTransfer.setData('text/plain','cmd:'+key);ev.dataTransfer.effectAllowed='move';ev.dataTransfer.setDragImage(block,20,20)}catch(e){}};
  grip.ondragend=()=>{dragCmd=null;block.classList.remove('dragging');
    list.querySelectorAll('.drop-before,.drop-after').forEach(n=>n.classList.remove('drop-before','drop-after'))};
  block.ondragover=ev=>{
    if(dragCmd===null||dragCmd===String(key))return;
    ev.preventDefault();ev.stopPropagation();ev.dataTransfer.dropEffect='move';
    const r=block.getBoundingClientRect();const after=ev.clientY>r.top+r.height/2;
    block.classList.toggle('drop-before',!after);block.classList.toggle('drop-after',after);
  };
  block.ondragleave=()=>block.classList.remove('drop-before','drop-after');
  block.ondrop=ev=>{
    if(dragCmd===null)return;ev.preventDefault();ev.stopPropagation();
    const after=block.classList.contains('drop-after');
    block.classList.remove('drop-before','drop-after');
    const keys=[...list.querySelectorAll('.cmd-block')].map(b=>b.dataset.key).filter(k=>k!==dragCmd);
    const at=keys.indexOf(String(key))+(after?1:0);
    keys.splice(at,0,dragCmd);dragCmd=null;
    setCmdOrder(cardId,keys);
  };
}
/* HTML5 drag and drop. The handle arms the card; the card and the tab
   buttons are the drop targets. Plain mouse events on the handle, so text in
   the card body still selects normally. */
let dragId=null,dragGhost=null;
function armDrag(card,handle,id){
  handle.draggable=true;
  handle.ondragstart=ev=>{
    dragId=id;
    card.classList.add('dragging');
    try{ev.dataTransfer.setData('text/plain',id);ev.dataTransfer.effectAllowed='move';
        // A small chip follows the cursor instead of a ghost of the whole card,
        // which is what made the drag look like it floated over the page.
        const chip=el('div',(i=>i?i.title.replace(/\s*\([^)]*\)\s*$/,''):'card')
          (data.find(x=>baseId(x.id)===baseId(id))),'drag-ghost');
        document.body.append(chip);dragGhost=chip;
        ev.dataTransfer.setDragImage(chip,12,12);
    }catch(e){}
  };
  handle.ondragend=()=>{dragId=null;card.classList.remove('dragging');
    if(dragGhost){dragGhost.remove();dragGhost=null;}
    document.querySelectorAll('.drop-before,.drop-after,.drop-target')
      .forEach(n=>n.classList.remove('drop-before','drop-after','drop-target'))};
  card.ondragover=ev=>{
    if(!dragId||baseId(dragId)===baseId(id))return;
    ev.preventDefault();ev.dataTransfer.dropEffect='move';
    const r=card.getBoundingClientRect();
    const after=ev.clientY>r.top+r.height/2;
    card.classList.toggle('drop-before',!after);card.classList.toggle('drop-after',after);
  };
  card.ondragleave=()=>card.classList.remove('drop-before','drop-after');
  card.ondrop=ev=>{
    if(!dragId)return;ev.preventDefault();
    const after=card.classList.contains('drop-after');
    card.classList.remove('drop-before','drop-after');
    const ids=[...document.querySelectorAll('#checks .task-card')].map(c=>baseId(c.dataset.id))
      .filter((x,n,a)=>a.indexOf(x)===n).filter(x=>x!==baseId(dragId));
    const at=ids.indexOf(baseId(id))+(after?1:0);
    ids.splice(at,0,baseId(dragId));
    const moved=dragId;dragId=null;
    setCardOrder(phase,ids);
    const dest=document.querySelector('.task-card[data-id="'+CSS.escape(moved)+'"]');
    if(dest)dest.classList.add('jump-flash');
  };
}
/* While a card is being dragged, holding the cursor near the top or bottom of
   the window scrolls the page, so a tab that is off-screen can be reached.
   Browsers only do this on their own inside a scrolling element, and the
   page is scrolled by the viewport here. */
document.addEventListener('dragover',ev=>{
  if(!dragId)return;
  const edge=100,max=28,y=ev.clientY,h=window.innerHeight;
  let dy=0;
  if(y<edge)dy=-Math.ceil(max*(edge-y)/edge);
  else if(y>h-edge)dy=Math.ceil(max*(y-(h-edge))/edge);
  if(dy)window.scrollBy(0,dy);
});
/* 2026-12-10 (v9): one Access setting per box. A real run on MS01 through
   evil-winrm showed every route picker had to be set by hand on every card,
   and the awareness card led with systeminfo, which WinRM's network logon
   refuses. The box now carries w.access (evil-winrm / RDP / reverse shell /
   creds only / SSH creds / Linux shell), picked in the config bar beside
   Active cred. Route pickers default to the matching route, the shell picker
   to PowerShell on evil-winrm, and lines tagged preferOn:[access] are lifted
   above the primary they normally fall back from. Picks are now kept per box
   ('*' = show all, chosen on purpose). */
/* 2026-12-10 (v9): the header ACCESS field is gone. Instead, every route/shell
   picker defaults to the LAST route you picked on any card for this box. The
   category of that route (winrm / rdp / revshell / ...) still drives the shell
   default and the preferOn fallback swaps - derived from the route name, not a
   separate Access setting. */
const ACCESS_ROUTES={winrm:[/evil-winrm/i,/shell on the box/i],rdp:[/RDP/i,/shell on the box/i],revshell:[/rev shell/i,/shell on the box/i],
  creds:[/creds only/i],ssh:[/SSH creds/i],shell:[/LINUX · shell/i,/Root shell/i]};
// route name -> category (specific first; a bare "shell on the box" is generic)
const ROUTE_CATEGORY=[[/evil-winrm/i,'winrm'],[/\brev(?:erse)? shell\b/i,'revshell'],[/\bRDP\b/i,'rdp'],
  [/creds only/i,'creds'],[/SSH creds/i,'ssh'],[/LINUX · shell|Root shell|shell on the box/i,'shell']];
function routeCategory(route){for(const [re,id] of ROUTE_CATEGORY)if(re.test(route||''))return id;return ''}
function boxTag(){try{const w=current();return (w&&w.name)||''}catch(e){return ''}}
const LASTROUTE_KEY='oscp-atlas-lastroute';
function boxLastRoute(){try{return (JSON.parse(localStorage.getItem(LASTROUTE_KEY)||'{}'))[boxTag()]||''}catch(e){return ''}}
function setLastRoute(route){try{const o=JSON.parse(localStorage.getItem(LASTROUTE_KEY)||'{}');if(route)o[boxTag()]=route;else delete o[boxTag()];localStorage.setItem(LASTROUTE_KEY,JSON.stringify(o))}catch(e){}}
function setupNote(...nodes){
  const details=el('details',null,'task-sec');
  details.append(el('summary','Setup','sec-label'),...nodes);
  return details;
}
function routeContext(shell,route){
  const context=el('div',null,'route-context');
  if(route)context.append(el('span','Route: '+route));
  if(shell)context.append(el('span','Shell: '+shell));
  return context;
}
// Default a card's route from the last one picked on this box: the same route
// name if the card offers it, else a route in the same category.
function boxRoute(methods){
  const last=boxLastRoute();if(!last)return '';
  if(methods.includes(last))return last;
  const res=ACCESS_ROUTES[routeCategory(last)]||[];
  for(const r of res){const m=methods.find(x=>r.test(x));if(m)return m}
  return '';
}
const ACCESS_KEY='oscp-atlas-access';
function accessChoice(id){try{return (JSON.parse(localStorage.getItem(ACCESS_KEY)||'{}'))[baseId(id)+'@'+boxTag()]||''}catch(e){return ''}}
function setAccessChoice(id,v){try{const o=JSON.parse(localStorage.getItem(ACCESS_KEY)||'{}');const k=baseId(id)+'@'+boxTag();if(v)o[k]=v;else delete o[k];localStorage.setItem(ACCESS_KEY,JSON.stringify(o))}catch(e){}}
/* 2026-12-11 (v9): the Linux PE tab carries a shell-state bar (dumb reverse
   shell / full TTY / SSH), per box. A dumb shell cannot answer sudo or su
   prompts, so on that state every sudo/su line says to upgrade first. The
   default comes from the box's last route: a reverse shell is dumb, SSH is SSH. */
const LIN_PE_PHASE='Standalone: Linux Privilege Escalation';
const LIN_SHELLS=[['dumb','Dumb reverse shell'],['tty','Full TTY (upgraded)'],['ssh','SSH creds / key']];
const LINSHELL_KEY='oscp-atlas-linshell';
function linShellState(){
  try{const v=(JSON.parse(localStorage.getItem(LINSHELL_KEY)||'{}'))[boxTag()];if(v)return v}catch(e){}
  const last=boxLastRoute();
  const hit=LIN_SHELLS.find(([,lab])=>lab===last);if(hit)return hit[0];
  const cat=routeCategory(last);
  return cat==='revshell'?'dumb':cat==='ssh'?'ssh':'';
}
function setLinShell(id){
  try{const o=JSON.parse(localStorage.getItem(LINSHELL_KEY)||'{}');if(id)o[boxTag()]=id;else delete o[boxTag()];localStorage.setItem(LINSHELL_KEY,JSON.stringify(o))}catch(e){}
  const hit=LIN_SHELLS.find(([k])=>k===id);if(hit)setLastRoute(hit[1]);
}
const PTY_RE=/(^|[\s;|&(])(sudo|su)(\s|$)/;
// A real sudo/su call, not the word inside a quoted grep pattern; sudo -n never prompts.
function needsPty(c){const t=String(c||'').replace(/'[^']*'|"[^"]*"/g,'').replace(/\bsudo\s+-n\b[^;|&]*/g,'');return PTY_RE.test(t)}
function renderLinShellBar(checks){
  let bar=$('lin-shell-bar');
  if(!bar){bar=el('div',null,'access-bar lin-shell-bar');bar.id='lin-shell-bar';
    const pb=$('phase-banner');const host=checks.closest('.content-wrap')||checks;(pb&&pb.nextSibling?pb.after(bar):host.before(bar))}
  if(phase!==LIN_PE_PHASE){bar.hidden=true;bar.replaceChildren();return}
  const cur=linShellState();
  bar.hidden=false;
  const kids=[el('span','My shell on this box is','access-lab')];
  for(const [k,lab] of LIN_SHELLS){
    const chip=el('button',lab,'access-chip'+(cur===k?' on':''));chip.type='button';
    chip.onclick=()=>{setLinShell(cur===k?'':k);renderChecklist()};kids.push(chip);
  }
  if(cur==='dumb'){
    kids.push(el('span','sudo and su need a PTY - upgrade the shell first','lin-shell-warn'));
    const b=el('button','Upgrading & stabilising shells →','pb-btn');b.type='button';b.onclick=()=>jumpToCard('v3-ref-3a');kids.push(b);
  }
  const shell=LIN_SHELLS.find(([key])=>key===cur);
  bar.replaceChildren(routeContext(shell?shell[1]:'Not selected'),...kids);
}
const SHELL_KEY='oscp-atlas-shell';
/* The shell default follows the last route's category: evil-winrm -> ps, a
   reverse shell / RDP / on-box shell -> cmd (a potato lands in cmd too). */
function shellChoice(){try{
  const stored=localStorage.getItem(SHELL_KEY+'@'+boxTag());if(stored)return stored;
  const cat=routeCategory(boxLastRoute());
  const def=cat==='winrm'?'ps':(cat==='revshell'||cat==='rdp'||cat==='shell')?'cmd':'';
  return def||localStorage.getItem(SHELL_KEY)||'';
}catch(e){return ''}}
function setShellChoice(v){try{localStorage.setItem(SHELL_KEY+'@'+boxTag(),v);localStorage.setItem(SHELL_KEY,v)}catch(e){}}
const METHOD_KEY='oscp-atlas-method';
/* A second picker axis for a section that reaches one goal two ways (e.g. a
   creds dump AV-safe via hives/minidump vs with mimikatz). The card lists
   i.methods [{id,label}]; each line tags method:'<id>'. Global like the shell
   choice, so the pick is remembered per box. */
function methodChoice(){try{return localStorage.getItem(METHOD_KEY+'@'+boxTag())||localStorage.getItem(METHOD_KEY)||''}catch(e){return ''}}
function setMethodChoice(v){try{localStorage.setItem(METHOD_KEY+'@'+boxTag(),v);localStorage.setItem(METHOD_KEY,v)}catch(e){}}
function workflowRowKey(row,index){return row.rowKey??('w'+index)}
function cmdObjForKey(i,key){
  if(/^w/.test(key))return (i.alternatives||[]).find((row,index)=>workflowRowKey(row,index)===key);
  if(/^\d+$/.test(key))return (i.commands||[])[+key];
  return null;
}
const routeOS=r=>/^WIN/i.test(r)?'WIN':/^LINUX/i.test(r)?'LINUX':'';
/* Lays out a route-and-section command list: an access-method picker that
   folds the routes you did not pick, section headings shown once, primaries
   numbered 1..N with no gaps, and fallbacks folded under their primary. All
   driven by per-command fields (section, route, fallback, useWhen), so any
   card can use it. */
/* 2026-12-11 (v9): the RUN ON KALI badge marks the Kali lines on a card that
   mixes Kali and on-box lines. Once the route and shell pickers have hidden
   lines, the VISIBLE set decides: when every line left is a Kali line (the
   "Not sure" checks on the state card, a Kali-side route), the badges come
   off - a badge on every line says nothing. */
function fixKaliBadges(list){
  const vis=[...list.querySelectorAll('.cmd-block')].filter(b=>!b.classList.contains('access-hide')&&!b.closest('.access-hide')&&!b.classList.contains('cmd-step'));
  const k=vis.filter(b=>b.classList.contains('cmd-kali'));
  if(k.length&&k.length===vis.length)
    for(const b of k){b.classList.remove('cmd-kali');const g=b.querySelector('.kali-badge');if(g)g.remove()}
}
function armWorkflowLayout(list,i,w){
  const cardCommands=(i.commands||[]).concat(i.alternatives||[]);
  const meta=[...list.querySelectorAll('.cmd-block')].map(b=>{
    const o=cmdObjForKey(i,b.dataset.key)||{};
    /* 2026-12-11 (v9): route may be a list - one line on several routes, e.g. a
       cmd-syntax line that is right for both a reverse shell and an RDP session. */
    const routes=Array.isArray(o.route)?o.route.filter(Boolean):(o.route?[o.route]:[]);
    return {b,route:routes[0]||'',routes,section:o.section||'',fallback:!!o.fallback,useWhen:o.useWhen||'',shell:o.shell||'',
      cmd:o.cmd||'',client:o.client||'',method:o.method||'',pivotOnly:!!o.pivotOnly,directOnly:!!o.directOnly,
      preferOn:Array.isArray(o.preferOn)?o.preferOn:[],preferCred:o.preferCred||'',accessNote:o.accessNote||null,warn:''};
  });
  const bars=[];
  let displayedRoute='';
  const sectioned=meta.some(m=>m.section);
  const os=(w&&w.os)||'unknown';
  // ---- access-method picker ----
  /* 2026-12-10 (v9): a router card ("Which state am I in?") can carry routes
     with no commands at all - i.routeLinks {route:[[cardId,label],...]} - so
     picking "Local admin" shows a link to the card that does that work
     instead of a copy of its commands. Those routes join the picker after
     the routes that do have lines. */
  const rLinks=(i.routeLinks&&typeof i.routeLinks==='object')?i.routeLinks:{};
  const linkBlocks=Object.entries(rLinks).map(([route,links])=>{
    const d=el('div',null,'route-links');d.dataset.route=route;
    d.append(el('span',route+' →','rl-lab'));
    for(const [id,lab] of links){const b=el('button',lab,'pb-btn rl-btn');b.type='button';
      b.onclick=e=>{e.stopPropagation();jumpToCard(id)};d.append(b)}
    return d;
  });
  if(linkBlocks.length){const anchor=list.querySelector(':scope > .cmd-ghost-btn');for(const d of linkBlocks)anchor?anchor.before(d):list.append(d)}
  const routed=meta.filter(m=>m.routes.length);
  const localOnly=!!i.pickerLocalOnly;
  let allRoutes=[...new Set(routed.flatMap(m=>m.routes).concat(Object.keys(rLinks)))];
  // i.routeOrder fixes the chip order where first appearance would not
  if(Array.isArray(i.routeOrder))allRoutes=[...i.routeOrder.filter(r=>allRoutes.includes(r)),...allRoutes.filter(r=>!i.routeOrder.includes(r))];
  if(allRoutes.length>=2&&(routed.length+linkBlocks.length)>=2){
    const methods=allRoutes;
    const shown=methods.filter(m=>{const mos=routeOS(m);return !((os==='windows'&&mos==='LINUX')||(os==='linux'&&mos==='WIN'))});
    /* pickerFromCred: the default comes from the Active cred, and a manual
       pick is kept per credential, so the next credential starts fresh. */
    const trail=!localOnly&&i.pickerFromCred?credTrailRoute():null;
    const scopeCred=i.pickerFromCredScope?activeCred():null;
    const scope=scopeCred?lootScope(scopeCred):'';
    const scopeRoute=scope==='domain'?'Domain account':scope==='local'?'Local account':'';
    const pickId=trail?i.id+'~'+((activeCred()||{}).user||'')
      :scopeCred?i.id+'~'+(scopeCred.user||'')+'~'+scope:i.id;
    let chosen=accessChoice(pickId),fromBox=false;
    if(chosen&&chosen!=='*'&&!shown.includes(chosen))chosen='';
    if(!chosen&&localOnly){chosen=shown.includes(scopeRoute)?scopeRoute:(shown.includes(i.pickerDefault)?i.pickerDefault:'')}
    else if(!chosen&&trail){chosen=shown.includes(trail.route)?trail.route:'';fromBox=!!chosen}
    else if(!chosen){chosen=boxRoute(shown);fromBox=!!chosen}
    if(chosen==='*')chosen='';
    displayedRoute=chosen||'Show all';
    const bar=el('div',null,'access-bar');
    bar.append(el('span',i.pickerLabel||'I reach the box by','access-lab'));
    const mk=(label,val)=>{const on=val==='*'?chosen==='':val===chosen;
      const chip=el('button',label,'access-chip'+(on?' on':'')+(on&&fromBox?' from-box':''));chip.type='button';
      chip.setAttribute('aria-pressed',String(on));
      if(on&&fromBox)chip.title=trail?'Picked from the Active cred':'Defaults to the last route you picked on this box';
      chip.onclick=e=>{e.stopPropagation();const nv=on?'*':val;setAccessChoice(pickId,nv);if(nv&&nv!=='*'&&!trail&&!localOnly)setLastRoute(nv);renderChecklist()};return chip};
    bar.append(mk(i.pickerAll||'all routes','*'));
    for(const m of shown)bar.append(mk(m,m));
    if(trail){const why=el('p',trail.why,'access-why');bar.prepend(why)}
    if(i.pickerNote)bar.append(el('p',i.pickerNote,'access-help'));
    for(const mt of meta){
      if(!mt.routes.length)continue;const mos=routeOS(mt.route);
      const osHide=(os==='windows'&&mos==='LINUX')||(os==='linux'&&mos==='WIN');
      const mHide=chosen&&!mt.routes.includes(chosen);
      if(osHide||mHide)mt.b.classList.add('access-hide');
    }
    for(const d of linkBlocks)if(chosen&&d.dataset.route!==chosen)d.classList.add('access-hide');
    bars.push(bar);
  }
  /* Shell picker: the same on-box command in cmd and PowerShell syntax (cmd
     chains with &, PowerShell rejects & and uses ;). A card lists its shells in
     i.shells and tags each variant with shell:'<id>'. The choice is global -
     pick PowerShell once in evil-winrm and every card follows. */
  const shellOpts=Array.isArray(i.shells)&&i.shells.length?i.shells:null;
  let displayedShell='';
  if(shellOpts&&meta.some(m=>m.shell)){
    let cur=shellChoice();if(!shellOpts.some(o=>o.id===cur))cur=shellOpts[0].id;
    displayedShell=shellOpts.find(o=>o.id===cur).label.split(' · ')[0];
    const sb=el('div',null,'access-bar shell-bar');
    sb.append(el('span','My shell is','access-lab'));
    for(const o of shellOpts){
      const chip=el('button',o.label.split(' · ')[0],'access-chip'+(o.id===cur?' on':''));chip.type='button';
      chip.setAttribute('aria-pressed',String(o.id===cur));
      chip.onclick=e=>{e.stopPropagation();setShellChoice(o.id);renderChecklist()};
      sb.append(chip);
    }
    for(const m of meta)if(m.shell&&m.shell!==cur)m.b.classList.add('access-hide');
    bars.push(sb);
  }
  /* Method picker: a second axis for a section that reaches one goal two ways
     (AV-safe hives/minidump vs mimikatz). i.methods lists [{id,label}]; each
     line tags method:'<id>'. Shown only when a method-tagged line is still
     visible after the route/shell pickers have folded the rest, so it never
     appears on a route that has no method choice (e.g. remote secretsdump). */
  const methodOpts=Array.isArray(i.methods)&&i.methods.length?i.methods:null;
  if(methodOpts&&meta.some(m=>m.method&&!m.b.classList.contains('access-hide'))){
    let cur=methodChoice();if(!methodOpts.some(o=>o.id===cur))cur=methodOpts[0].id;
    const mb=el('div',null,'access-bar method-bar');
    mb.append(el('span',i.methodLabel||'Method','access-lab'));
    for(const o of methodOpts){
      const chip=el('button',o.label,'access-chip'+(o.id===cur?' on':''));chip.type='button';
      chip.setAttribute('aria-pressed',String(o.id===cur));
      chip.onclick=e=>{e.stopPropagation();setMethodChoice(o.id);renderChecklist()};
      mb.append(chip);
    }
    for(const m of meta)if(m.method&&m.method!==cur)m.b.classList.add('access-hide');
    bars.push(mb);
  }
  if(bars.length||meta.some(m=>m.preferOn.length)){
    if(!displayedShell&&os==='windows'&&!localOnly){
      displayedShell=({ps:'PowerShell',cmd:'cmd'})[shellChoice()]||'Not selected';
    }
    if(localOnly)list.prepend(...bars);
    else list.prepend(routeContext(displayedShell,displayedRoute),...bars);
  }
  const pivotReference=i.id==='v3-pivot-0'||i.id==='v4-tool-ligolo'||i.id==='v3-ref-3d';
  const hasPivot=!pivotReference&&cardCommands.some(m=>m.client==='ligolo'||m.callback||pivotTargetPorts([m]).length);
  if(hasPivot){
    const on=pivotEnabled(w);
    for(const m of meta)if((m.pivotOnly&&!on)||(m.directOnly&&on))m.b.classList.add('access-hide');
    if(!on)for(const m of meta)if(m.client==='ligolo')m.b.classList.add('access-hide');
    const bar=el('div',null,'access-bar pivot-bar');
    bar.append(el('span','Target behind a pivot?','access-lab'));
    const chip=el('button','Ligolo pivot','access-chip'+(on?' on':''));chip.type='button';
    chip.setAttribute('aria-pressed',String(on));
    chip.onclick=e=>{e.stopPropagation();setPivotEnabled(w,!on);renderChecklist()};
    bar.append(chip);
    if(on){
      bar.append(el('span','Run listener_add in the Ligolo proxy on the pivot agent. Keep the Kali server listening. If the pivot port is busy, change the URL and listener port together.','access-help'));
      const label=el('label','Pivot IP','pivot-ip-label');
      const input=el('input');input.type='text';input.value=w.callbackIp||'';
      input.placeholder='Internal IP on target network';
      input.setAttribute('aria-label','Pivot IP for '+i.title);
      input.onchange=()=>{w.callbackIp=input.value.trim();save();renderChecklist()};
      label.append(input);bar.append(label);
      if(!(w.callbackIp||'').trim())bar.append(el('span','Enter the pivot host’s IP before copying target commands.','lin-shell-warn'));
      const visible=meta.filter(m=>!m.b.classList.contains('access-hide'));
      const explicit=new Set(visible.filter(m=>m.client==='ligolo').map(m=>m.cmd.match(/--addr\s+\S+:(\d+)/)?.[1]).filter(Boolean));
      for(const port of pivotTargetPorts(visible.filter(m=>m.client!=='ligolo'))){
        if(explicit.has(port))continue;
        const line=`listener_add --addr 0.0.0.0:${port} --to 127.0.0.1:${port} --tcp`;
        const row=el('div',null,'pivot-port-command');
        row.append(el('span',`LIGOLO PROXY · TCP ${port}`,'ligolo-badge'),el('code',line,'cmd-code'));
        const copy=el('button','Copy','copy-btn');copy.type='button';copy.onclick=()=>copyText(line,copy);row.append(copy);
        bar.append(row);
      }
      if(visible.some(m=>/\\+ATTACKER_IP\b/i.test(m.cmd||'')))bar.append(el('span','UNC/SMB needs port 445 on the pivot. MS01 already serves SMB there, so these UNC commands keep Kali’s IP and cannot use this Ligolo listener. Use an HTTP transfer when available, or a different pivot with free port 445.','access-help'));
      if(pivotTargetPorts(visible).includes('22'))bar.append(el('span','SSH uses port 22 by default. If the pivot already serves SSH there, choose a free port and set the SSH -p option to match.','access-help'));
    }
    list.prepend(bar);
  }
  if(!sectioned)return;
  /* Access-preferred lines: on a box whose Access is listed in a fallback's
     preferOn, that fallback becomes the primary and the usual primary drops
     into the fold, carrying its accessNote ("often denied over WinRM"). */
  const acc=routeCategory(boxLastRoute());
  if(acc){
    const v0=meta.filter(m=>!m.b.classList.contains('access-hide'));
    for(let x=0;x<v0.length;x++){
      if(v0[x].fallback)continue;
      let y=x+1;while(y<v0.length&&v0[y].fallback)y++;
      const grp=v0.slice(x,y),pref=grp.filter(m=>m.fallback&&m.preferOn.includes(acc));
      if(pref.length){
        const prim=grp[0];
        for(const p of pref){prim.b.before(p.b);p.fallback=false;p.useWhen=''}
        prim.fallback=true;prim.warn=(prim.accessNote&&prim.accessNote[acc])||'';if(prim.warn)prim.useWhen='';
      }
      x=y-1;
    }
    meta.sort((a,b)=>(a.b.compareDocumentPosition(b.b)&Node.DOCUMENT_POSITION_FOLLOWING)?-1:1);
  }
  /* 2026-12-11 (v9): credential-preferred lines. A fallback tagged
     preferCred:'hash' becomes the primary while the Active cred is an NT hash
     (net rpc cannot take a hash; nxc ldap can), and the password-only line
     folds under it. preferCred:'password' is the reverse. */
  const ck=activeCredKind();
  if(ck){
    const v1=meta.filter(m=>!m.b.classList.contains('access-hide'));
    for(let x=0;x<v1.length;x++){
      if(v1[x].fallback)continue;
      let y=x+1;while(y<v1.length&&v1[y].fallback)y++;
      const grp=v1.slice(x,y),pref=grp.filter(m=>m.fallback&&m.preferCred===ck);
      if(pref.length){
        const prim=grp[0];
        for(const p of pref){prim.b.before(p.b);p.fallback=false;p.useWhen=''}
        prim.fallback=true;if(!prim.useWhen)prim.useWhen=ck==='hash'?'you hold a password, not a hash':'you hold a hash';
      }
      x=y-1;
    }
    meta.sort((a,b)=>(a.b.compareDocumentPosition(b.b)&Node.DOCUMENT_POSITION_FOLLOWING)?-1:1);
  }
  const vis=meta.filter(m=>!m.b.classList.contains('access-hide'));
  // ---- section headings + numbering of primaries ----
  let num=0,lastSection=null;
  for(const m of vis){
    if(m.fallback)continue;
    if(m.section&&m.section!==lastSection){lastSection=m.section;m.b.before(el('div',m.section,'wf-section'))}
    num++;
    m.b.prepend(el('span',String(num),'step-no'));
  }
  // ---- fold fallbacks under their preceding primary ----
  for(let x=0;x<vis.length;x++){
    if(!vis[x].fallback)continue;
    let p=x-1;while(p>=0&&vis[p].fallback)p--;
    const run=[];let y=x;while(y<vis.length&&vis[y].fallback){run.push(vis[y]);y++;}
    if(p>=0){
      const det=el('details',null,'fallback-wrap');
      const sum=document.createElement('summary');sum.className='fallback-sum';
      sum.textContent='\u25B8 If that fails ('+run.length+')';
      det.ontoggle=()=>{sum.textContent=(det.open?'\u25BE':'\u25B8')+' If that fails ('+run.length+')'};
      det.append(sum);
      for(const f of run){
        f.b.classList.add('fallback-cmd');
        if(f.useWhen){const uw=el('div',null,'fallback-when');uw.append(el('span','FALLBACK','fallback-badge'),document.createTextNode(' Use when: '+f.useWhen));f.b.prepend(uw)}
        if(f.warn){const uw=el('div',null,'fallback-when access-warn');uw.append(el('span',acc==='winrm'?'WINRM':acc.toUpperCase(),'fallback-badge'),document.createTextNode(' '+f.warn));f.b.prepend(uw)}
        det.append(f.b);
      }
      vis[p].b.after(det);
    }
    x=y-1;
  }
}
function armTabDrop(btn,ph,key,member){
  btn.ondragover=ev=>{
    if(dragTab){tabDropOver(ev,btn,key,[ph],member);return}
    if(!dragId)return;ev.preventDefault();ev.dataTransfer.dropEffect='move';btn.classList.add('drop-target')};
  btn.ondragleave=()=>btn.classList.remove('drop-target','drop-before','drop-after');
  btn.ondrop=ev=>{
    if(dragTab){tabDrop(ev,btn,key,[ph]);return}
    if(!dragId)return;ev.preventDefault();btn.classList.remove('drop-target');
    const id=dragId;dragId=null;if(ph!==phase)moveCardToPhase(id,ph)};
}

/* 2026-12-12: a long tab split into named runs of cards (6 Spray & Paths:
   use the creds you have / get new creds / escalate via permissions). A card
   carries tabSection; a divider goes in wherever the section changes from
   the card before it, so a hidden card never loses its heading and a card
   the user drags elsewhere takes its section with it. tabSectionNote on any
   card of the run shows under the divider; its tab numbers follow the
   user's tab order (renumberText). */
function renderTabSections(checks,shown){
  let prev=null;
  for(const card of [...checks.querySelectorAll(':scope > .task-card')]){
    const it=shown.find(i=>i.id===card.dataset.id);
    const sec=it&&it.tabSection||null;
    if(sec&&sec!==prev){
      const run=[];let nx=card;
      while(nx){const j=shown.find(i=>i.id===nx.dataset.id);if(!j||j.tabSection!==sec)break;run.push(j);nx=nx.nextElementSibling;while(nx&&!nx.classList.contains('task-card'))nx=nx.nextElementSibling}
      const note=(run.find(j=>j.tabSectionNote)||{}).tabSectionNote;
      const d=el('div',null,'tab-section');
      d.append(el('div',sec,'tab-section-head'));
      if(note)d.append(el('div',renumberText(note),'tab-section-note'));
      card.before(d);
    }
    prev=sec;
  }
}
let openCardsBeforeSearch = null;
function renderChecklist(){
  indexTaskNumbers();
  const checks=$('checks');if(!checks)return;
  renderServiceNav();
  const w=current(),q=($('search')?.value||'').toLowerCase(),filter=$('filter')?.value||'all';

  // Once a scan is recorded, tasks for services that are not open fold away.
  const openPorts=new Set((w.ports||[]).filter(p=>p.open).map(p=>String(p.port)));
  const scanned=openPorts.size>0;
  const webOK=webConfirmed(w);
  const portApplies=i=>{
    if(osExcludes(w,i.phase)||roleExcludes(w,i))return false;
    if(!scanned)return true;
    // Web guides need a web application, not a port in the web range.
    if(i.phase==='Standalone: Web Attacks')return webOK;
    const req=requiredPorts(i);
    return !req||req.some(p=>openPorts.has(p));
  };

  let shown=data.filter(i=>q||phase==='All'||i.phase===phase)
                  .flatMap(i=>instancesOf(i,w))
                  .filter(i=>{
    const c=chk(w,i.id);
    if(filter==='flagged'){if(!c.flagged)return false}
    else if(filter!=='all'&&c.status!==filter)return false;
    const searchable=cardSearchText([i.title,i.phase,i.objective,i.description,i.note,i.expected,
      i.interpretation,i.manual,i.install,i.commands,i.alternatives,i.attack,
      i.decision,i.prerequisites]).toLowerCase();
    return searchable.includes(q);
  });

  /* Cards for ports this box does not run sink to the bottom instead of sitting
     between the ones you are working. The curriculum order IS the order to work
     them, and a run of folded-away guides in the middle of it hides that: you
     end up scrolling past SMB and RPC looking for the service you actually saw
     in the scan. Stable, so the workflow order survives inside each half. */
  /* The two service tabs are the exception: they go strictly by port number,
     so a service is found by the number you saw in the scan. Cards that do not
     apply already fold away, so they cost a line, not a scroll. Cards with no
     port (the intro, nxc_plus, unknown ports) stay at the top in their order. */
  if(q){
    if(openCardsBeforeSearch===null){
      openCardsBeforeSearch=new Set(Array.from(checks.querySelectorAll('.task-card:not(.collapsed)'),card=>card.dataset.id));
    }
    const openMatches=shown.filter(card=>openCardsBeforeSearch.has(card.id));
    if(openMatches.length)shown=openMatches;
  }else{
    openCardsBeforeSearch=null;
  }
  const rank=new Map(shown.map((i,n)=>[i.id,n]));
  if(isServicePhase(phase)){
    /* Strictly by port, with nothing lifted: a service is found at the number
       you read off the scan, every time, whether or not this box runs it. The
       cards that do not apply are already folded to a single line, so they
       cost a line each rather than a scroll - and test_service_port_order
       asserts the no-lifting rule, because lifting is the tempting change
       that quietly breaks finding a port by its number. */
    shown.sort((a,b)=>firstPort(a)-firstPort(b)||rank.get(a.id)-rank.get(b.id));
  }else if(scanned){
    shown.sort((a,b)=>(portApplies(a)?0:1)-(portApplies(b)?0:1)
      ||rank.get(a.id)-rank.get(b.id));
  }

  /* A card for a port this box does not run is hidden, not folded. Folding
     still left a row per service - on a six-port box that was twenty-odd
     "port 21 not open" headers in among the three cards being worked, which
     is the scrolling the port filter exists to remove. The count at the foot
     puts them back, the same switch as the tabs, so nothing is unreachable. */
  shown=applyUserOrder(shown,phase);
  const naCards=showAllTabs||q?[]:shown.filter(i=>!portApplies(i));
  if(naCards.length)shown=shown.filter(i=>portApplies(i));

  renderPhaseBanner(checks,w);
  renderLinShellBar(checks);
  checks.replaceChildren(...shown.map(i=>{
    const c=chk(w,i.id);
    const group=classifyPhase(i.phase);
    const portMiss=!portApplies(i)&&c.status==='todo';
    /* A card for a port that is open on this box starts expanded: you ticked
       the port, so this is work you are about to do and its commands should
       be on screen. Portless cards and cards whose port is not open start
       collapsed as before. A remembered toggle wins over both. */
    const req=requiredPorts(i);
    const portHit=scanned&&!!req&&req.some(p=>openPorts.has(p))&&!osExcludes(w,i.phase);
    const collapsed=collapseOverride.has(i.id)
      ? collapseOverride.get(i.id)
      : (portHit?false:(isCollapsed(i.id,c.status)||portMiss));
    const card=el('article',null,'task-card '+c.status+(c.flagged?' flagged':'')
      +(collapsed?' collapsed':'')+(portMiss?' port-na':''));
    card.dataset.group=group;
    card.dataset.id=i.id;

    /* ── Header: status pill + jump menu · centred number + title · actions ── */
    const head=el('header',null,'task-head');

    const lead=el('div',null,'task-head-lead');
    lead.append(el('span',STATUS_LABELS[c.status],'status-pill '+c.status));

    // Jump straight to any other task in the current view. Options are filled
    // on first interaction — building them for every card up front is wasteful.
    const jump=el('select',null,'jump-select');
    jump.title='Jump to another task';
    jump.setAttribute('aria-label','Jump to task');
    const here=el('option','Task '+taskNo(i));
    here.value=i.id;
    jump.append(here);
    let filled=false;
    const fillJump=()=>{
      if(filled)return;
      filled=true;
      jump.replaceChildren(...shown.map(it=>{
        const o=el('option','Task '+taskNo(it)+' — '+it.title);
        o.value=it.id;
        return o;
      }));
      jump.value=i.id;
    };
    jump.addEventListener('mousedown',fillJump);
    jump.addEventListener('focus',fillJump);
    jump.addEventListener('keydown',fillJump);
    jump.onchange=()=>{
      const dest=document.querySelector('.task-card[data-id="'+CSS.escape(jump.value)+'"]');
      jump.value=i.id;
      if(!dest)return;
      dest.scrollIntoView({behavior:'smooth',block:'start'});
      dest.classList.add('jump-flash');
      setTimeout(()=>dest.classList.remove('jump-flash'),1300);
    };
    lead.append(jump);
    head.append(lead);

    const actions=el('div',null,'task-head-actions');
    const flag=el('button',null,'flag-btn'+(c.flagged?' on':''));
    flag.textContent=c.flagged?'★':'☆';
    flag.title=c.flagged?'Unflag (remove from Workbook)':'Flag for Workbook';
    flag.setAttribute('aria-pressed',c.flagged?'true':'false');
    flag.setAttribute('aria-label',(c.flagged?'Unflag ':'Flag ')+i.title);
    flag.onclick=()=>toggleFlag(i.id);
    const collapseBtn=el('button',null,'collapse-btn');
    collapseBtn.append(el('span','⌄','chev'));
    collapseBtn.title=collapsed?'Expand task':'Collapse task';
    collapseBtn.setAttribute('aria-expanded',collapsed?'false':'true');
    collapseBtn.setAttribute('aria-label',(collapsed?'Expand ':'Collapse ')+i.title);
    const toggleCard=()=>{
      const next=!card.classList.contains('collapsed');
      rememberCollapse(i.id,next);
      card.classList.toggle('collapsed',next);
      collapseBtn.title=next?'Expand task':'Collapse task';
      collapseBtn.setAttribute('aria-expanded',next?'false':'true');
      collapseBtn.setAttribute('aria-label',(next?'Expand ':'Collapse ')+i.title);
    };
    collapseBtn.onclick=toggleCard;
    const handle=el('button','\u2807','drag-handle');
    handle.title='Drag to reorder, or drop on another tab to move this card there';
    handle.setAttribute('aria-label','Drag '+i.title);
    const editBtn=el('button','\u270E','edit-btn'+(cardEdited(i)?' on':''));
    editBtn.title=cardEdited(i)?'Edit text (edited)':'Edit title and text';
    editBtn.setAttribute('aria-label','Edit '+i.title);
    const moveBtn=el('button','\u21C5','move-btn'+(cardMoved(i)?' on':''));
    moveBtn.title='Move this card: to any tab in any section, a new tab, or a position on this tab';
    moveBtn.setAttribute('aria-label','Move '+i.title);
    actions.append(handle,moveBtn,editBtn,flag,collapseBtn);
    head.append(actions);
    armDrag(card,handle,i.id);

    const num=el('div',null,'task-number');
    num.append(el('span','Task','tn-word'),el('span',''+taskNo(i),'tn-digits'));
    head.append(num);

    if(portMiss){
      const tag=el('span','port '+(requiredPorts(i)||[]).join('/')+' not open','port-na-tag');
      tag.title='No open port recorded for this service on this machine';
      head.append(tag);
    }
    const ttl=el('h3',null,'task-title');ttl.append(hlText(i.title,q));
    // With every card starting collapsed, the title is what you reach for.
    ttl.style.cursor='pointer';
    ttl.title='Click to '+(collapsed?'expand':'collapse');
    ttl.onclick=toggleCard;
    /* Which instance this is. Only shown when the card actually split, so a
       service running on one port reads exactly as it did before. */
    if(i.instPort)ttl.append(el('span',' · port '+i.instPort,'inst-port'));
    head.append(ttl);
    if(q&&collapsed)head.append(el('span','Search match','search-card-match'));
    if(cardMoved(i)){
      const mv=el('span','moved from '+shortLabel(i._orig.phase),'moved-tag');
      mv.title='Originally in '+i._orig.phase+'. Edit > "Return to original tab" puts it back.';
      head.append(mv);
    }

    const meta=el('div',null,'task-meta');
    meta.append(el('span',null,'tm-dot'));
    meta.append(el('span',GROUP_META[group]));
    const phaseLabel=shortLabel(i.phase);
    if(phaseLabel!==GROUP_META[group]){
      meta.append(el('span','·','tm-sep'),el('span',phaseLabel));
    }
    head.append(meta);

    card.append(head);

    /* ── Body: Objective · Execution · Evidence · Commands · References ── */
    const body=el('div',null,'task-body');
    /* Edit panel: title, description, objective. Hidden until the pencil is
       pressed; saves into state.edits, never into the curriculum file. */
    const ed=el('form',null,'card-edit');ed.hidden=true;
    const mk=(k,tag,label)=>{const f=el('label',null,'card-edit-field');f.append(el('span',label,'card-edit-label'));
      const inp=el(tag);inp.name=k;inp.value=i[k]||'';if(tag==='textarea')inp.rows=3;f.append(inp);ed.append(f);return inp};
    const eT=mk('title','input','Title'),eD=mk('description','textarea','Description'),eO=mk('objective','textarea','Objective');
    const eI=i._orig.install!==undefined||i.install?mk('install','textarea','Install note (the red "Not in stock Kali" line)'):null;
    /* Dragging across a tab you cannot see is guesswork. Two selects do the
       same moves by name: which tab, and which position in this tab. */
    const mv=el('div',null,'card-edit-move');
    const toTab=el('select',null,'move-select');toTab.title='Move this card to another tab';
    const ph0=el('option','Move to tab\u2026');ph0.value='';toTab.append(ph0);
    /* Every section, every tab in it, and "new tab in this section" - so a
       card can go anywhere in the set, including a tab that does not exist
       yet. Standalone phases shared into the AD Set list under both. */
    const phaseOrder=phaseOrderList();
    const secs={exam:[],standalone:[],ad:[],reference:[],custom:[]};
    for(const ph of phaseOrder)secs[classifyPhase(ph)].push(ph);
    for(const [g,list] of Object.entries(secs)){
      if(!list.length&&!GROUP_PREFIX[g])continue;
      const og=el('optgroup');og.label='\u2014 '+(GROUP_LABELS[g]||g)+' \u2014';toTab.append(og);
      for(const ph of list){
        const o=el('option',shortLabel(ph)+(ph===i.phase?' (here)':'')+(ph===i._orig.phase&&ph!==i.phase?' (original)':''));
        o.value=ph;if(ph===i.phase)o.disabled=true;og.append(o);
      }
      if(GROUP_PREFIX[g]){const o=el('option','\uFF0B New tab in '+(GROUP_LABELS[g]||g)+'\u2026');o.value='new:'+g;og.append(o)}
    }
    toTab.onchange=()=>{
      const v=toTab.value;if(!v)return;
      if(v.startsWith('new:')){
        const g=v.slice(4);
        const name=prompt('Name for the new tab in '+(GROUP_LABELS[g]||g)+':');
        const ph=newPhaseIn(g,name);
        toTab.value='';
        if(ph)moveCardToPhase(i.id,ph);
        return;
      }
      moveCardToPhase(i.id,v);
    };
    const toPos=el('select',null,'move-select');toPos.title='Move this card to a position in this tab';
    const pp0=el('option','Position in tab\u2026');pp0.value='';toPos.append(pp0);
    const visIds=shown.map(x=>baseId(x.id)).filter((x,n,a)=>a.indexOf(x)===n);
    const myPos=visIds.indexOf(baseId(i.id));
    lazyOptions(toPos,()=>{const byId=new Map(data.map(x=>[x.id,x]));
      visIds.forEach((vid,n)=>{const it=byId.get(vid);
        const o=el('option',(n+1)+'. '+(it?it.title.slice(0,48):vid)+(n===myPos?' (here)':''));o.value=String(n);if(n===myPos)o.disabled=true;toPos.append(o)})});
    toPos.onchange=()=>{const n=parseInt(toPos.value,10);if(isNaN(n))return;
      const ids=visIds.filter(x=>x!==baseId(i.id));ids.splice(n,0,baseId(i.id));setCardOrder(phase,ids)};
    mv.append(toTab,toPos);
    ed.append(mv);
    const row=el('div',null,'card-edit-actions');
    const saveB=el('button','Save','cmd-ghost-btn');saveB.type='submit';
    const resetB=el('button','Reset text','cmd-ghost-btn');resetB.type='button';
    resetB.onclick=()=>setCardEdits(i.id,{title:'',description:'',objective:'',install:''});
    const upB=el('button','\u25B2 Up','cmd-ghost-btn');upB.type='button';upB.onclick=()=>moveCardInTab(i.id,-1);
    const dnB=el('button','\u25BC Down','cmd-ghost-btn');dnB.type='button';dnB.onclick=()=>moveCardInTab(i.id,1);
    const cancelB=el('button','Cancel','cmd-ghost-btn');cancelB.type='button';cancelB.onclick=()=>{ed.hidden=true};
    row.append(saveB,resetB,upB,dnB);
    if(cardMoved(i)){const back=el('button','Return to original tab','cmd-ghost-btn');back.type='button';
      back.onclick=()=>moveCardToPhase(i.id,i._orig.phase);row.append(back)}
    row.append(cancelB);
    ed.append(row);
    ed.onsubmit=ev=>{ev.preventDefault();setCardEdits(i.id,{title:eT.value,description:eD.value,objective:eO.value,install:eI?eI.value:''})};
    editBtn.onclick=()=>{ed.hidden=!ed.hidden;if(!ed.hidden){card.classList.remove('collapsed');rememberCollapse(i.id,false);eT.focus()}};
    moveBtn.onclick=()=>{ed.hidden=false;card.classList.remove('collapsed');rememberCollapse(i.id,false);toTab.focus();mv.scrollIntoView({block:'nearest'})};
    body.append(ed);
    const SEC_KEY='oscp-atlas-sec-open';
    let secState={};
    try{secState=JSON.parse(localStorage.getItem(SEC_KEY)||'{}')}catch(e){}
    const section=(label,...nodes)=>{
      const d=document.createElement('details');
      // Per-label class so exam mode can fold specific sections away in CSS.
      d.className='task-sec sec-'+label.toLowerCase().replace(/[^a-z0-9]+/g,'-');
      // open/closed is remembered per MODE, so folding something away for the
      // exam does not also fold it away when you are revising
      const sk='x|'+i.id+'-'+label;
      /* Every section starts folded. An opened card is then a list of its
         parts - objective, commands, expected, evidence, decision - and you
         open the one you need. What you open is remembered per card and per
         mode, so a section you use on a card stays open on that card. */
      // leadsOpen: on a lookup card the table is the card, so it starts open
      const dflt=label===(i.leadsTitle||'If you see this, do this next')&&!!i.leadsOpen;
      if(secState[sk]!==undefined?secState[sk]:dflt)d.open=true;
      const sum=document.createElement('summary');
      sum.className='sec-label';sum.textContent=label;
      d.append(sum,...nodes);
      d.ontoggle=()=>{secState[sk]=d.open;try{localStorage.setItem(SEC_KEY,JSON.stringify(secState))}catch(e){}};
      body.append(d);
      return d;
    };

    /* ── V4 decision card ──────────────────────────────────────────────────
       Every field is optional. A v3 task that carries none of them renders
       exactly as before, so the other 240-odd tasks are untouched. */
    const isV4=!!(i.objective||i.prereqs||i.expected||i.interpretation||i.decision
                 ||i.alternatives||i.conditional||i.step||i.kind||i.scope);
    if(isV4){
      card.classList.add('v4-card');
      const badges=el('div',null,'card-badges');
      if(i.step)badges.append(el('span','Phase '+i.step,'badge badge-step'));
      /* The tab is listed in port order so you can find a service by the
         number you saw in the scan. This is the order to WORK them in, which
         is a different question and is kept as its own field. */
      if(i.priority)badges.append(el('span','Card order '+i.priority,'badge badge-prio'));
      if(i.env)badges.append(el('span',ENV_LABELS[i.env]||i.env,'badge badge-env env-'+i.env));
      /* The Required/Conditional badge was on every card in exam mode and so
         said nothing. Port gating already folds away what does not apply, and
         a card still on screen is by definition one to consider. Only a real
         conditional - one that says something the port list does not - is
         worth the line. */
      if(i.conditional)badges.append(el('span','Conditional','badge badge-req cond'));
      if(i.scope==='domain')badges.append(el('span','Domain-wide','badge badge-scope'));
      if(i.kind==='reference')badges.append(el('span','Reference','badge badge-ref'));
      if(i.conditional)badges.append(el('span','Conditional — only if','badge badge-cond'));
      if(i.install)badges.append(el('span','Needs install','badge badge-install'));
      if(i.mine)badges.append(el('span','My tool','badge badge-custom'));   // `custom` is taken: it marks My Methodology cards
      if(badges.childNodes.length)body.append(badges);
      /* Domain takeover tell - the line that says whether this box or this
         credential is the way to the DC. Both modes: it is the decision. */
      const tell=i.phase!=='AD Set: 5 Find next host'&&!i.evidenceOnly&&tellApplies(i,w)?takeoverTell(w):null;
      if(tell){
        const t=el('div',null,'dc-tell dc-tell-'+tell.kind);
        t.append(el('strong',tell.lead+' '),document.createTextNode(tell.text));
        if(tell.act){const b=el('button',tell.btn,'find-task-link dc-tell-btn');b.onclick=tell.act;t.append(' ',b)}
        body.append(t);
      }
    }

    if(i.id==='v4-ad-02-dc'){
      const check=chk(w,i.id), prior=check.dcBriefing, observation=check.domainObservation;
      const dc=state.workspaces.find(m=>m.id===prior?.workspaceId)||state.workspaces.find(m=>m.role==='dc');
      const domainForm=el('form',null,'loot-form');
      const dcForm=el('form',null,'loot-form');
      function recordField(form,label,initial,placeholder=''){
        const field=el('label',label), input=el('input');
        input.required=true;
        input.value=initial||'';
        input.placeholder=placeholder;
        field.append(input);form.append(field);
        return input;
      }
      const domain=recordField(domainForm,'Reported domain',observation?.domain||w.domain||prior?.domain||dc?.domain);
      const domainSource=recordField(domainForm,'Domain source',observation?.source,'e.g. MS01 WinRM banner');
      const saveDomain=el('button','Save domain');
      saveDomain.type='submit';
      domainForm.append(saveDomain);

      const dcDetails=el('details',null,'credential-observation');
      const currentAddress=dc?(dc.target||'').trim():prior?.address;
      const addressChanged=!!(dc&&prior&&currentAddress!==prior.address);
      const dcName=(dc&&lootBoxLabel(dc))||prior?.hostname;
      const dcSummary=el('summary',dcName?['Assigned DC',dcName,currentAddress||'No current address'].join(' · ')
        :'Record assigned DC details (optional)');
      const hostname=recordField(dcForm,'DC hostname',dcName);
      const address=recordField(dcForm,'Assigned DC address',currentAddress);
      const source=recordField(dcForm,'DC source',addressChanged?'':prior?.source,'e.g. lab briefing');
      const saveDC=el('button','Save DC details');
      saveDC.type='submit';
      dcForm.append(saveDC);
      dcDetails.append(dcSummary);
      if(addressChanged)dcDetails.append(el('p','Previous evidence: '+prior.address+' · '+prior.source,'muted'));
      const hostsHelp=el('div',null,'dc-hosts-help');
      hostsHelp.append(el('strong','Kali · /etc/hosts'),
        el('p','Open /etc/hosts and replace any old line for this DC or domain. Keep one mapping for the current address.','muted'));
      function hostsRow(value){
        const row=el('div',null,'cmd-row dc-hosts-row');
        const code=el('code',value,'cmd-code');
        const copy=el('button','Copy','copy-btn');copy.type='button';copy.onclick=()=>copyText(code.textContent,copy);
        row.append(code,copy);return {row,code};
      }
      const editHosts=hostsRow('sudoedit /etc/hosts');
      const hostsEntry=hostsRow('');
      hostsHelp.append(editHosts.row,hostsEntry.row);
      function showHostsMapping(reported,dcHost,dcAddress){
        const dom=String(reported||'').trim().toLowerCase();
        const host=String(dcHost||'').trim().toLowerCase();
        const validName=/^[a-z0-9][a-z0-9.-]*[a-z0-9]$/.test(host)&&/^[a-z0-9][a-z0-9.-]*[a-z0-9]$/.test(dom);
        hostsHelp.hidden=!validName||!validWorkbookIPv4(dcAddress);
        if(hostsHelp.hidden)return;
        const short=host.endsWith('.'+dom)?host.slice(0,-dom.length-1):host;
        const fqdn=short+'.'+dom;
        hostsEntry.code.textContent=[dcAddress,fqdn,short,dom].join(' ');
      }
      showHostsMapping(observation?.domain||w.domain||prior?.domain||dc?.domain,dcName,currentAddress);
      dcDetails.append(dcForm,hostsHelp);
      const feedback=el('p',observation?'Recorded domain: '+observation.domain+' · '+observation.source:'','dc-record-status');
      feedback.setAttribute('role','status');

      function saveRecord(record,line){
        const latest=chk(w,i.id), lines=(latest.note||'').split('\n');
        putChk(w,i.id,{...latest,...record,note:lines.includes(line)?latest.note:[latest.note,line].filter(Boolean).join('\n')});
        save();fields();
      }
      domainForm.onsubmit=e=>{
        e.preventDefault();
        const value=domain.value.trim().toLowerCase(), from=domainSource.value.trim();
        if(!value||!from){feedback.textContent='Enter the reported domain and its source.';return}
        w.domain=value;
        saveRecord({domainObservation:{domain:value,source:from}},'Domain: '+value+' · '+from);
        showHostsMapping(value,dcName,currentAddress);
      };
      dcForm.onsubmit=e=>{
        e.preventDefault();
        const v={hostname:hostname.value.trim(),address:address.value.trim(),source:source.value.trim(),
          domain:(observation?.domain||w.domain||prior?.domain||'').trim().toLowerCase()};
        if(!v.domain){feedback.textContent='Save the reported domain first.';domain.focus();return}
        if(!v.hostname||!v.source){feedback.textContent='Enter the assigned DC hostname and its source.';return}
        if(!validWorkbookIPv4(v.address)){feedback.textContent='Enter the assigned IPv4 address.';address.focus();return}
        const named=state.workspaces.filter(m=>lootBoxLabel(m).toLowerCase()===v.hostname.toLowerCase());
        const addressed=state.workspaces.filter(m=>m.target===v.address||m.ifaces?.some(f=>f.ip===v.address));
        const matches=[...new Set([...named,...addressed])];
        if(matches.length>1||(named[0]?.target&&!addressed.includes(named[0]))){
          feedback.textContent='The name and address conflict with existing workbook details. Check them in Workbook before saving.';return;
        }
        const target=matches[0]||fresh(v.hostname);
        if(!matches.length){target.attacker=w.attacker||'';state.workspaces.push(target)}
        if(!target.target){ensureMachineFields(target);target.ifaces.find(f=>f.primary).ip=v.address;target.target=v.address}
        target.role='dc';target.domain=v.domain;
        const line='Domain: '+v.domain+'. DC: '+v.hostname+' ('+v.address+'). DC source: '+v.source+'.';
        saveRecord({dcBriefing:{...v,workspaceId:target.id}},line);
        showHostsMapping(v.domain,v.hostname,v.address);
      };
      const bannerBox=el('details',null,'credential-observation');
      bannerBox.append(el('summary','Fill from a NetExec banner'));
      const bannerForm=el('form',null,'loot-form');
      const bannerLabel=el('label','Paste the banner line with (name:…) and (domain:…)');
      const banner=el('textarea');
      banner.rows=2;banner.required=true;
      bannerLabel.append(banner);
      const importBanner=el('button','Fill domain fields');
      importBanner.type='submit';
      bannerForm.append(bannerLabel,importBanner);
      bannerForm.onsubmit=e=>{
        e.preventDefault();
        const rows=banner.value.replace(/\x1b\[[0-?]*[ -/]*[@-~]/g,'').split(/\r?\n/);
        banner.value='';
        const matches=[];
        for(const row of rows){
          const service=row.match(/^\s*(\w+)\s+\S+\s+\d+\s+\S+\s+\[\*\]/);
          const host=row.match(/\(name:\s*([a-z0-9_.-]+)\s*\)/i);
          const reported=row.match(/\(domain:\s*([a-z0-9_.-]+)\s*\)/i);
          if(service&&host&&reported)matches.push({
            domain:reported[1].toLowerCase(), source:host[1]+' '+service[1].toUpperCase()+' banner'
          });
        }
        if(!matches.length||new Set(matches.map(m=>m.domain)).size>1){
          feedback.textContent=matches.length?'The pasted banners report different domains. Paste one banner to identify its source.'
            :'No domain banner found. Paste the [*] line with the name and domain fields.';
          return;
        }
        domain.value=matches[0].domain;
        domainSource.value=matches[0].source;
        feedback.textContent='Domain and source filled. Review them and select Save domain.';
        domain.focus();
      };
      bannerBox.append(bannerForm);
      body.append(bannerBox,domainForm,dcDetails,feedback);
    }
    let loginEvidenceForm=null;
    const loginCard=i.id==='v3-ad-0';
    const credentialRows=(i.commands||[]).some(row=>{
      const command=typeof row==='string'?row:row?.cmd||'';
      return cmdHasCreds(command)||/<(?:USER|PASS|HASH|NTHASH)>/i.test(command);
    });
    if(loginCard||i.phase.startsWith('AD Set:')||(credentialRows&&i.phase!=='Reference: Credential Trail')){
      const form=el('form',null,'loot-form credential-evidence-form');

      const context=el('select'),hint=el('p',null,'muted');
      const contextGroups=[
        ['Account identity', [
          ['Domain account','Domain account','Record the domain and account name. Record login outcomes against the host and service that reported them.'],
          ['Local account','Local account','Record the computer that owns the account alongside its username.'],
          ['Service account','Service account','Record the account name and where you observed it. Record permissions separately.'],
          ['Machine account','Computer account','Record the computer account name and its domain.'],
        ]],
        ['Hash or cached logon', [
          ['Domain account NT hash','Domain account NT hash','Record the domain account and the source host separately. Finding the hash leaves access unverified.'],
          ['Local account NT hash','Local account NT hash','Record the computer that owns the local account and where the hash was found. Finding the hash leaves access unverified.'],
          ['NT hash','NT hash · account scope unknown','Record the source. Leave account scope unverified until the evidence identifies it as local or domain.'],
          ['DCC2 cached logon','Cached domain logon · DCC2 / MSCache v2','Record this as a cached logon entry. Keep it separate from an NT hash or a confirmed login.'],
        ]],
        ['Sign-in configuration', [
          ['AutoLogon entry','AutoLogon entry','Record which host reported the entry. A configured username and a recovered password are separate observations.'],
        ]],
      ];
      const hints=new Map();
      const placeholder=el('option','Choose what you found');
      placeholder.value='';
      context.append(placeholder);
      for(const [label,choices] of contextGroups){
        const group=el('optgroup');
        group.label=label;
        for(const [value,name,description] of choices){
          const option=el('option',name);
          option.value=value;
          group.append(option);
          hints.set(value,description);
        }
        context.append(group);
      }
      hint.setAttribute('role','status');
      context.value=chk(w,i.id).evidenceContext||'';
      hint.textContent=hints.get(context.value)||'';
      context.onchange=()=>{
        hint.textContent=hints.get(context.value)||'';
        putChk(w,i.id,{...chk(w,i.id),evidenceContext:context.value});
        save();
      };

      const host=el('select'),service=el('select'),otherService=el('input'),result=el('select');
      state.workspaces.forEach((machine,index)=>{
        const option=el('option',[machine.name,machine.target].filter(Boolean).join(' · '));
        option.value=String(index);host.append(option);
      });
      host.value=String(state.active);
      const chooseService=el('option','Choose service or resource');
      chooseService.value='';service.append(chooseService);
      for(const [label,options] of [
        ['Login services',['SMB','WinRM','RDP','SSH','MSSQL','FTP']],
        ['Resources',['SMB share','SYSVOL','LDAP / directory','Web app','Database','Local file']],
      ]){
        const group=el('optgroup');group.label=label;
        for(const option of options)group.append(el('option',option));
        service.append(group);
      }
      const customService=el('option','Other — name it');
      customService.value='other';service.append(customService);
      service.required=true;
      otherService.placeholder='e.g. a named share or application';
      const otherField=el('label','Name the other service or resource');
      otherService.setAttribute('aria-label','Name the other service or resource');
      otherField.append(otherService);
      const chooseAccess=el('option','Choose what you proved');
      chooseAccess.value='';
      result.append(chooseAccess);
      for(const [label,options] of [
        ['Credential works',['Login accepted; access not checked','Can read a resource','Can write to a resource','Can open a shell','Can run commands as local admin','Can administer the service']],
        ['Not proved',['Access unverified','Login rejected','Account disabled','No response']],
      ]){
        const group=el('optgroup');
        group.label=label;
        for(const option of options)group.append(el('option',option));
        result.append(group);
      }
      result.required=true;
      result.onchange=()=>{service.required=result.value!=='Access unverified'};
      for(const [label,control] of [['What did you find?',context],['Observed host',host],['Service or resource',service],['What can this credential do?',result]]){
        const field=el('label',label);control.setAttribute('aria-label',label);field.append(control);form.append(field);
      }
      const record=el('button','Save result');record.type='submit';form.append(record);
      service.onchange=()=>{
        if(service.value==='other')form.insertBefore(otherField,record);
        else otherField.remove();
        otherService.required=service.value==='other';
      };
      const feedback=el('p');feedback.setAttribute('role','status');
      const last=chk(w,i.id).lastLoginObservation;
      if(last)feedback.textContent='Recorded on this card. '+last;
      form.onsubmit=e=>{
        e.preventDefault();
        const machine=state.workspaces[Number(host.value)];
        const observedService=(service.value==='other'?otherService.value:service.value).trim();
        if(!machine||!result.value||(!observedService&&service.required))return;
        const observation=[machine.name,machine.target,observedService,result.value,context.value].filter(Boolean).join(' · ');
        const check=chk(w,i.id), lines=(check.note||'').split('\n');
        putChk(w,i.id,{...check,lastLoginObservation:observation,
          note:lines.includes(observation)?check.note:[check.note,observation].filter(Boolean).join('\n')});
        save();renderChecklist();
      };
      if(loginCard){
        loginEvidenceForm=form;
        body.append(form,hint,feedback);
      }else{
        const panel=el('details',null,'credential-observation');
        panel.append(el('summary','Credential evidence'),form,hint,feedback);
        body.append(panel);
      }
    }
    /* A custom card's note is shown open, above the folded sections: the
       OSCP Flow path line is meant to be read at a glance, not unfolded. */
    if(i.note){const np=el('p',null,'flow-path');np.append(hlText(i.note,q));body.append(np)}
    /* A `flow` is drawn as a centred chain of steps joined by arrows. */
    if(i.flow){
      const fc=el('div',null,'flow-chain');
      if(i.flow.title)fc.append(el('div',i.flow.title,'flow-chain-title'));
      if(i.flow.sub)fc.append(el('div',i.flow.sub,'flow-chain-sub'));
      i.flow.steps.forEach((st,n)=>{
        if(n)fc.append(el('div','↓','flow-arrow'));
        const b=el('div',null,'flow-step');
        b.append(el('div',st.t,'flow-step-t'));
        if(st.s)b.append(el('div',st.s,'flow-step-s'));
        fc.append(b);
      });
      if(i.flow.memorise){
        const m=el('div',null,'flow-memo');
        m.append(el('div','Memorise','flow-memo-label'),el('div',i.flow.memorise,'flow-memo-text'));
        fc.append(m);
      }
      body.append(fc);
    }

    if(i.objective){
      const op=el('p',null,'sec-text sec-objective');op.append(hlText(i.objective,q));
      const nodes=[op];
      if(i.description){const dp=el('p',null,'sec-text sec-context');dp.append(hlText(i.description,q));nodes.push(dp)}
      section('Objective',...nodes);
    }else if(i.description){
      const dp=el('p',null,'sec-text');dp.append(hlText(i.description,q));section('Objective',dp);
    }

    if((i.commands||[]).concat(i.alternatives||[]).some(command=>command.callback||(!['v3-pivot-0','v4-tool-ligolo','v3-ref-3d'].includes(i.id)&&pivotTargetPorts([command]).length))){
      const setting=el('div',null,'callback-setting');
      const label=el('label','Callback IP','');
      const input=el('input');input.type='text';input.value=w.callbackIp||'';
      input.placeholder='Pivot IP on target network';
      input.setAttribute('aria-label','Callback IP for '+i.title);
      input.onchange=()=>{w.callbackIp=input.value.trim();save();renderAll()};
      label.append(input);
      setting.append(label,el('p','With Ligolo, enter the pivot host’s IP on the target network for downloads and callbacks. Leave empty for direct access to Kali.'));
      section('Callback route',setting);
    }

    if(i.conditional&&i.conditional.when){
      const cp=el('p',null,'sec-text cond-text');
      cp.append(el('strong','Skip unless: '),document.createTextNode(i.conditional.when));
      section('When this applies',cp);
    }

    /* Prerequisites, with live indicators driven by the real lab state —
       a tick means the app can already fill this in, not just a reminder. */
    if(Array.isArray(i.prereqs)&&i.prereqs.length){
      const ul=el('ul',null,'prereq-list');
      for(const raw of i.prereqs){
        const pr=typeof raw==='string'?{text:raw}:raw;
        const ok=pr.need?prereqMet(pr.need,w):null;
        const li=el('li',null,'prereq'+(ok===true?' met':ok===false?' unmet':''));
        li.append(el('span',ok===true?'✓':ok===false?'!':'·','prereq-mark'),
                  el('span',pr.text,'prereq-text'));
        ul.append(li);
      }
      section('Prerequisites',ul);
    }

    const note=el('textarea');
    note.placeholder='Evidence, prerequisites and next action';
    note.setAttribute('aria-label','Evidence: '+i.title);
    note.value=c.note;
    const saveNote=v=>{putChk(w,i.id,{...chk(w,i.id),note:v});save()};
    note.oninput=()=>saveNote(note.value);
    const evWrap=el('div',null,'field-expand');
    evWrap.append(note,expandBtn('Evidence — '+i.title,note,saveNote));
    const evDetails=document.createElement('details');
    evDetails.className='evidence-section';
    if(c.note)evDetails.open=true;
    const evSummary=document.createElement('summary');
    evSummary.textContent=c.note?'Evidence (has notes)':'Evidence';
    evDetails.append(evSummary,evWrap);
    if(c.noteAlternatives?.length){
      evDetails.open=true;
      for(const alternate of c.noteAlternatives){
        const label=el('p','Other saved note: '+(alternate||'(empty)'));
        evDetails.append(label);
      }
      const resolve=el('button','Keep current note and dismiss alternatives');
      resolve.onclick=()=>{putChk(w,i.id,{...chk(w,i.id),noteAlternatives:[]});save();renderChecklist()};
      evDetails.append(resolve);
    }
    const cur0=chk(w,i.id);
    const customCmds=Array.isArray(cur0.custom)?cur0.custom:[];
    const primaryCommands=(i.commands||[]).map((cmd,ci)=>({key:String(ci),cmd,custom:false}))
      .filter(({cmd})=>!i.evidenceOnly||i.id==='v3-ade-0'||cmd.singlePassword);
    const hiddenMap={...cur0.hidden};
    if(!cur0.showArchived)(i.commands||[]).forEach((cmd,index)=>{if(cmd.archived)hiddenMap[index]=true});
    /* Hoisted out of the commands section so the attack stage below can render
       its commands the same way - same edit, copy, output and verdict controls,
       same per-command state. The stage passes a string index prefix so its
       commands do not collide with the enumeration ones in that state. */
    const allCmds0=(i.commands||[]).concat(i.alternatives||[]);
    const hasOtherEnvironment=allCmds0.some(command=>{
      if(command.env)return command.env!=='kali';
      return i.showKaliBadges||i.env!=='kali';
    });
    const renderCmd=(cmd,ci,isCustom,cred,suppressExplain)=>{
      const fireCred=cred===undefined?activeCred():cred;
      const commandCred=cmd.singlePassword&&
        (credKind(fireCred)!=='password'||activeCredKind()!=='password')?null:cred;
      const pivotReference=['v3-pivot-0','v4-tool-ligolo','v3-ref-3d'].includes(i.id);
      const resolve=()=>sub(cmd.shellCmd?.[shellChoice()]||cmd.cmd,commandCred,i,{noSpray:!!cmd.singlePassword,callback:!!cmd.callback||(!pivotReference&&!!pivotTargetPorts([cmd]).length)});
      const resolved=resolve();
      // Older saved edits captured the substituted IP as literal text. If the
      // entire edit matches this command for another known workspace, it is a
      // frozen copy of the template, so restore the live substitution.
      const savedCommands=chk(w,i.id).edit||{};
      const savedCommand=savedCommands[ci];
      if(savedCommand&&cmd.cmd.includes('$IP')&&w.target){
        const previousTarget=state.workspaces.find(other=>other!==w&&other.target
          &&savedCommand===resolved.replaceAll(w.target,other.target));
        if(previousTarget){
          const edits={...savedCommands};delete edits[ci];
          putChk(w,i.id,{...chk(w,i.id),edit:edits});save();
        }
      }
      const cmdBlock=el('div',null,'cmd-block'
        +(((chk(w,i.id).res||{})[ci]==='good')?' res-good':(((chk(w,i.id).res||{})[ci]==='bad')?' res-bad':''))
        +(((chk(w,i.id).struck||{})[ci])?' cmd-struck':''));
      if(cmd.client==='ligolo'&&!pivotEnabled(w)&&!['v3-pivot-0','v4-tool-ligolo','v3-ref-3d'].includes(i.id))cmdBlock.classList.add('access-hide');
      const cmdRow=el('div',null,'cmd-row');
      const code=el('code',null,'cmd-code');

      // a heredoc or multi-line command must stay left-aligned to stay readable
      if(/\n/.test(resolved))cmdBlock.classList.add('cmd-multiline');

      const btns=el('div',null,'cmd-btns');
      const rawPreview=()=>(chk(w,i.id).edit||{})[ci]||resolved;
      const paintPreview=previewControls(code,btns,rawPreview);
      paintPreview();hlNodes(code,q);

      // Did this command turn anything up? Marked per machine, per command.
      const verdict=(chk(w,i.id).res||{})[ci]||'';
      const marks=el('div',null,'cmd-marks');
      const setVerdict=v=>{
        const cur=chk(w,i.id);
        const store={...(cur.res||{})};
        if(v)store[ci]=v; else delete store[ci];
        putChk(w,i.id,{...cur,res:store});
        save();
        cmdBlock.classList.toggle('res-good',v==='good');
        cmdBlock.classList.toggle('res-bad',v==='bad');
        paintMark(v);
        [...marks.children].forEach(b=>b.classList.toggle('on',b.dataset.v===v));
      };
      for(const [v,glyph,tip] of [['good','✓','Found something useful'],
                                  ['bad','✗','Nothing here']]){
        const b=el('button',glyph,'mark-btn mark-'+v+(verdict===v?' on':''));
        b.dataset.v=v;
        b.title=tip+' — click again to clear';
        b.onclick=e=>{e.stopPropagation();
          // read the CURRENT value, not the one captured when this rendered
          const nowV=(chk(w,i.id).res||{})[ci]||'';
          setVerdict(nowV===v?'':v);
          // keep the closure honest after a change
          const now=(chk(w,i.id).res||{})[ci]||'';
          [...marks.children].forEach(x=>x.classList.toggle('on',x.dataset.v===now));
        };
        marks.append(b);
      }

      /* Strike-through: this one is dealt with. Distinct from ✗ (ran, found
         nothing) and from 👁 hide (gone entirely) — the command stays
         readable so you can see what you already worked. */
      const isStruck=()=>!!(chk(w,i.id).struck||{})[ci];
      const strikeBtn=el('button','⊘','mark-btn mark-struck'+(isStruck()?' on':''));
      strikeBtn.title='Strike through — done with this one, or not needed here. '
        +'Click again to restore.';
      strikeBtn.onclick=e=>{
        e.stopPropagation();
        const cur=chk(w,i.id);
        const store={...(cur.struck||{})};
        if(store[ci])delete store[ci]; else store[ci]=true;
        putChk(w,i.id,{...cur,struck:store});
        save();
        const on=!!store[ci];
        cmdBlock.classList.toggle('cmd-struck',on);
        strikeBtn.classList.toggle('on',on);
      };
      marks.append(strikeBtn);

      const copyBtn=el('button','Copy','copy-btn');
      copyBtn.onclick=(e)=>{
        e.stopPropagation();
        const ev=(chk(w,i.id).edit||{})[ci];
        // An edited command is verbatim (no substitution); only originals substitute.
        copyText(ev||resolve(),copyBtn);
      };

      const editBtn=el('button','✎','edit-btn');
      editBtn.title='Edit command for this machine';
      const savedEdit=(chk(w,i.id).edit||{})[ci]||'';
      if(savedEdit)editBtn.classList.add('edited');

      // Revert an edited command back to the original curriculum command.
      // Always present; shown only while an edit exists (toggled live on edit/reset).
      const resetBtn=el('button','↺','reset-btn');
      resetBtn.title='Reset to the original command';
      resetBtn.style.display=savedEdit?'':'none';
      resetBtn.onclick=(e)=>{
        e.stopPropagation();
        const cur=chk(w,i.id);
        const store={...(cur.edit||{})};
        delete store[ci];
        putChk(w,i.id,{...cur,edit:store});
        save();
        // Update this command in place — no full re-render, so the page
        // doesn't jump and the command stays where you're looking.
        const inEdit=cmdRow.querySelector('.cmd-edit-input');
        if(inEdit)inEdit.remove();
        code.style.display='';
        code.textContent='';
        const original=resolve();
        paintPreview();
        cmdBlock.classList.toggle('cmd-multiline',/\n/.test(original));
        editBtn.classList.remove('edited','on');
        resetBtn.style.display='none';
      };
      editBtn.onclick=(e)=>{
        e.stopPropagation();
        const isEditing=cmdRow.querySelector('.cmd-edit-input');
        if(isEditing){
          const val=isEditing.value.trim();
          const cur=chk(w,i.id);
          const store={...(cur.edit||{})};
          // Only store if it differs from both the raw template and the substituted form.
          const original=resolve();
          if(val&&val!==cmd.cmd&&val!==original)store[ci]=val; else delete store[ci];
          putChk(w,i.id,{...cur,edit:store});
          save();
          code.textContent='';
          // Edited = verbatim; original = substituted.
          paintPreview();
          code.style.display='';
          isEditing.remove();
          editBtn.classList.remove('on');
          editBtn.classList.toggle('edited',!!store[ci]);
          resetBtn.style.display=store[ci]?'':'none';
        }else{
          const inp=document.createElement('input');
          inp.type='text';
          inp.className='cmd-edit-input';
          // Fresh edit starts from the substituted command (real IPs/creds), since
          // an edited command is frozen verbatim. Re-editing shows your saved text.
          inp.value=(chk(w,i.id).edit||{})[ci]||resolve();
          code.style.display='none';
          cmdRow.insertBefore(inp,code);
          inp.focus();inp.select();
          editBtn.classList.add('on');
          inp.onkeydown=(ev)=>{if(ev.key==='Enter'){editBtn.click();ev.preventDefault()}};
        }
      };

      // Show edited command if one was saved — verbatim, no substitution.


      const savedOut=(chk(w,i.id).out||{})[ci]||'';
      const outBtn=el('button','▾ Output','out-btn'+(savedOut?' has':''));
      outBtn.title=savedOut?'Saved output for this command':'Save the output of this command';
      outBtn.setAttribute('aria-expanded',savedOut?'true':'false');

      // Hide a redundant built-in command, or delete a custom one.
      const hideBtn=el('button',isCustom?'✕':'👁','hide-btn');
      hideBtn.title=isCustom?'Delete this custom command':'Hide this command (duplicate / not needed)';
      hideBtn.onclick=(e)=>{
        e.stopPropagation();
        const cur=chk(w,i.id);
        if(isCustom){
          const k=parseInt(String(ci).slice(1),10);
          const arr=[...(cur.custom||[])];arr.splice(k,1);
          putChk(w,i.id,{...cur,custom:arr});
        }else{
          const h={...(cur.hidden||{})};h[ci]=true;
          putChk(w,i.id,{...cur,hidden:h});
        }
        save();renderChecklist();
      };
      btns.append(editBtn,resetBtn,copyBtn,outBtn,hideBtn);

      // Code gets the full width; the controls sit on their own row beneath,
      // which stops four buttons squeezing into a narrow column.
      cmdBlock.dataset.key=String(ci);
      const grip=el('button','\u2807','cmd-grip');
      grip.title='Drag to reorder the commands in this card';
      grip.setAttribute('aria-label','Drag command');
      marks.prepend(grip);
      /* The text above the command is yours to rewrite. The curriculum
         wording is the default; an override lives in state.edits. */
      const exOwner=cmd.editOwner||i.id,exKey=cmd.editKey!==undefined?cmd.editKey:ci;
      const explOverride=(cmdEdits(exOwner)[String(exKey)]||{}).explanation;
      const explShown=cmd.explanation&&!suppressExplain?(explOverride||cmd.explanation):'';
      if(explShown||!isCustom){
        const exWrap=el('div',null,'cmd-explain-wrap');
        const ex=el('span',null,'cmd-explain'+(explOverride?' edited':''));
        if(explShown)ex.append(hlText(explShown,q));
        const exEdit=el('button','\u270E text','expl-edit');
        exEdit.title=explOverride?'Edit the text above this command (edited)':'Edit the text above this command';
        ex.title='Click to edit this text';ex.style.cursor='text';
        ex.onclick=e=>exEdit.onclick(e);
        exEdit.onclick=e=>{
          e.stopPropagation();
          if(exWrap.querySelector('textarea'))return;
          const ta=el('textarea',null,'expl-input');
          ta.value=explOverride||cmd.explanation||'';
          ta.rows=3;
          const sv=el('button','Save','cmd-ghost-btn'),rs=el('button','Reset text','cmd-ghost-btn'),cn=el('button','Cancel','cmd-ghost-btn');
          sv.onclick=()=>setCmdEdit(exOwner,exKey,ta.value);
          rs.onclick=()=>setCmdEdit(exOwner,exKey,'');
          cn.onclick=()=>{ta.remove();row2.remove();ex.style.display='';exEdit.style.display='';exWrap.classList.remove('editing')};
          const row2=el('div',null,'card-edit-actions');row2.append(sv,rs,cn);
          ex.style.display='none';exEdit.style.display='none';exWrap.classList.add('editing');
          exWrap.append(ta,row2);ta.focus();
        };
        if(cmd.fromTitle){const ft=el('span','from: '+cmd.fromTitle,'moved-tag cmd-from');ft.title='Moved here from another card. Move… > return it';exWrap.append(ft)}
        exWrap.append(ex,exEdit);
        cmdBlock.append(exWrap);
      }
      // Pressing the tick or cross should mark the COMMAND, not just light up
      // the button — this is the glyph that sits beside it.
      const vMark=el('span',null,'cmd-verdict');
      const paintMark=v=>{
        vMark.textContent=v==='good'?'✓':v==='bad'?'✗':'';
        vMark.className='cmd-verdict'+(v?' v-'+v:'');
        vMark.title=v==='good'?'Found something useful'
                   :v==='bad'?'Ran, nothing here':'';
      };
      paintMark(verdict);
      cmdRow.append(code,vMark);
      /* 2026-12-10 (v9): step:true is an instruction with nothing to run (connect
         with your Remmina profile): the text is the step, no code box or copy. */
      if(cmd.step)cmdBlock.classList.add('cmd-step');
      /* links on a step: [[cardId,label],...] - buttons that open that card. */
      if(Array.isArray(cmd.links)&&cmd.links.length){const lr=el('div',null,'step-links');
        for(const [id,lab] of cmd.links){const b=el('button',lab+' →','pb-btn rl-btn');b.type='button';
          b.onclick=e=>{e.stopPropagation();jumpToCard(id)};lr.append(b)}
        cmdBlock.append(lr)}
      /* 2026-12-12 (v9): a step can carry an EXAMPLE OUTPUT block (real winPEAS
         lines etc.) - rendered as a box INSIDE the step, under the link buttons.
         Mono like .cmd-code, mid-grey background (lighter than the black cmd
         box), thin border, label with a middot on top. The box is a <pre> with
         the literal text as textContent - never passed through the command
         tokenizer, never a numbered step of its own. A sampleNote field
         renders below the box as normal small prose. */
      if(typeof cmd.sample==='string'&&cmd.sample){
        cmdBlock.append(el('div',"EXAMPLE OUTPUT · DON'T RUN",'cmd-sample-label'));
        cmdBlock.append(el('pre',cmd.sample,'cmd-sample'));
        if(cmd.sampleNote)cmdBlock.append(el('div',cmd.sampleNote,'cmd-sample-note'));
      }
      /* Mark Kali commands on cards that also contain target-side prompts. */
      if(cmd.env==='kali'&&hasOtherEnvironment){cmdBlock.classList.add('cmd-kali');cmdBlock.append(el('div','RUN ON KALI','kali-badge'))}
      if(cmd.client==='ligolo'){cmdBlock.classList.add('cmd-ligolo');cmdBlock.append(el('div','LIGOLO PROXY','kali-badge ligolo-badge'))}
      if(!pivotEnabled(w)&&w.callbackIp&&(!['v3-pivot-0','v4-tool-ligolo','v3-ref-3d'].includes(i.id))&&(cmd.callback||pivotTargetPorts([cmd]).length)){
        const callout=el('div',null,'cmd-callout');
        callout.append(el('span',`Ligolo pivot is off. This command uses Kali’s ${w.attacker||'Attacker IP'}, which the target may not reach. `));
        const enable=el('button','Use pivot IP','pb-btn');enable.type='button';
        enable.onclick=e=>{e.stopPropagation();setPivotEnabled(w,true);renderChecklist()};
        callout.append(enable);cmdBlock.append(callout);
      }
      if(cmd.callback&&pivotEnabled(w)&&!(w.callbackIp||'').trim()&&allCmds0.some(step=>step.client==='ligolo')){
        cmdBlock.append(el('div','Using Ligolo? Set Callback IP on this card to the pivot host’s internal IP on the target network before copying. For MS02 in this lab, use MS01’s 10.10.160.147 address. The command currently shows Kali’s Attacker IP.','cmd-callout'));
      }
      cmdBlock.append(cmdRow);
      if(cmd.callout)cmdBlock.append(el('div',cmd.callout,'cmd-callout'));
      /* 2026-12-16: needs:'admin' - the line runs commands through SMB/WMI and
         only works where the cred is local admin (Pwn3d!). Greyed with a note
         while the Active cred is known to have a plain login on this box. */
      if(cmd.needs==='admin'){
        const ac=cred===undefined?activeCred():cred;
        const acc=credAccessOn(ac,w);
        const tag=el('div',acc==='admin'?'NEEDS LOCAL ADMIN · ✓ Pwn3d! for this cred':'NEEDS LOCAL ADMIN · Pwn3d! on SMB','cmd-needs'+(acc==='admin'?' ok':''));
        tag.title='Runs commands on the target: only works where nxc printed (Pwn3d!) for this cred';
        cmdRow.before(tag);
        if(acc==='user'){
          cmdBlock.classList.add('cmd-needs-blocked');
          cmdBlock.append(el('div',`${(ac.user||'This cred').trim()} has only a valid login on ${w.name||'this box'}, no Pwn3d! - this line fails with 'ADMIN$ is not writable' or rpc_s_access_denied. Browse the shares with the lines above, or escalate first.`,'cmd-cred-block cmd-needs-note'));
        }
      }
      /* 2026-12-16: a crack-only Active cred (DCC2, Kerberos, NetNTLMv2) cannot
         fire a spray / PtH line - sub() leaves its secret unfilled, and this says why. */
      if(credIsCrackOnly(fireCred)&&cmdNeedsSecret(cmd.cmd)){
        cmdBlock.classList.add('cmd-cred-blocked');
        const n=el('div',null,'cmd-cred-block');
        n.append(el('span',`This cred can't fire this command: ${(fireCred.user||'this cred').trim()} is a crack-only ${(lootCrackInfo(fireCred)||{}).name||LOOT_KIND_LABEL[credKind(fireCred)]||credKind(fireCred)} hash. Crack it, then pick the plaintext in Active cred. `));
        const b=el('button','Crack it →','pb-btn');b.type='button';b.onclick=e=>{e.stopPropagation();setPage('loot')};n.append(b);
        cmdBlock.append(n);
      }
      /* 2026-12-11 (v9): dumb reverse shell on the Linux PE tab - sudo/su cannot prompt. */
      if(i.phase===LIN_PE_PHASE&&linShellState()==='dumb'&&needsPty(cmd.cmd)){
        const n=el('div',null,'pty-note');n.append(el('span','Needs a PTY — upgrade the shell first. '));
        const b=el('button','Upgrade →','pb-btn');b.type='button';b.onclick=e=>{e.stopPropagation();jumpToCard('v3-ref-3a')};n.append(b);
        cmdBlock.append(n);
      }
      const actions=el('div',null,'cmd-actions');
      actions.append(marks,btns);
      cmdBlock.append(actions);

      const out=el('textarea',null,'cmd-out');
      out.placeholder='Paste the output of this command — saved with this machine';
      out.setAttribute('aria-label','Output for: '+cmd.cmd);
      out.value=savedOut;
      const saveOut=v=>{
        const cur=chk(w,i.id);
        const store={...(cur.out||{})};
        const recordedCommands={...(cur.recordedCommands||{})};
        if(v.trim()){
          store[ci]=v;
          if(!recordedCommands[ci])recordedCommands[ci]=rawPreview();
        }else{
          delete store[ci];delete recordedCommands[ci];
        }
        putChk(w,i.id,{...cur,out:store,recordedCommands});
        save();
        const has=!!v.trim();
        outBtn.classList.toggle('has',has);
        outBtn.title=has?'Saved output for this command':'Save the output of this command';
      };
      out.oninput=()=>saveOut(out.value);
      const outWrap=el('div',null,'field-expand');
      const captured=cur0.recordedCommands?.[ci];
      if(savedOut&&captured&&captured!==rawPreview()){
        const origin=el('details',null,'output-origin');
        origin.append(el('summary','View the original command for this saved output'),el('pre',captured));
        cmdBlock.append(origin);
      }
      outWrap.append(out,expandBtn('Output — '+cmd.cmd.slice(0,60),out,saveOut));
      if(savedOut)cmdBlock.classList.add('out-open');
      outBtn.onclick=(e)=>{
        e.stopPropagation();
        const open=!cmdBlock.classList.contains('out-open');
        cmdBlock.classList.toggle('out-open',open);
        outBtn.setAttribute('aria-expanded',open?'true':'false');
        if(open)out.focus();
      };
      cmdBlock.append(outWrap);
      return cmdBlock;
    };

    if(primaryCommands.length||((!i.evidenceOnly||i.id==='v3-ade-0')&&customCmds.length)){
      const details=document.createElement('details');
      details.className='commands-section';
      // Remember open/closed per task so switching pages/machines keeps it as left
      const CMD_KEY='oscp-atlas-cmd-open';
      let cmdState={};
      try{cmdState=JSON.parse(localStorage.getItem(CMD_KEY)||'{}')}catch(e){}
      // The one section open by default: the command is the point of the
      // card. Everything else on the card starts folded; this does not.
      if(i.id==='v3-ade-0'||(cmdState[i.id]??true))details.open=true;
      details.ontoggle=()=>{
        let s={};try{s=JSON.parse(localStorage.getItem(CMD_KEY)||'{}')}catch(e){}
        s[i.id]=details.open;
        try{localStorage.setItem(CMD_KEY,JSON.stringify(s))}catch(e){}
      };
      const summary=document.createElement('summary');
      details.append(summary);
      const list=el('div',null,'cmd-list');

      const mCreds=machineCreds(w);
      const active=activeCred();
      // Every command uses the single active cred (picked in the config-bar
      // dropdown). To spray the whole vault, use the users.txt/passwords.txt
      // file-based commands or the Loot "Export for spraying" panel.
      /* One ordered list of every command block on the card: primaries,
         then (workflow:true) the remaining steps drawn exactly like them,
         then your own. Each has a stable key, so you can drag them into
         whatever order suits you; the order is kept in state.edits. */
      let entries=primaryCommands.filter(({key})=>!hiddenMap[key]&&!cmdMovedTo(i.id,key));
      const wf=i.workflow&&Array.isArray(i.alternatives)&&i.alternatives.length;
      if(wf)i.alternatives.forEach((cmd,index)=>{
        const key=workflowRowKey(cmd,index);
        if(!hiddenMap[key]&&!cmdMovedTo(i.id,key))entries.push({key,cmd,custom:false,wf:true});
      });
      customCmds.forEach((cmd,k)=>entries.push({key:'c'+k,cmd,custom:true}));
      entries.push(...cmdsMovedInto(i.id).filter(entry=>!hiddenMap[entry.key]));
      entries=applyCmdOrder(entries,i.id);
      const base=entries.filter(entry=>!entry.custom&&!entry.wf&&!entry.moved).length;
      // A "sectioned" card (steps carry section/route/fallback fields) is laid
      // out by armWorkflowLayout: it draws the headings, numbers the primaries
      // and folds the fallbacks, so the plain "Then, in this order" divider and
      // the baked-in "Step N:" prefix are left off here.
      const sectioned=(i.commands||[]).concat(i.alternatives||[]).some(c=>c&&c.section);
      let dividerDone=false,stepNo=0;
      /* 2026-12-10 (v9): a sectioned card has no "Then, in this order" divider,
         which is where the install warning used to sit - show it at the top. */
      if(sectioned&&i.install){const ins=el('p',null,'sec-text install-note');
        ins.append(el('strong','Not in stock Kali: '),document.createTextNode(i.install));list.append(setupNote(ins))}
      for(const en of entries){
        if(en.wf&&!dividerDone&&!sectioned){
          dividerDone=true;
          const lab=el('div',null,'wf-divider');
          lab.append(el('span','Then, in this order','sec-label'));
          if(i.install){
            const insEdited=!!(edits()[baseId(i.id)]||{}).install;
            const ins=el('span',null,'install-note wf-install'+(insEdited?' edited':''));
            ins.append(el('strong','Not in stock Kali: '),document.createTextNode(i.install));
            ins.title='Click to edit this line';ins.style.cursor='text';
            const insEdit=el('button','\u270E text','expl-edit');
            insEdit.title='Edit the install warning';
            const openIns=e=>{
              e.stopPropagation();
              if(lab.querySelector('textarea'))return;
              const ta=el('textarea',null,'expl-input');ta.value=i.install;ta.rows=3;
              const sv=el('button','Save','cmd-ghost-btn'),rs=el('button','Reset text','cmd-ghost-btn'),cn=el('button','Cancel','cmd-ghost-btn');
              sv.onclick=()=>setCardEdits(i.id,{install:ta.value});
              rs.onclick=()=>setCardEdits(i.id,{install:''});
              cn.onclick=()=>{ta.remove();row2.remove();ins.style.display='';insEdit.style.display=''};
              const row2=el('div',null,'card-edit-actions');row2.append(sv,rs,cn);
              ins.style.display='none';insEdit.style.display='none';
              lab.append(ta,row2);ta.focus();
            };
            ins.onclick=openIns;insEdit.onclick=openIns;
            lab.append(setupNote(ins,insEdit));
          }
          list.append(lab);
        }
        let b;
        if(en.wf){
          stepNo++;
          const prefix=sectioned?'':'Step '+(base+stepNo)+': ';
          const step={...en.cmd,explanation:prefix+(en.cmd.explanation||'')};
          b=renderCmd(step,en.key,false,active);
          b.classList.add('wf-cmd');
        }else{
          b=renderCmd(en.cmd,en.key,en.custom,en.custom?undefined:active);
        }
        armCmdDrag(b,b.querySelector('.cmd-grip'),en.key,list,i.id);
        list.append(b);
      }
      /* The same move by name: a position select next to each grip. Filled
         after the loop so every block knows the full order. */
      const allKeys=entries.map(e=>e.key);
      entries.forEach((en,n)=>{
        const b=list.querySelector('.cmd-block[data-key="'+CSS.escape(en.key)+'"]');if(!b)return;
        const sel=el('select',null,'move-select cmd-move');sel.title='Move this command: to a position in this card, or to another card';
        const o0=el('option','Move\u2026');o0.value='';sel.append(o0);
        const gp=el('optgroup');gp.label='Position in this card';sel.append(gp);
        allKeys.forEach((k,m)=>{const o=el('option',(m+1)+(m===n?' (here)':''));o.value='p:'+m;if(m===n)o.disabled=true;gp.append(o)});
        if(!en.custom){
          if(en.moved){const o=el('option','\u21a9 Return to "'+en.cmd.fromTitle.slice(0,40)+'"');o.value='card:'+en.cmd.fromId;sel.append(o)}
          lazyOptions(sel,()=>{
            let cur='';let og=null;
            for(const it of data){
              if(it.id===i.id||(en.moved&&it.id===en.cmd.fromId))continue;
              if(it.phase!==cur){cur=it.phase;og=el('optgroup');og.label='To card in: '+shortLabel(it.phase);sel.append(og)}
              const o=el('option',it.title.slice(0,60));o.value='card:'+it.id;og.append(o);
            }
          });
        }
        sel.onchange=()=>{
          const v=sel.value;if(!v)return;
          if(v.startsWith('p:')){const m=parseInt(v.slice(2),10);const ks=allKeys.filter(k=>k!==en.key);ks.splice(m,0,en.key);setCmdOrder(i.id,ks);return}
          if(v.startsWith('card:')){
            const target=v.slice(5);
            if(en.moved)moveCmdToCard(en.cmd.fromId,en.cmd.editKey,target);
            else moveCmdToCard(i.id,en.key,target);
          }
        };
        b.querySelector('.cmd-grip').after(sel);
      });
      if((edits()[baseId(i.id)]||{}).cmdOrder){
        const ro=el('button','Reset command order','cmd-ghost-btn');
        ro.onclick=()=>setCmdOrder(i.id,[]);
        list.append(ro);
      }

      // Reveal any hidden built-ins
      const hiddenKeys=Object.keys(hiddenMap).filter(k=>hiddenMap[k]);
      if(hiddenKeys.length){
        const showBtn=el('button','👁 '+hiddenKeys.length+' hidden — show','cmd-ghost-btn');
        showBtn.onclick=()=>{const cur=chk(w,i.id);putChk(w,i.id,{...cur,hidden:{},showArchived:true});save();renderChecklist()};
        list.append(showBtn);
      }
      // Add your own command for this task
      const addBtn=el('button','+ Add command','cmd-ghost-btn');
      addBtn.onclick=()=>{
        const c=prompt('Command (use $IP, $HOSTNAME, domain.local — they substitute):');
        if(!c||!c.trim())return;
        const ex=prompt('Short note (optional):')||'';
        const cur=chk(w,i.id);
        const arr=[...(Array.isArray(cur.custom)?cur.custom:[]),{cmd:c.trim(),explanation:ex.trim()}];
        putChk(w,i.id,{...cur,custom:arr});save();renderChecklist();
      };
      list.append(addBtn);

      /* Access-method picker. Steps whose explanation carries a
         "[WIN · evil-winrm]" / "[LINUX · SSH creds]" style tag belong to one
         way of reaching the box; pick the way you have and the others fold.
         Untagged lines (Kali, the proxy console) always stay. The OS of the
         box hides the other OS's routes without being asked. */
      armWorkflowLayout(list,i,w);
      fixKaliBadges(list);

      if(i.id==='v4-ad-12-services'){
        const scan=w.lastScan?.ip===w.target?w.lastScan:null;
        const ports=scan?scan.ports:(w.ports||[]).filter(p=>p.open).map(p=>p.port);
        if(scan||ports.length){
          const review=el('details',null,'scan-review');
          const time=scan?.capturedAt?' · '+new Date(scan.capturedAt).toLocaleString():'';
          review.append(el('summary',(scan?'Scan on file':'Ports recorded')+' for '+hostDisplayName(w)+time+' · Review results'),
            el('p',ports.length?'Open ports: '+ports.join(', '):'No open ports in this import.'));
          list.prepend(review);
          const first=list.querySelector('.cmd-block[data-key="0"]');
          if(first){
            const rescan=el('details',null,'scan-rescan');
            first.before(rescan);rescan.append(el('summary','Rescan'),first);
          }
        }
      }
      const rows=[...list.querySelectorAll('.cmd-block')];
      const updateCount=()=>{
        const visible=rows.filter(row=>!row.closest('.access-hide, details.fallback-wrap:not([open]), details.scan-rescan:not([open])')).length;
        summary.textContent=visible===rows.length
          ? 'Commands ('+rows.length+')'
          : visible+' of '+rows.length+' rows shown';
      };
      updateCount();
      list.addEventListener('toggle',updateCount,true);
      details.append(list);
      // The <details> carries its own "Commands (N)" summary, so an outer
      // "Commands" label here just printed the word twice.
      const s=el('div',null,'task-sec task-sec-commands');
      s.append(details);
      body.insertBefore(s,loginEvidenceForm);
    }

    if(i.expected){
      const firstSentence=String(i.expected).match(/^.*?[.!?](?=\s|$)/s);
      const summary=el('p',null,'exam-line');
      summary.append(el('strong','What to look for: '),document.createTextNode(firstSentence?firstSentence[0]:i.expected));
      body.append(summary);
      const ep=el('p',null,'sec-text sec-expected');ep.append(hlText(i.expected,q));
      section('Expected output',ep);
    }
    /* "If you see X, do Y next": the routing table on the orientation cards.
       Shown in both modes - it is the action, not background reading. Each
       row's card link walks to that card; a card gated off this box still
       opens, so the user sees why it does not apply. */
    /* leadsFrom: the card shows another card's table instead of a copy, so
       one card stays the single source (the Credential Trail tab). */
    const leadsSrc=(!i.leads&&i.leadsFrom)?data.find(x=>x.id===i.leadsFrom):null;
    const leads=Array.isArray(i.leads)&&i.leads.length?i.leads:((leadsSrc&&leadsSrc.leads)||[]);
    if(leads.length){
      const list=el('ul',null,'leads-table');
      list.setAttribute('role','list');
      for(const L of leads){
        const item=el('li',null,'leads-row');
        if(L.group)item.dataset.group=L.group;
        item.append(el('h4',L.see,'leads-see'),el('p',L.then,'leads-then'));
        const tgt=L.next?data.find(x=>x.id===L.next):null;
        if(tgt){
          const link=el('button',tgt.title.replace(/\s*\([^)]*\)\s*$/,'')+' →','leads-btn');
          link.type='button';link.title='Go to: '+tgt.title;link.onclick=()=>gotoTaskById(tgt.id);
          const related=el('div',null,'leads-go');
          related.append(link);item.append(related);
        }
        if(L.cmd){
          const code=el('code',null,'cmd-code');
          code.append(highlightCmd(sub(L.cmd,undefined,i)));
          const copy=el('button','Copy','copy-btn');
          copy.type='button';copy.onclick=()=>copyCmd(L.cmd,copy,undefined,i);
          const command=el('div',null,'leads-cmd');
          command.append(code,copy);
          const detail=el('div',null,'leads-cmd-row');
          detail.append(command);item.append(detail);
        }
        list.append(item);
      }
      /* A long table carries a group per row ("Admin on a host", "User
         shell" ...): pills above it show one group at a time. The pick is
         kept per card. */
      const groups=[...new Set(leads.map(L=>L.group).filter(Boolean))];
      let leadsNode=list;
      if(leadsSrc){
        const src=el('button','Source: '+leadsSrc.title+' →','leads-btn leads-src');
        src.type='button';src.onclick=()=>gotoTaskById(leadsSrc.id);
        leadsNode=el('div');leadsNode.append(list,src);
      }
      if(groups.length>1){
        const key='oscp-atlas-leadgroup-'+i.id;
        /* Nothing picked yet = the first group, so a long table opens short.
           'All' is stored as '*' to tell it from "never picked". */
        let stored=null;try{stored=localStorage.getItem(key)}catch(e){}
        let picked=stored==='*'?'':(groups.includes(stored)?stored:groups[0]);
        const bar=el('div',null,'leads-groups');
        bar.append(el('strong','I have','pb-host-label'));
        const paint=()=>{
          for(const b of bar.querySelectorAll('button')){const on=b.dataset.group===picked;b.classList.toggle('is-current',on);b.setAttribute('aria-pressed',String(on))}
          for(const item of list.children)item.hidden=!!picked&&item.dataset.group!==picked;
        };
        for(const g of ['',...groups]){
          const b=el('button',g||'All','pb-btn leads-group-pill');b.type='button';b.dataset.group=g;
          b.onclick=()=>{picked=g;try{localStorage.setItem(key,g||'*')}catch(e){};paint()};
          bar.append(b);
        }
        paint();
        const inner=leadsNode;leadsNode=el('div');leadsNode.append(bar,inner);
      }
      section(i.leadsTitle||'If you see this, do this next',leadsNode);
    }
    /* Decision rows double as status buttons: read the condition that matches
       what you actually saw, click it, and the task is recorded correctly.
       Rendered LAST, after the evidence box: it is the "achieved this? then go
       here" step, and it reads wrong anywhere but the end of the flow. */
    const renderDecision=()=>{
    if(Array.isArray(i.decision)&&i.decision.length){
      const dl=el('div',null,'decision-list');
      for(const d of i.decision){
        /* A row can carry forRole like a card does: the same outcome leads to
           a different card on an AD host and on a standalone. */
        if(roleExcludes(w,d))continue;
        const row=el('div',null,'decision-row');
        const btn=el('button',STATUS_LABELS[d.set]||d.set,'decision-btn st-'+d.set
          +(c.status===d.set?' active':''));
        btn.title='Set status: '+(STATUS_LABELS[d.set]||d.set);
        btn.onclick=()=>setStatus(i.id,d.set);
        /* "Next:" is resolved against this box, not baked into the text.
           If the card it named does not apply here - wrong port, wrong OS -
           the pointer walks forward to the first one in that tab that does,
           and says nothing at all rather than sending you to a tab the
           checklist has already folded away. */
        let whenTxt=d.when;
        if(d.next){
          const seq=data.filter(x=>x.phase===(data.find(y=>y.id===d.next)||{}).phase);
          const from=seq.findIndex(x=>x.id===d.next);
          const tgt=from<0?null:seq.slice(from).find(x=>portApplies(x)&&x.kind==='check');
          if(tgt)whenTxt+=' Next: '+tgt.title.replace(/\s*\([^)]*\)\s*$/,'')+'.';
        }
        row.append(btn,el('span',whenTxt,'decision-when'));
        dl.append(row);
      }
      section('Decision',dl);
    }
    };
    const lootPhase=/Post-Exploitation$|Loot & (State|Proof)/.test(i.phase);
    /* workflow:true turns the fallback list into the card's ordered method:
       numbered steps, open in both modes, headed as a workflow rather than as
       alternatives. The post-exploitation cards use it - there the list is
       not five ways to do one thing but the five things to do, in order. */
    const wf=!!i.workflow;
    if(!i.evidenceOnly&&Array.isArray(i.alternatives)&&i.alternatives.length&&!wf){
      const alt=document.createElement('details');
      // Collapsed, never hidden: exam mode previously removed alternatives
      // outright, which is the opposite of useful when the primary fails.
      alt.className='alt-section'+(wf?' wf-steps':'');
      /* Open by default on the looting cards. Everywhere else a folded list
         stops five equivalent commands reading as five mandatory steps - but
         post-exploitation is the one place where the alternatives ARE the
         work: you dump every credential store, not the first that answers,
         so hiding four of them behind a click is hiding the method. Still
         folded in exam mode, where less on screen is the whole point, and
         still overridden by whatever you last set it to yourself. */
      const ask2='x|'+i.id+'-alts';
      const altDflt=lootPhase||wf;
      if(secState[ask2]!==undefined?secState[ask2]:altDflt)alt.open=true;
      alt.ontoggle=()=>{secState[ask2]=alt.open;
        try{localStorage.setItem(SEC_KEY,JSON.stringify(secState))}catch(e){}};
      const altSum=document.createElement('summary');
      altSum.className='sec-label';
      altSum.textContent=wf?'Then, in this order ('+i.alternatives.length+' steps)'
        :'Alternative tools & fallbacks ('+i.alternatives.length+')';
      alt.append(altSum);
      if(i.install){
        const ins=el('p',null,'sec-text install-note');
        ins.append(el('strong','Not in stock Kali: '),document.createTextNode(i.install));
        alt.append(setupNote(ins));
      }
      for(const [n,a] of i.alternatives.entries()){
        const row=el('div',null,'alt-row');
        /* Workflow steps are commands to run, so they get the same block the
           primaries use - dark, rounded, highlighted - not the small fallback
           pre. The fallback lists keep their lighter look. */
        let pre;
        if(wf){
          pre=el('div',null,'cmd-row');
          const code=el('code',null,'cmd-code wf-cmd');
          code.append(highlightCmd(sub(a.cmd,undefined,i)));
          pre.append(code);
        }else{
          pre=el('pre',null,'alt-cmd');

        }
        const cp=el('button','Copy','copy-btn');
        cp.onclick=()=>copyCmd(a.cmd,cp,undefined,i);
        const hd=el('div',null,'alt-head');
        const ex=el('span',null,'alt-expl');
        if(wf)ex.append(el('span',(n+1)+'. ','alt-step'));
        ex.append(document.createTextNode(a.explanation||''));
        hd.append(ex,cp);
        if(!wf)previewControls(pre,hd,()=>sub(a.cmd,undefined,i))();
        row.append(hd,pre);
        if(a.useWhen)row.append(el('p','Use when: '+a.useWhen,'alt-note alt-usewhen'));
        if(a.note)row.append(el('p',a.note,'alt-note'));
        if(a.callout)row.append(el('p',a.callout,'alt-note alt-callout'));
        alt.append(row);
      }
      body.append(alt);
    }

    /* Tool cards carry the tool's own --help, captured on this Kali. Folded:
       it is there to check a flag, not to read. */
    if(i.manual)section('Manual (--help on this Kali)',el('pre',i.manual,'manual-pre'));

    renderDecision();

    card.append(body);
    if(q)hlNodes(card,q);
    return card;
  }));
  renderTabSections(checks,shown);

  if(Array.isArray(layout().order[phase])&&layout().order[phase].length){
    const rs=el('button','Reset card order on this tab','cmd-ghost-btn order-reset');
    rs.title='Back to the curriculum order. Cards you moved to other tabs stay there.';
    rs.onclick=()=>resetCardOrder(phase);
    checks.append(rs);
  }
  if(naCards.length){
    const more=el('button',naCards.length+' not applicable to this box — show',
                  'cmd-ghost-btn na-show');
    more.title=naCards.map(i=>i.title).join('\n');
    more.onclick=()=>{showAllTabs=true;renderAll()};
    checks.append(more);
  }else if(showAllTabs&&scanned){
    const less=el('button','Hide what does not apply','cmd-ghost-btn na-show');
    less.onclick=()=>{showAllTabs=false;renderAll()};
    checks.append(less);
  }

  /* ── V4 workflow map ──────────────────────────────────────────────────────
     A numbered strip of the phase's steps, coloured by status, with the next
     unfinished step called out. Only drawn for a phase that has numbered steps,
     so the other phases are unaffected. */
  const stepped=data.filter(i=>i.phase===phase&&i.step);
  if(phase!=='All'&&stepped.length){
    const nums=[...new Set(stepped.map(i=>i.step))].sort((a,b)=>a-b);
    // The current task is the first step not yet finished or ruled out.
    const nextStep=nums.find(n=>stepped.filter(i=>i.step===n)
      .some(i=>!isClosed(chk(w,i.id).status)));
    const map=document.createElement('details');
    map.className='wf-map';
    map.setAttribute('aria-label','Workflow map');
    // Collapsible, and remembered per phase. Open by default because the
    // current-step marker is the point of it, but it is three rows of chrome
    // above the tasks and you should be able to put it away.
    const WFK='oscp-atlas-wfmap-open';
    let wfState={};
    try{wfState=JSON.parse(localStorage.getItem(WFK)||'{}')}catch(e){}
    map.open=wfState[phase]!==undefined?wfState[phase]:true;
    map.ontoggle=()=>{wfState[phase]=map.open;
      try{localStorage.setItem(WFK,JSON.stringify(wfState))}catch(e){}};
    const head=document.createElement('summary');
    head.className='wf-map-head';
    head.append(el('span',shortLabel(phase),'wf-map-title'));
    const required=stepped.filter(i=>!i.conditional);
    const conditional=stepped.filter(i=>i.conditional);
    const closedCount=items=>items.filter(i=>isClosed(chk(w,i.id).status)).length;
    // when collapsed this line is all you see, so say where you actually are
    const cur=nextStep?stepped.find(i=>i.step===nextStep):null;
    if(cur)head.append(el('span',(cur.conditional?'conditional: ':'next: ')+cur.title,'wf-map-next'));
    const counts=conditional.length
      ? required.length && closedCount(required)+' / '+required.length+' main closed'
      : closedCount(stepped)+' / '+stepped.length+' tasks closed';
    const conditionalCount=conditional.length?closedCount(conditional)+' / '+conditional.length+' conditional closed':'';
    head.append(el('span',[counts,conditionalCount].filter(Boolean).join(' · '),'wf-map-count'));
    map.append(head);
    const strip=el('ol',null,'wf-strip');
    for(const n of nums){
      const group=stepped.filter(i=>i.step===n);
      // A step with several tasks takes the weakest status of the group.
      const sts=group.map(i=>chk(w,i.id).status);
      let st='done';
      if(sts.some(s=>s==='blocked'))st='blocked';
      else if(sts.some(s=>s==='review'))st='review';
      else if(sts.some(s=>s==='working'))st='working';
      else if(sts.some(s=>s==='todo'))st='todo';
      else if(sts.some(s=>s==='done_find'))st='done_find';
      else if(sts.every(s=>s==='na'))st='na';
      else if(sts.every(s=>s==='done_none'))st='done_none';
      const li=el('li',null,'wf-step st-'+st
        +(n===nextStep?' current':'')
        +(group.every(i=>i.conditional)?' cond':''));
      const btn=el('button',null,'wf-step-btn');
      btn.append(el('span',String(n),'wf-step-n'),
                 el('span',group.length===1?group[0].title:group[0].title.replace(/^Conditional: /,'')
                   +(group.length>1?' +'+(group.length-1)+' more':''),'wf-step-t'));
      btn.title=(n===nextStep?'Next up — ':'')+'Phase '+n+': '
        +group.map(i=>i.title).join(' · ')+' ['+(STATUS_LABELS[st]||st)+']';
      btn.onclick=()=>gotoTaskById(group[0].id);
      li.append(btn);
      strip.append(li);
    }
    map.append(strip);
    checks.prepend(map);
  }
  if(!shown.length){
    const empty=el('div',null,'empty-state');
    empty.append(el('strong','Nothing matches'),el('span','No checks match the current search and status filter.'));
    checks.append(empty);
  }

  // ── Consolidated evidence & output dump ──
  // Pulls every note and saved command output across the shown tasks into one
  // collapsible block so you can read/copy your whole running log at a glance.
  const dumpParts=[];
  for(const i of shown){
    const c=chk(w,i.id);
    const note=(c.note||'').trim();
    const outs=c.out||{};
    const outBlocks=[];
    for(const ci of Object.keys(outs).sort((a,b)=>a-b)){
      const t=(outs[ci]||'').trim();
      if(!t)continue;
      outBlocks.push(evidenceCommand(c,i,ci,i.scope==='domain'?null:w)+'\n'+t);
    }
    if(!note&&!outBlocks.length)continue;
    let block='### '+i.title+'  ['+shortLabel(i.phase)+']\n';
    if(note)block+='\n[evidence]\n'+note+'\n';
    if(outBlocks.length)block+='\n'+outBlocks.join('\n\n')+'\n';
    dumpParts.push(block);
  }
  if(dumpParts.length){
    const fullText=dumpParts.join('\n'+'─'.repeat(60)+'\n\n');
    const dump=document.createElement('details');
    dump.className='evidence-dump';
    const dk='oscp-atlas-dump-open';
    try{dump.open=JSON.parse(localStorage.getItem(dk)||'false')}catch(e){}
    dump.ontoggle=()=>{try{localStorage.setItem(dk,JSON.stringify(dump.open))}catch(e){}};
    const sum=document.createElement('summary');
    sum.className='evidence-dump-head';
    sum.textContent='▦ All evidence & output ('+dumpParts.length+' task'+(dumpParts.length===1?'':'s')+')';
    const copyAll=el('button','Copy all','copy-btn');
    copyAll.onclick=(e)=>{e.stopPropagation();copyCmd(fullText,copyAll)};
    sum.append(copyAll);
    const pre=el('pre',null,'evidence-dump-body');
    pre.textContent=fullText;
    dump.append(sum,pre);
    checks.append(dump);
  }

  const entries=$('entries');
  if(entries)entries.replaceChildren(...w.entries.slice().reverse().map(e=>{const n=el('div',null,'entry');n.append(el('small',e.type+' · '+e.time),el('p',e.text));return n}));
  const lc=$('legacycount');
  if(lc)lc.textContent=Object.values(w.legacy).filter(Boolean).length+' legacy completion IDs retained';
}

/* ---------- Summary page ---------- */
/* ═══════════════ V4: service-aware navigation ═══════════════
   Record which services a host actually runs, then surface the enumeration
   guides that match. Nothing is hidden or executed — unmatched guides stay one
   click away, and the port list is yours to set. */
function portsOf(w){return Array.isArray(w.ports)?w.ports:(w.ports=[])}
function openPortSet(w){
  return new Set(portsOf(w).filter(p=>p.open).map(p=>String(p.port)));
}
function togglePort(portStr){
  const w=current(),arr=portsOf(w);
  const hit=arr.find(p=>String(p.port)===String(portStr));
  if(hit)hit.open=!hit.open;
  else arr.push({port:String(portStr),open:true,note:''});
  save();renderAll();
}
function renderServiceNav(){
  const host=$('service-nav');if(!host)return;
  const w=current(),open=openPortSet(w);
  const wrap=document.createElement('details');
  wrap.className='svc-nav';
  const SK='oscp-atlas-svcnav-open';
  // Collapsed by default: the panel is tall, and the summary line below already
  // says everything you need at a glance. Whatever you choose is remembered.
  try{wrap.open=JSON.parse(localStorage.getItem(SK)||'false')}catch(e){wrap.open=false}
  wrap.ontoggle=()=>{try{localStorage.setItem(SK,JSON.stringify(wrap.open))}catch(e){}};

  // Counted up front so the collapsed header is still worth reading.

  const sum=document.createElement('summary');
  sum.className='svc-nav-head';
  const head=el('div',null,'svc-nav-headline');
  head.append(el('span','Services on '+(w.name||'this host')
    +((w.target||'').trim()?' · '+w.target.trim():''),'svc-nav-title'));
  const counts=el('div',null,'svc-nav-counts');
  counts.append(el('span',open.size?open.size+' open':'no scan recorded','svc-nav-count'));
  head.append(counts);
  sum.append(head);
  wrap.append(sum);

  const body=el('div',null,'svc-nav-body');
  const hintRow=el('div',null,'svc-hint-row');
  hintRow.append(el('p',open.size
    ?'The ports recorded open on this host. Click one to jump to its card; '
      +'use Record more to mark ports open or closed, or import a scan.'
    :'Click a port to record it open on this host, or import a scan. '
      +'Recording services decides which guides apply.','muted svc-nav-hint'));
  body.append(hintRow);

  const chips=el('div',null,'svc-chips');
  const gridMode=showAllPorts||open.size===0;
  const mkChip=(port,svc,extra)=>{
    const on=open.has(port);
    const b=el('button',null,'svc-chip'+(on?' on':'')+(extra?' svc-chip-extra':''));
    b.append(el('span',port,'svc-chip-p'),el('span',svc,'svc-chip-s'));
    /* Open-ports view: a chip is a link to the card that works that service.
       Grid view (nothing recorded yet, or Record more): a chip toggles the port. */
    const task=PORT_TASK[port]||'Unknown and non-standard ports';
    if(gridMode){
      b.title=(on?'Recorded OPEN':'Not recorded')+' — click to toggle '+port+'/'+svc
        +(extra?'. Found by a scan, not one of the common ports.':'');
      b.onclick=()=>togglePort(port);
    }else{
      b.title='Go to the card for '+port+'/'+svc+' (Record more to mark it closed)';
      b.classList.add('svc-chip-link');
      b.onclick=()=>gotoTaskByTitle(task);
    }
    return b;
  };
  const allChips=COMMON_PORTS.map(([port,svc])=>({port,svc,extra:false}));
  /* Anything a scan recorded that COMMON_PORTS does not list. Without this an
     import of 47001/winrm or the 49664+ RPC range was written to state and
     never shown, so the panel looked like it had missed them. */
  const known=new Set(COMMON_PORTS.map(([p])=>p));
  const extraPorts=portsOf(w).filter(p=>!known.has(String(p.port)))
    .sort((a,b)=>(parseInt(a.port,10)||0)-(parseInt(b.port,10)||0));
  for(const p of extraPorts){
    const label=((p.note||'').trim().split(/\s+/)[0]||'other').slice(0,14);
    allChips.push({port:String(p.port),svc:label,extra:true});
  }
  // One list in port-number order, scan-found ports slotted in where they fall
  allChips.sort((a,b)=>(parseInt(a.port,10)||0)-(parseInt(b.port,10)||0));
  /* Open ports only, once anything is recorded. Before a scan there is nothing
     to hide and the grid is how you record, so it stays. */
  const visible=gridMode?allChips:allChips.filter(c=>open.has(c.port));
  for(const c of visible)chips.append(mkChip(c.port,c.svc,c.extra));
  body.append(chips);
  if(open.size>0){
    const hiddenN=allChips.length-allChips.filter(c=>open.has(c.port)).length;
    const more=el('button',gridMode?'Show open ports only'
      :'Record more ports ('+hiddenN+' not recorded)','cmd-ghost-btn svc-more');
    more.title=gridMode?'Back to the ports recorded open on this host'
      :'Open the full port grid to mark more ports open or closed';
    more.onclick=()=>{showAllPorts=!showAllPorts;renderServiceNav()};
    body.append(more);
  }

  /* Import sits at the foot, right-aligned: you scan, then import, then read
     the chips above it. */
  const foot=el('div',null,'svc-foot');
  if(extraPorts.length)
    foot.append(el('span',extraPorts.length+' port'+(extraPorts.length===1?'':'s')
      +' outside the common list, recorded from a scan','muted svc-foot-note'));
  const imp=el('button','\u21ea Import nmap XML / searchmap','svc-import-btn');
  imp.title='Read an nmap -oX / -oA XML file, or a searchmap --format atlas JSON, and fill in '
    +'open ports, service versions, hostname and OS - searchmap adds the top CVE and default '
    +'creds to each port note. Parsed in your browser; nothing is uploaded.';
  imp.onclick=()=>$('nmap-file').click();
  foot.append(imp);
  body.append(foot);

  /* No guide index here. It listed the same cards that are already on the
     page directly underneath, which on a web box was sixty links of pure
     duplication above the thing they linked to. The port chips are the
     navigation: ticking a port decides which cards render below. */
  wrap.append(body);
  host.replaceChildren(wrap);
}

/* ═══════════════ V4: enumerated usernames for spraying ═══════════════
   Loot's users.txt was built only from accounts you already hold credentials
   for - exactly the accounts not worth spraying. The users you want are the
   ones enumeration found and you have nothing for. They live here, merged
   into the spray list, so the vault list stays authoritative instead of
   being hand-edited every time. */
function enumUsers(){
  const L=loot();
  if(!Array.isArray(L.enumUsers))L.enumUsers=[];
  return L.enumUsers;
}
/* Accepts a bare list, or raw `nxc ldap --users` output, or a
   `DOMAIN\\user` dump, and returns clean sAMAccountNames. */
function parseUsernames(text){
  const out=[];
  for(let line of String(text||'').split(/[\r\n]+/)){
    line=line.trim();
    if(!line||line.startsWith('#'))continue;
    // nxc table rows: LDAP <ip> <port> <HOST> <username> <pw-set> <badpw> ...
    const m=line.match(/^(?:LDAP|SMB)\s+\S+\s+\d+\s+\S+\s+(\S+)/);
    if(m)line=m[1];
    if(/^[-\[]/.test(line))continue;              // banners, separators
    if(/^-?Username-?$/i.test(line))continue;      // header row
    line=line.replace(/^[^\\\/]+[\\\/]/,'');       // strip DOMAIN\ or DOMAIN/
    line=line.replace(/@.*$/,'');                  // strip @domain
    if(!/^[A-Za-z0-9._$-]{1,64}$/.test(line))continue;
    out.push(line);
  }
  return [...new Set(out)];
}
function addEnumUsers(text){
  const found=parseUsernames(text);
  if(!found.length){notify('No usernames recognised in that text');return}
  const cur=enumUsers();
  const added=found.filter(u=>!cur.some(x=>x.toLowerCase()===u.toLowerCase()));
  cur.push(...added);
  save();renderLoot();
  notify('Added '+added.length+' username(s) to the spray list'
    +(found.length-added.length?' ('+(found.length-added.length)+' already present)':''));
}

/* ═══════════════ V4: exam scoring and clock ═══════════════
   OSCP is scored out of 100 with a pass at 70: three standalones at 20 each
   (10 for initial access, 10 for escalation) and an AD set worth 10 + 10 + 20.
   Knowing where you stand decides which box deserves the next hour. */
const EXAM_PASS=70, EXAM_HOURS=23.75;
function machinePoints(w){
  const o=w.owned||{};
  if(w.role==='dc')      return {max:20,got:o.root?20:0,note:'AD domain controller'};
  if(w.role==='member')  return {max:10,got:o.root?10:0,note:'AD member'};
  return {max:20,got:(o.user?10:0)+(o.root?10:0),note:'standalone'};
}
function examScore(){
  const ms=(state.workspaces||[]).filter(m=>(m.target||'').trim());
  let got=0,max=0;
  const rows=ms.map(m=>{const p=machinePoints(m);got+=p.got;max+=p.max;return {m,p}});
  return {rows,got,max,bonus:!!state.bonusClaimed};
}
function examClock(){
  if(!state.examStart)return null;
  const start=new Date(state.examStart).getTime();
  if(!isFinite(start))return null;
  const endMs=start+EXAM_HOURS*3600*1000;
  const leftMs=endMs-Date.now();
  const h=Math.floor(Math.abs(leftMs)/3600000);
  const m=Math.floor((Math.abs(leftMs)%3600000)/60000);
  return {start,endMs,leftMs,label:(leftMs<0?'-':'')+h+'h '+String(m).padStart(2,'0')+'m',
          elapsedH:(Date.now()-start)/3600000};
}
function startExamClock(){
  if(state.examStart&&!confirm('Restart the exam clock? The current start time is '
    +new Date(state.examStart).toLocaleString()+'.'))return;
  state.examStart=new Date().toISOString();save();renderAll();
}
function clearExamClock(){
  if(!confirm('Clear the exam clock?'))return;
  delete state.examStart;save();renderAll();
}
/* Header readout, refreshed on a timer so it stays live without re-rendering
   the whole checklist underneath it. */
/* The header badge is gone: the clock and a running score in the chrome were
   noise, not information you act on. Scoring still lives on the Findings page. */
function updateExamBadge(){
  const b=$('exam-badge');if(!b)return;
  b.hidden=true;b.replaceChildren();
  if(true)return;
  const c=examClock(),s=examScore();
  if(!c&&!s.max){b.hidden=true;return}
  b.hidden=false;
  b.replaceChildren();
  if(c){
    const over=c.leftMs<0, low=c.leftMs<3*3600*1000;
    b.append(el('span',(over?'OVER by ':'')+c.label,
      'exam-time'+(over?' over':low?' low':'')));
  }
  if(s.max){
    const pass=s.got>=EXAM_PASS;
    b.append(el('span',s.got+'/'+s.max+' pts','exam-pts'+(pass?' pass':'')));
  }
}

/* ═══════════════ V4: report draft ═══════════════
   Atlas already holds the commands you ran, the output you kept, your evidence
   notes and your proof flags. This assembles them into a Markdown draft so the
   write-up starts from recorded fact instead of memory at hour 20. */
function downloadText(text,name,mime){
  const url=URL.createObjectURL(new Blob([text],{type:mime||'text/markdown'}));
  const a=el('a');a.href=url;a.download=name;a.click();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
}
function fence(s){
  // keep a payload containing ``` from breaking out of its own code fence
  return /```/.test(s)?'~~~':'```';
}
function evidenceCommand(check,item,key,workspace){
  const recorded=check.recordedCommands?.[key];
  if(recorded)return '$ '+recorded;
  const edited=check.edit?.[key];
  const template=item.commands?.[key]?.cmd;
  if(!edited&&!template)return '[command unavailable]';
  // Older domain evidence has no originating machine.
  const text=edited||(workspace?sub(template,null,item,{workspace,noSpray:true}):template);
  return '[reconstructed command] $ '+text;
}
function reportForWorkspace(w,lines){
  const title=(w.name||'(unnamed)')+((w.target||'').trim()?' — '+w.target.trim():'');
  lines.push('','## '+title,'');
  const open=(w.ports||[]).filter(p=>p.open);
  lines.push('| Field | Value |','|---|---|');
  lines.push('| Address | '+((w.target||'').trim()||'_not recorded_')+' |');
  lines.push('| Role | '+(ROLES[w.role]||w.role||'—')+' |');
  lines.push('| OS | '+(OSES[w.os]||w.os||'—')+' |');
  lines.push('| Domain | '+((w.domain||'').trim()||'—')+' |');
  lines.push('| Open ports | '+(open.length
    ?open.map(p=>p.port+(p.note?' ('+p.note+')':'')).join(', '):'_none recorded_')+' |');
  lines.push('| Local flag | '+(w.owned&&w.owned.user?'captured':'not recorded')+' |');
  lines.push('| Proof / root flag | '+(w.owned&&w.owned.root?'captured':'not recorded')+' |');

  const creds=((state.loot&&state.loot.creds)||[])
    .filter(c=>(c.machine||c.source)===w.name);
  if(creds.length){
    lines.push('','### Credentials obtained','');
    lines.push('| Account | Secret | Type |','|---|---|---|');
    for(const c of creds)
      lines.push('| '+(c.user||'?')+' | `'+(c.secret||'')+'` | '+(c.kind||c.type||'password')+' |');
  }

  // Everything actually done on this host, in curriculum order.
  const steps=[];
  for(const i of data){
    if(i.scope==='domain')continue;             // reported once, further down
    const c=chk(w,i.id);
    const note=(c.note||'').trim();
    const outs=c.out||{};
    const ranKeys=Object.keys(outs).filter(k=>(outs[k]||'').trim());
    if(!note&&!ranKeys.length&&!isDone(c.status))continue;
    steps.push({i,c,note,outs,ranKeys});
  }
  if(steps.length)lines.push('','### Steps performed','');
  else if(!w.entries?.length)lines.push('','_No recorded work on this host yet._');
  for(const s of steps){
    lines.push('#### '+s.i.title+'  _['+(STATUS_LABELS[s.c.status]||s.c.status)+']_','');
    if(s.i.objective)lines.push('Objective: '+s.i.objective,'');
    for(const k of s.ranKeys.sort((a,b)=>a-b)){
      const command=evidenceCommand(s.c,s.i,k,w);
      const f=fence(command+s.outs[k]);
      lines.push(f,command,'',s.outs[k].trim(),f,'');
    }
    if(s.note)lines.push('Evidence: '+s.note,'');
  }
  const ev=(w.entries||[]).filter(e=>e&&(e.text||'').trim());
  if(ev.length){
    lines.push('### Evidence register','');
    for(const e of ev)
      lines.push('- **'+(e.type||'Observed')+'** ('+(e.time||'').slice(0,19)+'): '+e.text);
    lines.push('');
  }
}
function buildReportDraft(){
  const L=[];
  const now=new Date().toISOString().slice(0,19).replace('T',' ');
  L.push('# '+(state.notebookName||'OSCP engagement')+' — working report draft','',
    '_Assembled '+now+' from evidence recorded in OSCP Atlas. This is a working '+
    'draft, not a submission: check every command and claim before you hand it in, '+
    'and add the screenshots the exam guide requires._','');

  const machines=(state.workspaces||[]).filter(m=>(m.target||'').trim()||
    Object.keys(m.checks||{}).length||m.entries?.some(e=>e.text?.trim()));
  L.push('## Machines','');
  L.push('| Machine | Address | Role | OS | Local | Proof |','|---|---|---|---|---|---|');
  for(const m of machines)
    L.push('| '+(m.name||'(unnamed)')+' | '+((m.target||'').trim()||'—')+' | '
      +(ROLES[m.role]||'—')+' | '+(OSES[m.os]||'—')+' | '
      +(m.owned&&m.owned.user?'yes':'—')+' | '+(m.owned&&m.owned.root?'yes':'—')+' |');

  for(const m of machines)reportForWorkspace(m,L);

  // Domain-wide work, reported once rather than repeated per host.
  const dom=data.filter(i=>i.scope==='domain');
  const domDone=dom.filter(i=>{
    const c=chk(current(),i.id);
    return isDone(c.status)||(c.note||'').trim()||Object.keys(c.out||{}).length;
  });
  if(domDone.length){
    L.push('','## Domain-wide enumeration','');
    for(const i of domDone){
      const c=chk(current(),i.id);
      L.push('#### '+i.title+'  _['+(STATUS_LABELS[c.status]||c.status)+']_','');
      for(const k of Object.keys(c.out||{}).filter(k=>(c.out[k]||'').trim())){
        const command=evidenceCommand(c,i,k,null);
        const f=fence(command+c.out[k]);
        L.push(f,command,'',c.out[k].trim(),f,'');
      }
      if((c.note||'').trim())L.push('Evidence: '+c.note,'');
    }
  }

  const flags=((state.loot&&state.loot.flags)||[]).filter(f=>f&&(f.value||f.text));
  if(flags.length){
    L.push('','## Flags captured','');
    for(const f of flags)
      L.push('- '+(f.machine||f.source||'?')+' — `'+(f.value||f.text)+'`'
        +(f.kind?' ('+f.kind+')':''));
  }

  // What is explicitly still open, so the draft does not read as complete.
  const openItems=[];
  for(const m of machines)
    for(const i of data){
      if(i.kind==='reference'||i.scope==='domain')continue;
      const st=chk(m,i.id).status;
      if(st==='blocked'||st==='review')
        openItems.push('- '+(m.name||'?')+' — '+i.title+' ('+(STATUS_LABELS[st])+')');
    }
  if(openItems.length){
    L.push('','## Outstanding and unverified','',
      '_Recorded as blocked or needing review. Resolve or remove before submission._','');
    L.push(...openItems);
  }
  L.push('');
  return L.join('\n');
}
function downloadReportDraft(){
  const md=buildReportDraft();
  const stamp=new Date().toISOString().slice(0,19).replace(/[:T]/g,'-');
  downloadText(md,'oscp-report-draft-'+stamp+'.md');
  notify('Report draft downloaded ('+md.split('\n').length+' lines). '
    +'It contains credentials in clear text — keep it with your exam material.');
}

/* ═══════════════ V4: import an nmap scan ═══════════════
   The standalone recon cards produce scans/<box>_nmap.xml. Reading it here fills in open ports,
   service versions, hostname and OS per host, which is otherwise the most
   tedious manual step and the thing service-aware navigation depends on.
   Parsed in the browser; nothing is uploaded anywhere. */
/* searchmap --format atlas: the same hosts/ports shape, with each port's note
   already carrying product, version, the top CVE and default creds. Parsed
   here so one import fills the ports AND lands the research on the chips. */
function parseSearchmapJson(text){
  let d;
  try{d=JSON.parse(text)}catch(e){throw Error('That file is not valid JSON')}
  if(!d||d.atlas!==1||!Array.isArray(d.hosts))
    throw Error('Not a searchmap Atlas export - produce one with searchmap --xml scan.xml --format atlas -o box.atlas.json');
  return d.hosts.filter(h=>h&&h.ip).map(h=>({
    ip:String(h.ip),
    names:h.hostname?[String(h.hostname)]:[],
    os:h.os||'',
    ports:(h.ports||[]).map(p=>({
      port:String(p.port),proto:p.proto||'tcp',service:p.service||'',
      product:p.product||'',version:p.version||'',note:(p.note||'').trim(),
    })),
  }));
}
function parseNmapXml(text){
  if(/^\s*\{/.test(text))return parseSearchmapJson(text);
  // The commonest mistake is -oN output saved under a .xml name. Say so
  // explicitly: "not valid XML" sends people looking for a corrupt file.
  if(/^\s*(#\s*)?Nmap\s+\d|^\s*Starting Nmap|Nmap scan report for/m.test(text)
     &&!/<nmaprun/.test(text))
    throw Error('This is nmap TEXT output (-oN or -oG), not XML — renaming it .xml '
      +'does not change that. Re-run the scan with -oA (writes .nmap, .xml and .gnmap) '
      +'or -oX, then import the .xml file.');
  const doc=new DOMParser().parseFromString(text,'application/xml');
  if(doc.querySelector('parsererror'))throw Error('That file is not valid XML');
  if(!doc.querySelector('nmaprun'))
    throw Error('No <nmaprun> element — this is not an nmap XML file. Produce one with nmap -oX or -oA');
  const hosts=[];
  for(const h of doc.querySelectorAll('host')){
    const st=h.querySelector('status');
    if(st&&st.getAttribute('state')!=='up')continue;
    const addr=[...h.querySelectorAll('address')]
      .find(a=>a.getAttribute('addrtype')==='ipv4');
    if(!addr)continue;
    const ports=[];
    for(const p of h.querySelectorAll('ports > port')){
      const ps=p.querySelector('state');
      if(!ps||ps.getAttribute('state')!=='open')continue;   // only genuinely open
      const s=p.querySelector('service');
      ports.push({
        port:p.getAttribute('portid'),
        proto:p.getAttribute('protocol')||'tcp',
        service:(s&&s.getAttribute('name'))||'',
        product:(s&&s.getAttribute('product'))||'',
        version:(s&&s.getAttribute('version'))||'',
      });
    }
    const end=Number(h.getAttribute('endtime')||doc.querySelector('runstats > finished')?.getAttribute('time'));
    const osm=h.querySelector('os > osmatch');
    hosts.push({
      ip:addr.getAttribute('addr'),
      capturedAt:end>0&&Number.isFinite(new Date(end*1000).getTime())?end*1000:null,
      names:[...h.querySelectorAll('hostnames > hostname')]
        .map(n=>n.getAttribute('name')).filter(Boolean),
      os:(osm&&osm.getAttribute('name'))||'',
      ports,
    });
  }
  return hosts;
}
function osGuess(h){
  if(/windows/i.test(h.os))return 'windows';
  if(/linux|unix|ubuntu|debian/i.test(h.os))return 'linux';
  const blob=h.ports.map(p=>p.service+' '+p.product).join(' ').toLowerCase();
  if(/microsoft|netbios|msrpc|\bsmb\b|windows/.test(blob))return 'windows';
  if(/openssh|apache|nginx|postfix|dovecot/.test(blob))return 'linux';
  return 'unknown';
}
function nmapImportPlan(hosts){
  const plan=[];
  for(const h of hosts){
    /* Several workspaces can carry the same target - two names for one host, or
       a duplicate made by an earlier import. Picking the first silently sent a
       scan into a machine the user was not looking at, and the preview did not
       even name the workspace, so it read as "the import did nothing". Prefer
       the workspace in front of you, then say how many others matched. */
    const matches=state.workspaces.filter(x=>(x.target||'').trim()===h.ip);
    const cur=current();
    const w=matches.includes(cur)?cur:matches[0];
    const pset=new Set(h.ports.filter(p=>p.proto==='tcp').map(p=>p.port));
    plan.push({host:h,ws:w,isNew:!w,os:osGuess(h),dupes:Math.max(0,matches.length-1),
      dc:pset.has('88')&&pset.has('389'),
      newPorts:h.ports.filter(p=>!(w&&(w.ports||[]).some(
        x=>String(x.port)===String(p.port)&&x.open))).length});
  }
  return plan;
}
function applyNmapImport(plan,createNew){
  let hostsTouched=0,portsSet=0,created=0;
  for(const row of plan){
    const h=row.host;
    let w=row.ws;
    if(!w){
      if(!createNew)continue;
      w=fresh(h.names[0]?h.names[0].split('.')[0]:h.ip);
      w.ifaces=[{name:'eth0',ip:h.ip,primary:true}];
      w.target=h.ip;
      state.workspaces.push(w);created++;
    }
    ensureMachineFields(w);
    w.lastScan={ip:h.ip,capturedAt:h.capturedAt||null,ports:h.ports.map(p=>p.port+'/'+p.proto)};
    for(const p of h.ports){
      const label=(p.note||'').trim()||[p.service,p.product,p.version].filter(Boolean).join(' ').trim();
      let e=(w.ports||[]).find(x=>String(x.port)===String(p.port));
      if(!e){e={port:String(p.port),open:true,note:label};w.ports.push(e);portsSet++}
      else{
        if(!e.open)portsSet++;e.open=true;
        // A note you typed is never overwritten. A plain nmap label is
        // replaced when the import's note extends it - that is searchmap
        // adding the CVE and the creds to the same service line.
        const cur=(e.note||'').trim();
        if(label&&(!cur||(label!==cur&&label.startsWith(cur))))e.note=label;
      }
    }
    if(h.names.length&&(!w.name||w.name===h.ip))w.name=h.names[0].split('.')[0];
    if(w.os==='unknown'&&row.os!=='unknown')w.os=row.os;
    // Kerberos and LDAP together is a strong DC signal, but it stays a
    // suggestion the user sees in the preview rather than a silent change.
    if(row.dc&&w.role!=='dc')w.role='dc';
    hostsTouched++;
  }
  save();indexTaskScope();fields();renderAll();
  return {hostsTouched,portsSet,created};
}
function handleNmapFile(file){
  const reader=new FileReader();
  reader.onload=()=>{
    let hosts;
    try{hosts=parseNmapXml(String(reader.result))}
    catch(e){notify('nmap import failed: '+e.message);return}
    if(!hosts.length){notify('nmap import: the file parsed but contains no hosts that were up');return}
    const plan=nmapImportPlan(hosts);
    const known=plan.filter(p=>!p.isNew),fresh_=plan.filter(p=>p.isNew);
    const lines=plan.map(p=>{
      const n=p.host.names[0]?' ('+p.host.names[0]+')':'';
      // Name the workspace each host lands in. Without it you cannot tell
      // which machine the scan went into, which is the whole failure above.
      return '  '+p.host.ip+n+(p.ws?'  ->  '+(p.ws.name||'unnamed'):'')
        +' — '+p.host.ports.length+' open'
        +(p.newPorts?', '+p.newPorts+' new':', nothing new')
        +(p.os!=='unknown'?', '+p.os:'')
        +(p.dc?', looks like the DC':'')
        +(p.isNew?'   [NEW WORKSPACE]':'')
        +(p.dupes?'\n      ! '+p.dupes+' other workspace(s) share this IP and will NOT be '
          +'updated — switch to the one you want before importing':'');
    });
    let msg='Import this nmap scan?\n\n'+lines.join('\n')
      +'\n\n'+known.length+' match an existing workspace.';
    let createNew=false;
    if(fresh_.length){
      msg+='\n'+fresh_.length+' host(s) have no workspace.\n\n'
        +'OK = import and CREATE workspaces for them.\n'
        +'Cancel = stop, and nothing is changed.';
      if(!confirm(msg))return;
      createNew=true;
    }else{
      if(!confirm(msg+'\n\nOK = import. Cancel = nothing is changed.'))return;
    }
    const r=applyNmapImport(plan,createNew);
    notify('nmap import: '+r.hostsTouched+' host(s), '+r.portsSet+' port(s) recorded'
      +(r.created?', '+r.created+' workspace(s) created':''));
  };
  reader.onerror=()=>notify('nmap import: could not read that file');
  reader.readAsText(file);
}

/* ═══════════════ V4: explicit credential validation ═══════════════
   Recorded by the user per credential per host. Deliberately NOT inferred from
   task completion: ticking "validate the credential" says you did the step, not
   which hosts accepted it. */
const CREDVAL_CYCLE=['untested','valid','invalid','locked'];
const CREDVAL_MARK={untested:'·',valid:'✓',invalid:'✗',locked:'!'};
const CREDVAL_TITLE={untested:'not tested',valid:'valid',invalid:'rejected',
  locked:'account locked out'};
function credKey(cr){return (cr.user||'')+'\u0000'+(cr.secret||'')}
function credVal(){
  if(!state.credVal||typeof state.credVal!=='object'||Array.isArray(state.credVal))
    state.credVal={};
  return state.credVal;
}
function getCredVal(cr,host){
  const m=credVal()[credKey(cr)];
  return (m&&m[host]&&m[host].s)||'untested';
}
function cycleCredVal(cr,host){
  const v=credVal(),k=credKey(cr);
  const next=CREDVAL_CYCLE[(CREDVAL_CYCLE.indexOf(getCredVal(cr,host))+1)%CREDVAL_CYCLE.length];
  if(!v[k])v[k]={};
  if(next==='untested')delete v[k][host];
  else v[k][host]={s:next,t:new Date().toISOString()};
  save();renderFindings();
}

/* ═══════════════ V4: consolidated AD findings dashboard ═══════════════ */
/* 2026-12-12 (v9): a jump flashes the destination card. The checklist may
   re-render after the first paint (route/shell pickers, badge pass), which
   rebuilt the card and dropped the flash on a slow render. Flash in a few
   passes so the card that is finally on screen carries it. */
function flashCard(id,open){
  let n=0;const tick=()=>{const card=document.querySelector('.task-card[data-id="'+CSS.escape(id)+'"]');
    if(card){if(open)card.classList.remove('collapsed');if(n===0)card.scrollIntoView({behavior:'smooth',block:'start'});
      card.classList.add('jump-flash');setTimeout(()=>card.classList.remove('jump-flash'),1300)}
    if(++n<5)setTimeout(tick,150)};
  setTimeout(tick,60);
}
function gotoTaskById(id){
  const hit=data.find(i=>i.id===id);
  if(!hit)return;
  // Arriving at a card means wanting to read it, so it opens; set before the
  // render so the first paint is already expanded rather than flickering.
  rememberCollapse(id,false);
  setPhase(hit.phase);
  setPage('checklist');
  flashCard(id,true);
}
const AD_PHASES=()=>[...new Set(data.filter(i=>/^AD Set:/.test(i.phase)).map(i=>i.phase))];

function renderFindings(){
  const host=$('findings-body');if(!host)return;
  const w=current();
  const out=el('div',null,'findings-wrap');

  const block=(title,sub)=>{
    const s=el('section',null,'find-block');
    s.append(el('h3',title,'find-h'));
    if(sub)s.append(el('p',sub,'muted find-sub'));
    out.append(s);return s;
  };
  const kv=(parent,label,value,cls)=>{
    const r=el('div',null,'find-kv'+(cls?' '+cls:''));
    r.append(el('span',label,'find-k'),el('span',value==null||value===''?'—':String(value),
      'find-v'+(value==null||value===''?' unknown':'')));
    parent.append(r);return r;
  };

  /* ── 1. Machines ── */
  const machines=(state.workspaces||[]).filter(m=>(m.target||'').trim());
  const dc=machines.find(m=>m.role==='dc');
  const b1=block('Machines identified',
    machines.length?machines.length+' host'+(machines.length===1?'':'s')+' with an address recorded'
    :'No target addresses recorded yet — set Target IP in the workspace config bar.');
  if(machines.length){
    const t=el('table',null,'find-table');
    const thead=el('thead'),hr=el('tr');
    ['Workspace','Address','Role','OS','Open ports'].forEach(h=>hr.append(el('th',h)));
    thead.append(hr);
    const tb=el('tbody');
    for(const m of machines){
      const tr=el('tr',null,m.role==='dc'?'is-dc':null);
      const open=(m.ports||[]).filter(p=>p.open).map(p=>p.port);
      tr.append(el('td',m.name||'(unnamed)'),el('td',m.target,'mono'),
        el('td',ROLES[m.role]||'—'),el('td',OSES[m.os]||'—'),
        el('td',open.length?open.join(', '):'none recorded','mono'));
      tb.append(tr);
    }
    t.append(thead,tb);
    const wrap=el('div',null,'find-table-wrap');wrap.append(t);
    b1.append(wrap);
  }

  /* ── 2. Domain & DC ── */
  const b2=block('Domain and domain controller');
  kv(b2,'Domain',(w.domain||'').trim(),(w.domain||'').trim()?'confirmed':'');
  kv(b2,'Domain controller',dc?((dc.name||'(unnamed)')+' @ '+dc.target):'',dc?'confirmed':'');
  if(!dc)kv(b2,'Note','No host is marked Role = AD · DC, so $DC_IP will not fill in.','warn');

  /* ── 3. Credentials ── */
  const creds=(state.loot&&state.loot.creds)||[];
  const b3=block('Credential validation',creds.length
    ? 'Recorded per host, by you — click a cell to cycle not tested → valid → '
      +'rejected → locked out. This is a record of what you observed, not an '
      +'inference from which tasks you ticked off.'
    : 'No credentials in Loot yet.');
  if(creds.length){
    const thead=el('thead'),hr=el('tr');
    ['#','Credential','Type','Found on'].forEach(h=>hr.append(el('th',h)));
    for(const m of machines)hr.append(el('th',m.name||m.target,'cv-col'));
    thead.append(hr);
    const tb=el('tbody');
    creds.forEach((cr,n)=>{
      const tr=el('tr');
      tr.append(el('td',String(n+1)),
        el('td',(cr.user||'?')+' : '+(cr.secret?'•'.repeat(Math.min(10,cr.secret.length)):'—'),'mono'),
        el('td',cr.kind||cr.type||'password'),
        el('td',cr.machine||cr.source||'— unattached'));
      for(const m of machines){
        const host=m.name||m.target;
        const s=getCredVal(cr,host);
        const td=el('td',null,'cv-cell');
        const btn=el('button',CREDVAL_MARK[s],'cv-btn cv-'+s);
        btn.title=(cr.user||'?')+' on '+host+': '+CREDVAL_TITLE[s]+' (click to change)';
        btn.onclick=()=>cycleCredVal(cr,host);
        td.append(btn);tr.append(td);
      }
      tb.append(tr);
    });
    const t2=el('table',null,'find-table');t2.append(thead,tb);
    const wrap=el('div',null,'find-table-wrap');wrap.append(t2);
    b3.append(wrap);
    const anyRec=creds.some(cr=>machines.some(m=>getCredVal(cr,m.name||m.target)!=='untested'));
    if(!anyRec)b3.append(el('p','Nothing recorded yet — no credential has been '
      +'marked valid or rejected against any host.','muted find-bucket-note'));
  }

  /* ── 0. Exam score and clock ── */
  const sc=examScore(), clk=examClock();
  const b0=block('Exam score and clock',
    'Scored out of 100 with a pass at '+EXAM_PASS+'. Points come from the flags you '
    +'tick as captured on each machine, so keep those honest.');
  if(sc.max){
    const thead=el('thead'),hr=el('tr');
    ['Machine','Type','Local','Root / admin','Points'].forEach(h=>hr.append(el('th',h)));
    thead.append(hr);
    const tb=el('tbody');
    for(const {m,p} of sc.rows){
      const o=m.owned||{};
      const tr=el('tr',null,p.got===p.max?'is-dc':null);
      tr.append(el('td',m.name||'(unnamed)'),el('td',p.note),
        el('td',o.user?'✓':'—'),el('td',o.root?'✓':'—'),
        el('td',p.got+' / '+p.max,p.got?'ok':''));
      tb.append(tr);
    }
    const t=el('table',null,'find-table');t.append(thead,tb);
    const wr=el('div',null,'find-table-wrap');wr.append(t);b0.append(wr);

    const pct=Math.min(100,Math.round(100*sc.got/100));
    const bar=el('div',null,'score-bar');
    const fill=el('div',null,'score-fill'+(sc.got>=EXAM_PASS?' pass':''));
    fill.style.width=pct+'%';
    const mark=el('div',null,'score-pass-mark');mark.style.left=EXAM_PASS+'%';
    bar.append(fill,mark);
    b0.append(bar);
    kv(b0,'Recorded points',sc.got+' of 100'
      +(sc.got>=EXAM_PASS?' — above the pass mark':' — '+(EXAM_PASS-sc.got)+' short of '+EXAM_PASS),
      sc.got>=EXAM_PASS?'ok':'warn');
    kv(b0,'Available on the machines listed',sc.max+' points');
  }else{
    b0.append(el('p','No machines with an address yet, so there is nothing to score.',
      'muted find-bucket-note'));
  }
  // clock removed on request; score stays
  const row=el('div',null,'find-kv');
  row.append(el('span','Exam clock','find-k'));
  const cv=el('span',null,'find-v');
  if(false&&clk){
    const over=clk.leftMs<0;
    cv.append(el('span',(over?'OVER by ':'')+clk.label+(over?'':' remaining'),
      over?'warn-text':''));
    const stop=el('button','Clear','decision-btn');stop.onclick=clearExamClock;
    cv.append(document.createTextNode('  '),stop);
  }else{
    const go=el('button','Start '+EXAM_HOURS+'h clock','decision-btn st-done_find');
    go.onclick=startExamClock;cv.append(go);
  }
  row.append(cv);b0.append(row);
  if(false&&clk){
    kv(b0,'Started',new Date(clk.start).toLocaleString());
    const live=sc.rows.filter(r=>r.p.got<r.p.max).length;
    if(live&&clk.leftMs>0){
      const perBox=(clk.leftMs/3600000)/live;
      kv(b0,'Budget per unfinished machine',
        perBox.toFixed(1)+' h across '+live+' machine(s)',perBox<1.5?'warn':'');
    }
    if(clk.elapsedH>0){
      kv(b0,'Points per hour so far',(sc.got/Math.max(clk.elapsedH,0.1)).toFixed(1));
    }
  }

  /* ── 3b. Where you are, and what is next ── */
  const bNow=block('Where you are');
  const stepped=data.filter(i=>i.step&&/^AD Set:/.test(i.phase));
  const nextStep=stepped.filter(i=>!isClosed(chk(w,i.id).status))
    .sort((a,b)=>(a.step||0)-(b.step||0))[0];
  kv(bNow,'Active workspace',(w.name||'(unnamed)')+((w.target||'').trim()?' · '+w.target.trim():''));
  kv(bNow,'Current AD phase',nextStep?('Phase '+nextStep.step+' — '+nextStep.title)
    :(stepped.length?'All phases closed':'—'),nextStep?'':'ok');
  // The next task that is actually actionable on THIS host, services considered.
  const openP=openPortSet(w);
  const actionable=data.filter(i=>{
    if(isClosed(chk(w,i.id).status))return false;
    if(i.kind==='reference')return false;
    if(i.conditional)return false;
    const req=requiredPorts(i);
    if(req&&openP.size&&!req.some(p=>openP.has(p)))return false;
    return true;
  });
  const nextTask=actionable[0];
  if(nextTask){
    const r=el('div',null,'find-kv');
    r.append(el('span','Next relevant task','find-k'));
    const btn=el('button',nextTask.title+'  ('+shortLabel(nextTask.phase)+')','find-task-link');
    btn.onclick=()=>gotoTaskById(nextTask.id);
    const vv=el('span',null,'find-v');vv.append(btn);
    r.append(vv);bNow.append(r);
  }else{
    kv(bNow,'Next relevant task','Nothing outstanding for this host','ok');
  }
  kv(bNow,'Outstanding on this host',actionable.length,actionable.length?'warn':'ok');

  /* ── 3c. Host-specific progress, per workspace ── */
  const hostTasks=data.filter(i=>i.scope!=='domain'&&i.kind!=='reference');
  const domainTasks=data.filter(i=>i.scope==='domain');
  const bHost=block('Progress per host',
    'Host-specific tasks only. Domain-wide tasks are tracked once for the whole '
    +'domain and are listed separately below, so they are not repeated per machine.');
  {
    const thead=el('thead'),hr=el('tr');
    ['Workspace','Address','Role','Closed','Findings','Blocked'].forEach(h=>hr.append(el('th',h)));
    thead.append(hr);
    const tb=el('tbody');
    for(const m of (machines.length?machines:[w])){
      const closed=hostTasks.filter(i=>isClosed(chk(m,i.id).status)).length;
      const finds=hostTasks.filter(i=>chk(m,i.id).status==='done_find').length;
      const blk=hostTasks.filter(i=>chk(m,i.id).status==='blocked').length;
      const tr=el('tr',null,m===w?'is-dc':null);
      tr.append(el('td',m.name||'(unnamed)'),el('td',m.target||'—','mono'),
        el('td',ROLES[m.role]||'—'),
        el('td',closed+' / '+hostTasks.length),
        el('td',String(finds),finds?'ok':''),
        el('td',String(blk)));
      tb.append(tr);
    }
    const t=el('table',null,'find-table');t.append(thead,tb);
    const wr=el('div',null,'find-table-wrap');wr.append(t);
    bHost.append(wr);
    const dClosed=domainTasks.filter(i=>isClosed(chk(w,i.id).status)).length;
    kv(bHost,'Domain-wide tasks (tracked once)',dClosed+' / '+domainTasks.length+' closed');
  }

  /* ── 4. The check ledger: findings vs nothing vs outstanding ── */
  const LEDGER_KEY='oscp-atlas-ledger-scope';
  let ledgerScope='ad';
  try{ledgerScope=localStorage.getItem(LEDGER_KEY)||'ad'}catch(e){}
  const phases=ledgerScope==='all'
    ? [...new Set(data.map(i=>i.phase))]
    : AD_PHASES();
  const adItems=data.filter(i=>phases.includes(i.phase));
  const buckets={done_find:[],done_none:[],done:[],review:[],blocked:[],na:[],working:[],todo:[]};
  for(const i of adItems){
    const s=chk(w,i.id).status;
    (buckets[s]||buckets.todo).push(i);
  }
  const ledger=[
    ['Findings identified','done_find','Confirmed facts — evidence recorded.'],
    ['Completed, no findings','done_none','Ran cleanly and the answer was "nothing here". Also a result.'],
    ['Completed','done','Marked complete without a findings distinction.'],
    ['Requires review','review','Ambiguous or unverified — these are assumptions, not facts.'],
    ['Blocked','blocked','Could not run. Fix the prerequisite.'],
    ['Not applicable','na','Consciously ruled out for this target set.'],
    ['In progress','working',null],
    ['Outstanding','todo','Not started.'],
  ];
  const b4=block(ledgerScope==='all'?'Full check ledger':'AD check ledger',
    adItems.length+' tasks across '+phases.length+' phases. Click any task to jump to it.');
  {
    const sw=el('div',null,'ledger-scope');
    for(const [v,lab] of [['ad','AD set only'],['all','Whole curriculum']]){
      const b=el('button',lab,'ledger-scope-btn'+(ledgerScope===v?' active':''));
      b.onclick=()=>{try{localStorage.setItem(LEDGER_KEY,v)}catch(e){}renderFindings()};
      sw.append(b);
    }
    b4.append(sw);
  }
  for(const [label,key,note] of ledger){
    const list=buckets[key];
    if(!list.length)continue;
    const d=document.createElement('details');
    d.className='find-bucket st-'+key;
    if(key==='done_find'||key==='review'||key==='blocked')d.open=true;
    const sm=document.createElement('summary');
    sm.append(el('span',label,'find-bucket-label'),el('span',String(list.length),'find-bucket-n'));
    d.append(sm);
    if(note)d.append(el('p',note,'muted find-bucket-note'));
    const ul=el('ul',null,'find-task-list');
    for(const i of list){
      const li=el('li');
      const a=el('button',(i.step?'Phase '+i.step+' · ':'')+i.title,'find-task-link');
      a.onclick=()=>gotoTaskById(i.id);
      li.append(a);
      const ev=(chk(w,i.id).note||'').trim();
      if(ev)li.append(el('p',ev.length>220?ev.slice(0,220)+'…':ev,'find-evidence'));
      ul.append(li);
    }
    d.append(ul);
    b4.append(d);
  }

  /* ── 4b. Evidence, broken down by box ── */
  const bEv=block('Evidence by machine',
    'Everything you recorded, per host: the notes you wrote and the command output '
    +'you kept. Domain-wide work is listed once at the end rather than repeated.');
  {
    let anyEv=false;
    // Any workspace that HOLDS evidence, not just ones with an address set -
    // otherwise work recorded before you filled in the target IP is invisible
    // here, which is exactly when you would go looking for it.
    const hasEvidence=m=>data.some(i=>{
      if(i.scope==='domain')return false;
      const c=(m.checks||{})[i.id];
      return !!c&&(((c.note||'').trim())||Object.values(c.out||{}).some(v=>(v||'').trim()));
    });
    const hostList=[...new Set([
      ...machines,
      ...(state.workspaces||[]).filter(hasEvidence),
      ...(machines.length?[]:[w]),
    ])];
    for(const m of hostList){
      const rows=[];
      for(const i of data){
        if(i.scope==='domain')continue;
        const c=chk(m,i.id);
        const note=(c.note||'').trim();
        const outs=c.out||{};
        const keys=Object.keys(outs).filter(k=>(outs[k]||'').trim());
        if(!note&&!keys.length)continue;
        rows.push({i,c,note,outs,keys});
      }
      const det=document.createElement('details');
      det.className='ev-box';
      if(rows.length)anyEv=true;
      const sm=document.createElement('summary');
      sm.className='ev-box-head';
      sm.append(el('span',(m.name||'(unnamed)')
        +((m.target||'').trim()?' · '+m.target.trim():''),'ev-box-name'));
      sm.append(el('span',rows.length?rows.length+' task'+(rows.length===1?'':'s')+' with evidence'
        :'nothing recorded','ev-box-count'+(rows.length?'':' empty')));
      det.append(sm);
      if(rows.length){
        for(const r of rows){
          const blk=el('div',null,'ev-item');
          const t=el('button',r.i.title,'find-task-link');
          t.onclick=()=>gotoTaskById(r.i.id);
          const hd=el('div',null,'ev-item-head');
          hd.append(t,el('span',STATUS_LABELS[r.c.status]||r.c.status,
            'status-pill '+r.c.status));
          blk.append(hd);
          if(r.note)blk.append(el('p',r.note,'ev-note'));
          for(const k of r.keys.sort((a,b)=>a-b)){
            const pre=el('pre',null,'ev-out');
            pre.textContent=evidenceCommand(r.c,r.i,k,m)+'\n'+(r.outs[k]||'').trim();
            blk.append(pre);
          }
          det.append(blk);
        }
      }
      bEv.append(det);
    }
    // domain-wide evidence, recorded once
    const domRows=[];
    for(const i of data){
      if(i.scope!=='domain')continue;
      const c=chk(w,i.id);
      const note=(c.note||'').trim();
      const keys=Object.keys(c.out||{}).filter(k=>((c.out||{})[k]||'').trim());
      if(note||keys.length)domRows.push({i,c,note,keys});
    }
    if(domRows.length){
      anyEv=true;
      const det=document.createElement('details');
      det.className='ev-box ev-box-domain';
      const sm=document.createElement('summary');
      sm.className='ev-box-head';
      sm.append(el('span','Domain-wide','ev-box-name'),
        el('span',domRows.length+' task'+(domRows.length===1?'':'s')+' with evidence','ev-box-count'));
      det.append(sm);
      for(const r of domRows){
        const blk=el('div',null,'ev-item');
        const t=el('button',r.i.title,'find-task-link');
        t.onclick=()=>gotoTaskById(r.i.id);
        const hd=el('div',null,'ev-item-head');
        hd.append(t,el('span',STATUS_LABELS[r.c.status]||r.c.status,'status-pill '+r.c.status));
        blk.append(hd);
        if(r.note)blk.append(el('p',r.note,'ev-note'));
        for(const k of r.keys.sort((a,b)=>a-b)){
          const pre=el('pre',null,'ev-out');
          pre.textContent=evidenceCommand(r.c,r.i,k,null)+'\n'+r.c.out[k].trim();
          blk.append(pre);
        }
        det.append(blk);
      }
      bEv.append(det);
    }
    if(!anyEv)bEv.append(el('p','No evidence recorded yet. Notes and saved command '
      +'output appear here, grouped by the machine they came from.','muted find-bucket-note'));
  }

  /* ── 5. Confirmed vs assumed ── */
  const b5=block('Confirmed vs unverified',
    'What you can state as fact, and what is still an assumption.');
  kv(b5,'Confirmed findings',buckets.done_find.length+buckets.done_none.length,'ok');
  kv(b5,'Unverified / needs review',buckets.review.length+buckets.working.length,
    (buckets.review.length+buckets.working.length)?'warn':'');
  kv(b5,'Not yet checked',buckets.todo.length,buckets.todo.length?'warn':'ok');
  kv(b5,'Blocked',buckets.blocked.length,buckets.blocked.length?'warn':'');
  const evCount=adItems.filter(i=>(chk(w,i.id).note||'').trim()).length;
  kv(b5,'Tasks with evidence recorded',evCount+' of '+adItems.length);

  host.replaceChildren(out);
}

function renderSummary(){
  const body=$('summary-body');if(!body)return;
  const w=current();
  const counts={done:0,working:0,blocked:0,todo:0};
  for(const i of data)counts[chk(w,i.id).status]++;
  const total=data.length;
  const pct=total?Math.round(counts.done/total*100):0;

  body.replaceChildren();

  const SS_KEY='oscp-atlas-sum-open';
  let ssState={};
  try{ssState=JSON.parse(localStorage.getItem(SS_KEY)||'{}')}catch(e){}
  const sumSec=(key,title,defaultOpen)=>{
    const d=document.createElement('details');
    d.className='page-section sum-section';
    if(ssState[key]!==undefined?ssState[key]:defaultOpen!==false)d.open=true;
    const s=document.createElement('summary');
    s.className='page-section-head';s.textContent=title;
    d.append(s);
    d.ontoggle=()=>{ssState[key]=d.open;try{localStorage.setItem(SS_KEY,JSON.stringify(ssState))}catch(e){}};
    return d;
  };

  // Overall
  const overall=sumSec('overview','Overview');
  const row=el('div',null,'sum-overall');
  const big=el('div',null,'sum-bignum');big.append(document.createTextNode(pct+'%'),el('small',w.name+' — COMPLETE'));
  row.append(big);
  const chips=el('div',null,'sum-chips');
  for(const [k,label] of [['done','Done'],['working','In progress'],['blocked','Blocked'],['todo','To do']]){
    const chip=el('div',null,'sum-chip '+k);
    chip.append(el('b',''+counts[k]),el('span',label));
    chips.append(chip);
  }
  row.append(chips);
  overall.append(row);
  body.append(overall);

  // Per-phase progress
  const phaseOrder=phaseOrderList();
  const phaseSec=sumSec('phases','Progress by phase');
  for(const p of phaseOrder){
    const done=data.filter(i=>i.phase===p&&isDone(chk(w,i.id).status)).length;
    const tot=data.filter(i=>i.phase===p).length;
    const pr=el('div',null,'phase-row');
    const name=el('div',shortLabel(p),'pr-name');name.onclick=()=>gotoCheck(p);
    const barWrap=el('div',null,'pr-bar');
    const fill=el('i',null,done===tot&&tot>0?'full':'');fill.style.width=(tot?done/tot*100:0)+'%';
    barWrap.append(fill);
    pr.append(name,barWrap,el('div',done+'/'+tot,'pr-count'));
    phaseSec.append(pr);
  }
  body.append(phaseSec);

  // Blocked items
  const blocked=data.filter(i=>chk(w,i.id).status==='blocked');
  if(blocked.length){
    const sec=sumSec('blocked','⛔ Blocked — needs attention ('+blocked.length+')');
    for(const i of blocked){
      const it=el('div',null,'sum-list-item');it.onclick=()=>gotoCheck(i.phase);
      it.append(el('span',shortLabel(i.phase),'sli-phase'),el('span',i.title,'sli-title'));
      sec.append(it);
    }
    body.append(sec);
  }

  // In-progress items
  const working=data.filter(i=>chk(w,i.id).status==='working');
  if(working.length){
    const sec=sumSec('working','◐ In progress ('+working.length+')');
    for(const i of working){
      const it=el('div',null,'sum-list-item');it.onclick=()=>gotoCheck(i.phase);
      it.append(el('span',shortLabel(i.phase),'sli-phase'),el('span',i.title,'sli-title'));
      sec.append(it);
    }
    body.append(sec);
  }

  // Completed items
  const doneItems=data.filter(i=>isDone(chk(w,i.id).status));
  const sec=sumSec('done','✓ Completed ('+doneItems.length+')');
  if(!doneItems.length)sec.append(el('p','Nothing marked complete yet.','muted'));
  for(const i of doneItems){
    const it=el('div',null,'sum-list-item');it.onclick=()=>gotoCheck(i.phase);
    it.append(el('span',shortLabel(i.phase),'sli-phase'),el('span',i.title,'sli-title'));
    sec.append(it);
  }
  body.append(sec);
}

/* ---------- Workbook page ---------- */
let wbDragIdx=null;
function renderWorkbook(){
  const body=$('workbook-body');if(!body)return;
  body.replaceChildren();

  const w0=current();
  ensureMachineFields(w0);

  // Collapsible section helper — remembers open/closed per key
  const WB_OPEN_KEY='oscp-atlas-wb-open';
  let wbOpenState={};
  try{wbOpenState=JSON.parse(localStorage.getItem(WB_OPEN_KEY)||'{}')}catch(e){}
  function collapsible(key,title,defaultOpen){
    const d=document.createElement('details');
    d.className='wb-collapsible';
    if(wbOpenState[key]!==undefined?wbOpenState[key]:defaultOpen!==false)d.open=true;
    const s=document.createElement('summary');
    s.className='wb-collapse-head';
    s.innerHTML=title;
    d.append(s);
    d.ontoggle=()=>{wbOpenState[key]=d.open;try{localStorage.setItem(WB_OPEN_KEY,JSON.stringify(wbOpenState))}catch(e){}};
    return d;
  }

  // ---- Machines: switch, rename, classify, delete ----
  // Wrapper div (not collapsible itself — each group gets its own collapsible)
  const machSec=el('div');

  // Colour machines by the networks their interfaces sit in. A box on two
  // networks shows both chips — that is the pivot candidate.
  state.workspaces.forEach(ensureMachineFields);
  const nets=[...new Set(state.workspaces.flatMap(machineNets))];
  if(nets.length>1){
    const legend=el('div',null,'net-legend');
    legend.append(el('span','Networks','tf-label'));
    nets.forEach((n,ni)=>{
      const chip=el('span',n+'.0/24','net-chip net-'+(ni%6));
      legend.append(chip);
    });
    machSec.append(legend);
  }

  // Group machines by role: Standalones together, AD Set together
  const ROLE_GROUP={standalone:'Standalone machines',member:'AD Set',dc:'AD Set'};
  const ROLE_ORDER=['Standalone machines','AD Set'];
  const order=[];
  const buckets={};
  state.workspaces.forEach((m,idx)=>{
    ensureMachineFields(m);
    const k=ROLE_GROUP[m.role]||'Standalone machines';
    if(!buckets[k]){buckets[k]=[];order.push(k)}
    buckets[k].push(idx);
  });
  // Sort order to match the canonical OSCP order
  order.sort((a,b)=>ROLE_ORDER.indexOf(a)-ROLE_ORDER.indexOf(b));

  const grid=el('div',null,'wb-machines');
  const renderTile=idx=>{
    const w=state.workspaces[idx];
    ensureMachineFields(w);
    const myNets=machineNets(w);
    const nk=netOf(w.target);
    const ni=nets.indexOf(nk);
    const done=data.filter(i=>isDone(chk(w,i.id).status)).length;
    const flags=Object.values(w.checks).filter(c=>c&&c.flagged).length;
    const pct=data.length?Math.round(done/data.length*100):0;
    const openPorts=(w.ports||[]).filter(p=>p.open).length;
    const credCount=((state.loot&&state.loot.creds)||[]).filter(c=>(c.machine||c.source)===w.name).length;
    /* 2026-12-12 (v9): a tile where every scoring flag for its role is
       captured gets the wb-owned class - the whole tile outline + background
       go green, not just the badge, so at a glance you can see which boxes
       are in the bag. Standalone needs both local.txt and proof.txt; member
       needs proof.txt; DC needs proof.txt (same rule as lootSlotPoints). */
    const roleDone = (
      w.role==='standalone' ? (w.owned?.user && w.owned?.root) :
      w.role==='member'     ? !!w.owned?.root :
      w.role==='dc'         ? !!w.owned?.root :
                              (w.owned?.user || w.owned?.root));
    const tile=el('div',null,'wb-machine'+(idx===state.active?' active':'')+' role-'+w.role
      +(roleDone?' wb-owned':'')+(nk?' net-'+(ni%6):''));

    // Drag to reorder machines (via the grip handle so inputs stay usable).
    tile.ondragover=(e)=>{if(wbDragIdx!==null){e.preventDefault();e.dataTransfer.dropEffect='move';if(wbDragIdx!==idx)tile.classList.add('drag-over')}};
    tile.ondragleave=()=>tile.classList.remove('drag-over');
    tile.ondrop=(e)=>{
      e.preventDefault();tile.classList.remove('drag-over');
      if(wbDragIdx===null||wbDragIdx===idx)return;
      const activeWs=state.workspaces[state.active];
      const moved=state.workspaces[wbDragIdx];
      const targetWs=state.workspaces[idx];
      state.workspaces.splice(wbDragIdx,1);
      state.workspaces.splice(state.workspaces.indexOf(targetWs),0,moved);
      state.active=state.workspaces.indexOf(activeWs);
      wbDragIdx=null;save();fields();
    };

    const top=el('div',null,'wb-m-top');
    const nameRow=el('div',null,'wb-name-row');
    const grip=el('span','⠿','wb-grip');
    grip.title='Drag to reorder';
    grip.draggable=true;
    grip.ondragstart=(e)=>{wbDragIdx=idx;e.dataTransfer.effectAllowed='move';e.dataTransfer.setData('text/plain',String(idx));tile.classList.add('dragging')};
    grip.ondragend=()=>tile.classList.remove('dragging');
    // Reliable move buttons (swap with the previous/next machine in the list)
    const moveBy=(dir)=>{
      const j=idx+dir;
      if(j<0||j>=state.workspaces.length)return;
      const activeWs=state.workspaces[state.active];
      const tmp=state.workspaces[idx];state.workspaces[idx]=state.workspaces[j];state.workspaces[j]=tmp;
      state.active=state.workspaces.indexOf(activeWs);
      save();fields();
    };
    const up=el('button','◀','wb-move');up.title='Move earlier';up.onclick=()=>moveBy(-1);up.disabled=idx===0;
    const dn=el('button','▶','wb-move');dn.title='Move later';dn.onclick=()=>moveBy(1);dn.disabled=idx===state.workspaces.length-1;
    nameRow.append(grip,el('h3',w.name),up,dn);
    top.append(nameRow);
    const badges=el('div',null,'wb-badges');
    for(const n of myNets){
      badges.append(el('span',n+'.0/24','wb-net net-'+(nets.indexOf(n)%6)));
    }
    if(myNets.length>1)badges.append(el('span','DUAL-HOMED','wb-dual'));
    badges.append(el('span',ROLES[w.role]||ROLES.standalone,'wb-role role-'+w.role));
    if(w.os&&w.os!=='unknown')badges.append(el('span',OSES[w.os],'wb-os'));
    /* 2026-12-12 (v9): admin label follows the OS - SYSTEM on Windows, ROOT
       on Linux. Keeps the terminology matching what the user says when they
       type whoami. */
    if(w.owned&&w.owned.user)badges.append(el('span','USER','wb-own user'));
    if(w.owned&&w.owned.root)badges.append(el('span',w.os==='windows'?'SYSTEM':'ROOT','wb-own root'));
    top.append(badges);
    tile.append(top);

    /* 2026-12-12 (v9): flag-slots per box. Pasting the flag string flips
       owned.user / owned.root via setFlag(); the tile's wb-owned class flips
       on the next render. Each row: a short "label · pts" line above its input,
       so column widths are predictable and nothing wraps or misaligns. */
    const flagRows=el('div',null,'wb-flags');
    for(const [type,label] of [['local.txt','local.txt'],['proof.txt','proof.txt']]){
      const pts=lootSlotPoints(w,type);
      const r=el('div',null,'wb-flag-row'+(pts?'':' wb-flag-zero'));
      const lab=el('label',label+' · '+(pts?pts+' pt'+(pts>1?'s':''):'for the report'),'wb-flag-lab');
      const inp=el('input','','wb-flag-in');
      inp.type='text';inp.placeholder='paste the flag string';
      inp.spellcheck=false;
      const f=lootFlag(w,type);
      if(f&&f.value){inp.value=f.value;r.classList.add('wb-flag-done')}
      inp.setAttribute('aria-label',w.name+' '+label);
      inp.onchange=()=>{setFlag(w,type,inp.value)};
      r.append(lab,inp);
      flagRows.append(r);
    }
    tile.append(flagRows);

    // Interfaces — a dual-homed box is the whole reason pivoting works, so
    // every address it answers on is recorded here, not just one.
    const ifWrap=el('div',null,'wb-ifaces');
    w.ifaces.forEach((f,fi)=>{
      const row=el('div',null,'wb-if-row'+(f.primary?' primary':''));
      const nm=el('input');
      nm.className='wb-if-name';
      nm.placeholder='eth0';
      nm.value=f.name||'';
      nm.setAttribute('aria-label','Interface name');
      nm.oninput=()=>{f.name=nm.value;save()};

      const ip=el('input');
      ip.className='wb-if-ip';
      ip.placeholder='10.10.10.x';
      ip.value=f.ip||'';
      ip.setAttribute('aria-label','Address for '+(f.name||'interface'));
      ip.oninput=()=>{
        f.ip=ip.value;
        if(f.primary){
          w.target=ip.value;
          if(idx===state.active){const t=$('target');if(t)t.value=ip.value}
        }
        save();
      };
      ip.onblur=()=>renderWorkbook();   // recolour by subnet once typing stops

      row.append(nm,ip);

      const star=el('button',f.primary?'★':'☆','wb-if-star');
      star.title=f.primary?'Primary — this is what $IP uses':'Make this the primary address';
      star.onclick=()=>{
        w.ifaces.forEach(x=>{x.primary=false});
        f.primary=true;
        w.target=f.ip||'';
        save();fields();
      };
      row.append(star);

      if(w.ifaces.length>1){
        const rm=el('button','✕','wb-if-rm');
        rm.title='Remove this interface';
        rm.onclick=()=>{
          const wasPrimary=f.primary;
          w.ifaces.splice(fi,1);
          if(wasPrimary&&w.ifaces.length){w.ifaces[0].primary=true;w.target=w.ifaces[0].ip||''}
          save();fields();
        };
        row.append(rm);
      }
      ifWrap.append(row);
    });
    const addIf=el('button','+ interface','wb-if-add');
    addIf.onclick=()=>{w.ifaces.push({name:'',ip:'',primary:false});save();renderWorkbook()};
    ifWrap.append(addIf);
    tile.append(ifWrap);

    const subs=(w.subnets||[]).filter(s=>s.cidr).length;
    tile.append(el('div',pct+'% · '+openPorts+' ports · '+credCount+' cred'+(credCount===1?'':'s')+' · '+subs+' subnets · '+flags+' flagged','wb-meta'));
    const bar=el('div',null,'wb-mini-bar');const fi=el('i');fi.style.width=pct+'%';bar.append(fi);
    tile.append(bar);

    const acts=el('div',null,'wb-m-acts');
    const sw=el('button',idx===state.active?'Active':'Switch to','wb-m-btn'+(idx===state.active?' on':''));
    sw.onclick=e=>{e.stopPropagation();state.active=idx;save();fields()};
    const ren=el('button','Rename','wb-m-btn');
    ren.onclick=e=>{
      e.stopPropagation();
      const n=prompt('Machine name',w.name);
      if(n&&n.trim()){
        const was=w.name,now=n.trim();
        // The loot refers to machines by name. Renaming the box without
        // renaming its credentials strands them under a name nothing matches.
        for(const c of ((state.loot&&state.loot.creds)||[])){
          for(const k of ['machine','source','works'])if(c[k]===was)c[k]=now;
        }
        w.name=now;save();fields();
      }
    };
    const del=el('button','Delete','wb-m-btn danger');
    del.onclick=e=>{
      e.stopPropagation();
      if(state.workspaces.length<2){alert('This is your only machine — add another before deleting this one.');return}
      const n=data.filter(i=>isDone(chk(w,i.id).status)).length;
      if(!confirm('Delete "'+w.name+'"?\n\nThis removes its '+n+' completed check(s), notes, ports and saved command output.\nThis cannot be undone.'))return;
      state.workspaces.splice(idx,1);
      if(state.active>=state.workspaces.length)state.active=state.workspaces.length-1;
      save();fields();
    };
    // Colour: a small swatch on the machine's own tile (was a top-bar field
    // that only coloured the active machine).
    const col=document.createElement('input');col.type='color';col.className='wb-m-color';
    col.value=w.color||'#4cc6d8';col.title='Tile colour for '+w.name;col.setAttribute('aria-label','Tile colour for '+w.name);
    col.onclick=e=>e.stopPropagation();
    col.onchange=e=>{e.stopPropagation();w.color=col.value;save();fields()};
    acts.append(sw,ren,del,col);
    tile.append(acts);

    // Apply custom colour if set — set inline so it works regardless of
    // whether the CSS attribute selector matches, and so active state shows it.
    if(w.color){
      tile.style.setProperty('--m-color',w.color);
      tile.style.borderColor=w.color;
      const strength=idx===state.active?28:16;
      tile.style.background='color-mix(in srgb,'+w.color+' '+strength+'%, var(--s-1))';
      if(idx===state.active)tile.style.boxShadow='0 0 12px color-mix(in srgb,'+w.color+' 45%, transparent)';
    }
    return tile;
  };

  // Build a collapsible section per group, or one "All machines" if ungrouped
  const renderGroup=(groupKey,indices,isAD)=>{
    const gk=isAD?'ad-set':'standalone';
    const adDomain=isAD?(indices.map(i=>((state.workspaces[i]||{}).domain||'').trim()).find(Boolean)||''):'';
    const title=isAD
      ?'🔗 AD Set ('+indices.length+' machines)'+(adDomain?' · '+adDomain:' · domain not recorded yet')
      :'🖥 Standalone Machines ('+indices.length+')';
    const sec=collapsible('grp-'+gk,title,true);
    sec.dataset.group=gk;

    if(isAD){
      const adIndices=[...indices].sort((a,b)=>{
        const ra=state.workspaces[a].role,rb=state.workspaces[b].role;
        if(ra==='dc'&&rb!=='dc')return 1;
        if(rb==='dc'&&ra!=='dc')return -1;
        return 0;
      });
      const adMachines=adIndices.map(i=>state.workspaces[i]);
      const sharedDomain=[...new Set(adMachines.map(m=>(m.domain||'').trim()).filter(Boolean))];

      // ---- SVG Network Map ----
      const mapWrap=el('div',null,'ad-map-wrap');
      const count=adMachines.length||1;
      const W=Math.max(600,count*220);
      const H=320;
      const ns='http://www.w3.org/2000/svg';
      const svg=document.createElementNS(ns,'svg');
      svg.setAttribute('viewBox','0 0 '+W+' '+H);
      svg.setAttribute('class','ad-map');
      svg.style.width='100%';svg.style.maxWidth=W+'px';

      const defs=document.createElementNS(ns,'defs');
      const filt=document.createElementNS(ns,'filter');filt.id='glow';
      const blur=document.createElementNS(ns,'feGaussianBlur');blur.setAttribute('stdDeviation','3');blur.setAttribute('result','g');
      const merge=document.createElementNS(ns,'feMerge');
      const m1=document.createElementNS(ns,'feMergeNode');m1.setAttribute('in','g');
      const m2=document.createElementNS(ns,'feMergeNode');m2.setAttribute('in','SourceGraphic');
      merge.append(m1,m2);filt.append(blur,merge);defs.append(filt);
      svg.append(defs);

      const subnetOf=m=>netOf(m.target)||(machineNets(m)[0]||'');
      const SUBNET_COLORS=['#4cc6d8','#ff8c42','#9d7bff','#3fd98a','#ff5d8f','#ffd23f'];
      const subnetList=[...new Set(adMachines.map(subnetOf))];
      const subnetColor={};
      subnetList.forEach((s,i)=>subnetColor[s]=SUBNET_COLORS[i%SUBNET_COLORS.length]);

      // Put the DC's subnet last (right side) — it reads as the objective.
      const dcNet=(()=>{const dc=adMachines.find(m=>m.role==='dc');return dc?subnetOf(dc):null})();
      const zones=subnetList.slice().sort((a,b)=>(a===dcNet?1:0)-(b===dcNet?1:0));

      // Layout: each subnet is a labelled zone laid left->right; its machines sit
      // in a row inside it. No buses, no arrows — just clean grouping.
      const NODE_W=132, ZPADX=22, ZGAP=46;
      const ZONE_TOP=44, ZONE_BOT=H-38;
      const BOX_Y=92, BOXH_M=42, BOXH_DC=52;
      const pos={}; const zoneRects=[];
      let x=ZGAP;
      for(const sn of zones){
        const members=adMachines.map((m,mi)=>({m,mi})).filter(o=>subnetOf(o.m)===sn);
        const zoneW=members.length*NODE_W+ZPADX*2;
        members.forEach((o,k)=>{pos[o.mi]=x+ZPADX+NODE_W*k+NODE_W/2});
        zoneRects.push({sn,zx:x,zoneW});
        x+=zoneW+ZGAP;
      }
      const W2=Math.max(W,x+ZGAP);
      svg.setAttribute('viewBox','0 0 '+W2+' '+H);
      svg.style.maxWidth=W2+'px';

      // Zone backgrounds + subnet header
      for(const z of zoneRects){
        const col=subnetColor[z.sn];
        const zr=document.createElementNS(ns,'rect');
        zr.setAttribute('x',z.zx);zr.setAttribute('y',ZONE_TOP);
        zr.setAttribute('width',z.zoneW);zr.setAttribute('height',ZONE_BOT-ZONE_TOP);
        zr.setAttribute('rx','12');
        zr.setAttribute('class','ad-zone');
        zr.setAttribute('stroke',col);
        zr.setAttribute('fill',col);zr.setAttribute('fill-opacity','0.05');
        svg.append(zr);
        const zl=document.createElementNS(ns,'text');
        zl.setAttribute('x',z.zx+z.zoneW/2);zl.setAttribute('y',ZONE_TOP-10);
        zl.setAttribute('class','ad-map-label');zl.setAttribute('fill',col);
        zl.textContent=(z.sn?z.sn+'.0/24':'subnet')+(z.sn===dcNet?'  ·  objective':'');
        svg.append(zl);
      }

      // Bottom note: domain + pivot warning
      if(sharedDomain.length||zones.length>1){
        const dl=document.createElementNS(ns,'text');
        dl.setAttribute('x',W2/2);dl.setAttribute('y',H-12);
        dl.setAttribute('class','ad-map-label');
        const parts=[];
        if(sharedDomain.length)parts.push('domain: '+sharedDomain.join(', '));
        if(zones.length>1)parts.push('⚠ '+zones.length+' subnets — pivot required to reach the DC');
        dl.textContent=parts.join('   ·   ');
        svg.append(dl);
      }

      // Nodes
      adMachines.forEach((m,mi)=>{
        const cx=pos[mi];
        const isDC=m.role==='dc';
        const hasUser=m.owned&&m.owned.user;
        const hasRoot=m.owned&&m.owned.root;
        const openPorts=(m.ports||[]).filter(p=>p.open);
        const credN=((state.loot&&state.loot.creds)||[]).filter(c=>(c.machine||c.source)===m.name).length;
        const color=m.color||(isDC?'#ffbe3d':'#2ad6ef');
        const boxH=isDC?BOXH_DC:BOXH_M, boxW=isDC?74:60;

        const g=document.createElementNS(ns,'g');
        g.setAttribute('class','ad-node'+(isDC?' ad-dc':''));
        g.style.cursor='pointer';
        g.onclick=()=>{state.active=adIndices[mi];save();fields()};

        if(isDC){
          const goalT=document.createElementNS(ns,'text');
          goalT.setAttribute('x',cx);goalT.setAttribute('y',ZONE_TOP+18);
          goalT.setAttribute('class','ad-step-num');
          goalT.textContent='★ GOAL';
          g.append(goalT);
        }

        const nameT=document.createElementNS(ns,'text');
        nameT.setAttribute('x',cx);nameT.setAttribute('y',BOX_Y-8);
        nameT.setAttribute('class','ad-node-name');
        nameT.textContent=m.name||'Machine '+(mi+1);
        g.append(nameT);

        /* 2026-12-12 (v9): when the box's scoring flag for its role is
           captured (member / DC = proof.txt), the map node turns green and
           keeps its glow, so the AD set map reads at a glance - green boxes
           are in the bag, coloured boxes are the remaining work. */
        const nodeRoleDone = isDC ? hasRoot : (m.role==='member' ? hasRoot : (hasUser&&hasRoot));
        const nodeColor = nodeRoleDone ? '#3fd98a' : color;
        const rect=document.createElementNS(ns,'rect');
        rect.setAttribute('x',cx-boxW/2);rect.setAttribute('y',BOX_Y);
        rect.setAttribute('width',boxW);rect.setAttribute('height',boxH);
        rect.setAttribute('rx','6');
        rect.setAttribute('class','ad-node-box'+(nodeRoleDone?' ad-node-done':''));
        rect.setAttribute('fill',nodeColor);rect.setAttribute('fill-opacity',nodeRoleDone?'0.28':'0.15');
        rect.setAttribute('stroke',nodeColor);
        if(hasRoot)rect.setAttribute('filter','url(#glow)');
        g.append(rect);

        const icon=document.createElementNS(ns,'text');
        icon.setAttribute('x',cx);icon.setAttribute('y',BOX_Y+boxH/2+6);
        icon.setAttribute('class','ad-node-icon');
        icon.textContent=isDC?'👑':'🖥';
        g.append(icon);

        let y=BOX_Y+boxH+18;
        const ipT=document.createElementNS(ns,'text');
        ipT.setAttribute('x',cx);ipT.setAttribute('y',y);
        ipT.setAttribute('class','ad-node-ip');
        ipT.textContent=m.target||'no IP';
        g.append(ipT);

        if(hasUser||hasRoot){
          y+=16;
          const badge=document.createElementNS(ns,'text');
          badge.setAttribute('x',cx);badge.setAttribute('y',y);
          badge.setAttribute('class','ad-node-owned');
          // Windows admin = SYSTEM; Linux admin = root. Matches whoami on the box.
          const adminLab = m.os==='windows' ? 'SYSTEM' : 'ROOT';
          badge.textContent=hasRoot?(adminLab+' ✓'):'USER ✓';
          badge.setAttribute('fill',hasRoot?'#3fd98a':'#ffbe3d');
          g.append(badge);
        }
        if(openPorts.length){
          y+=16;
          const pt=document.createElementNS(ns,'text');
          pt.setAttribute('x',cx);pt.setAttribute('y',y);
          pt.setAttribute('class','ad-node-ports');
          pt.textContent=openPorts.length+' ports open';
          g.append(pt);
        }
        if(credN){
          y+=16;
          const ct=document.createElementNS(ns,'text');
          ct.setAttribute('x',cx);ct.setAttribute('y',y);
          ct.setAttribute('class','ad-node-ports');
          ct.setAttribute('fill','#ffd23f');
          ct.textContent='🔑 '+credN+' cred'+(credN===1?'':'s');
          g.append(ct);
        }
        svg.append(g);
      });

      mapWrap.append(svg);
      sec.append(mapWrap);

      // Tiles follow your manual order (move buttons); only the map forces DC-right.
      const tiles=el('div',null,'wb-machines');
      indices.forEach(idx=>tiles.append(renderTile(idx)));
      sec.append(tiles);
    }else{
      const tiles=el('div',null,'wb-machines');
      indices.forEach(idx=>tiles.append(renderTile(idx)));
      sec.append(tiles);
    }
    return sec;
  };

  // Always render each group through renderGroup so the AD Set keeps its
  // network map even when it is the only group (e.g. every machine is AD).
  for(const k of order){
    const isAD=k==='AD Set';
    machSec.append(renderGroup(k,buckets[k],isAD));
  }
  machSec.append((()=>{const b=el('button','+ New machine','config-btn');b.onclick=()=>$('new').click();return b})());

  // Classification for the active machine
  const cls=el('div',null,'wb-class');
  const mkSel=(label,key,opts)=>{
    const l=el('label',null,'target-field');
    l.append(el('span',label,'tf-label'));
    const s=el('select');
    for(const [v,t] of Object.entries(opts)){const o=el('option',t);o.value=v;s.append(o)}
    s.value=w0[key];
    s.onchange=()=>{w0[key]=s.value;if(key==='role')propagateDomain(w0);save();renderWorkbook()};
    l.append(s);
    cls.append(l);
  };
  mkSel('Role (the set this box is in)','role',ROLES);
  mkSel('Operating system','os',OSES);
  const ownWrap=el('label',null,'target-field');
  ownWrap.append(el('span','Ownership','tf-label'));
  const ownRow=el('div',null,'wb-own-row');
  for(const [k,lab] of [['user','User / low-priv shell'],['root','Root / SYSTEM']]){
    const cb=el('label',null,'tick');
    const box=el('input');box.type='checkbox';box.checked=!!w0.owned[k];
    box.onchange=()=>{w0.owned[k]=box.checked;save();renderWorkbook()};
    cb.append(box,el('span',lab));
    ownRow.append(cb);
  }
  ownWrap.append(ownRow);
  cls.append(ownWrap);
  machSec.append(cls);
  body.append(machSec);

  // ---- Ports & services for the active machine ----
  const portSec=collapsible('ports','③ Open ports &amp; services — "'+w0.name+'"');
  portSec.append(el('p','Tick a port as you find it open. Ticked ports get a note field for the version banner and a jump straight to the task that enumerates that service.','muted'));

  const portOf=p=>w0.ports.find(x=>x.port===p);
  const setPort=(p,open)=>{
    const ex=portOf(p);
    if(open&&!ex)w0.ports.push({port:p,service:PORT_SERVICE[p]||'',note:'',open:true});
    else if(ex)ex.open=open;
    w0.ports=w0.ports.filter(x=>x.open||x.note);
    save();renderWorkbook();
  };

  const openList=w0.ports.filter(p=>p.open)
    .sort((a,b)=>(parseInt(a.port,10)||0)-(parseInt(b.port,10)||0));
  if(openList.length){
    const tbl=el('div',null,'port-rows');
    for(const p of openList){
      const row=el('div',null,'port-row');
      row.append(el('span',p.port,'pr-port'));
      row.append(el('span',p.service||PORT_SERVICE[p.port]||'—','pr-svc'));
      const note=el('input');
      note.placeholder='version / banner / notes';
      note.value=p.note||'';
      note.oninput=()=>{p.note=note.value;save()};
      row.append(note);
      const task=PORT_TASK[p.port];
      if(task){
        const go=el('button','Enumerate →','pr-go');
        go.title='Go to the checklist task for '+(p.service||p.port);
        go.onclick=()=>gotoTaskByTitle(task);
        row.append(go);
      }
      const rm=el('button','✕','pr-rm');
      rm.title='Mark closed';
      rm.onclick=()=>setPort(p.port,false);
      row.append(rm);
      tbl.append(row);
    }
    portSec.append(tbl);
  }else{
    portSec.append(el('p','No open ports recorded yet — tick them below as your scan comes back.','wb-empty'));
  }

  // Once a scan is recorded the full port list is just noise, so fold it away.
  const picker=document.createElement('details');
  picker.className='port-pick';
  picker.open=true;
  const pickSum=document.createElement('summary');
  pickSum.textContent=openList.length
    ? 'Add another port ('+COMMON_PORTS.length+' common ports)'
    : 'Common ports — tick what your scan found';
  picker.append(pickSum);

  const chips=el('div',null,'port-chips');
  for(const [p,svc] of COMMON_PORTS){
    const ex=portOf(p);
    const c=el('button',null,'port-chip'+(ex&&ex.open?' on':''));
    c.append(el('b',p),el('span',svc));
    c.onclick=()=>setPort(p,!(ex&&ex.open));
    chips.append(c);
  }
  picker.append(chips);

  const addRow=el('div',null,'port-add');
  const np=el('input');np.placeholder='other port, e.g. 8888';
  const ns=el('input');ns.placeholder='service';
  const nb=el('button','+ Add port','config-btn');
  nb.onclick=()=>{
    const p=np.value.trim();if(!p)return;
    const ex=portOf(p);
    if(ex)ex.open=true;
    else w0.ports.push({port:p,service:ns.value.trim(),note:'',open:true});
    save();renderWorkbook();
  };
  addRow.append(np,ns,nb);
  picker.append(addRow);
  portSec.append(picker);
  body.append(portSec);

  // ---- Subnets reachable from this machine ----
  const subSec=collapsible('subnets','④ Subnets &amp; routes — "'+w0.name+'"');
  subSec.append(el('p','Record every internal range you find on a compromised host — second NIC, routing table, ARP cache. Each one gets a ready-made Ligolo route command.','muted'));

  if(w0.subnets.length){
    const list=el('div',null,'subnet-rows');
    w0.subnets.forEach((s,si)=>{
      const row=el('div',null,'subnet-row');
      const cidr=el('input');cidr.placeholder='172.16.0.0/24';cidr.value=s.cidr||'';
      cidr.className='sn-cidr';
      cidr.oninput=()=>{s.cidr=cidr.value;save();cmd.replaceChildren(highlightCmd('sudo ip route add '+(s.cidr||'<cidr>')+' dev ligolo'))};
      const via=el('input');via.placeholder='reached via (host)';via.value=s.via||'';
      via.oninput=()=>{s.via=via.value;save()};
      const rm=el('button','✕','pr-rm');
      rm.onclick=()=>{w0.subnets.splice(si,1);save();renderWorkbook()};
      row.append(cidr,via,rm);
      const cmd=el('code',null,'cmd-code sn-cmd');
      cmd.append(highlightCmd('sudo ip route add '+(s.cidr||'<cidr>')+' dev ligolo'));
      const copy=el('button','Copy','copy-btn');
      copy.onclick=()=>copyCmd('sudo ip route add '+(s.cidr||'<cidr>')+' dev ligolo',copy);
      const cmdRow=el('div',null,'cmd-row');
      cmdRow.append(cmd,copy);
      const wrap=el('div',null,'subnet-item');
      wrap.append(row,cmdRow);
      list.append(wrap);
    });
    subSec.append(list);
  }else{
    subSec.append(el('p','No internal subnets recorded yet.','wb-empty'));
  }
  const addSub=el('button','+ Add subnet','config-btn');
  addSub.onclick=()=>{w0.subnets.push({cidr:'',via:'',note:''});save();renderWorkbook()};
  subSec.append(addSub);
  body.append(subSec);

  // Workbook scratchpad notes (per machine)
  const w=current();
  const noteSec=collapsible('notes','📝 Workbook notes — "'+w.name+'"');
  noteSec.append(el('p','Free scratchpad for this machine: milestones, next steps, things to remember. Saved with the workspace.','muted'));
  const wbNote=el('textarea');
  wbNote.className='wb-notes';
  wbNote.placeholder='e.g.  10:20 foothold via Tomcat upload · creds svc:Summer2024 · TODO: check SeImpersonate · stuck on cron escalation, revisit';
  wbNote.value=w.workbookNote||'';
  const saveWbNote=v=>{w.workbookNote=v;save()};
  wbNote.oninput=()=>saveWbNote(wbNote.value);
  const wbWrap=el('div',null,'field-expand');
  wbWrap.append(wbNote,expandBtn('Workbook notes — '+w.name,wbNote,saveWbNote));
  noteSec.append(wbWrap);
  body.append(noteSec);

  // Flagged items for active workspace
  const flagged=data.filter(i=>chk(w,i.id).flagged);
  const flagSec=collapsible('flagged','★ Flagged on "'+w.name+'" ('+flagged.length+')',flagged.length>0);
  if(!flagged.length){
    flagSec.append(el('p','No flagged items. Hit the ☆ on any checklist card to park it here so you can come back to it.','wb-empty'));
  }
  for(const i of flagged){
    const c=chk(w,i.id);
    const item=el('div',null,'wb-flag-item');
    const main=el('div',null,'wb-fi-main');
    main.append(el('div',i.phase,'wb-fi-phase'));
    const titleRow=el('div',null,'wb-fi-title');
    const dot=el('span',null,'wb-status-dot '+c.status);
    titleRow.append(dot,document.createTextNode(i.title));
    main.append(titleRow);
    if(c.note)main.append(el('div',c.note,'wb-fi-note'));
    item.append(main);
    const actions=el('div',null,'wb-fi-actions');
    const go=el('button','Go to →');go.onclick=()=>gotoCheck(i.phase);
    const unflag=el('button','Unflag');unflag.onclick=()=>toggleFlag(i.id);
    actions.append(go,unflag);
    item.append(actions);
    flagSec.append(item);
  }
  body.append(flagSec);

  // ---- Challenge saves (named snapshots) ----
  if(serverSync){
    const saveSec=collapsible('saves','💾 Challenge saves',false);
    saveSec.append(el('p','Save the entire notebook as a named challenge — exam attempts, specific labs, training sets. Load any saved challenge to restore all machines, checks, loot, and notes.','muted'));

    const saveRow=el('div',null,'save-row');
    const nameInp=el('input');nameInp.placeholder='e.g.  OSCP Exam Attempt 1';
    nameInp.value=state.notebookName||'';
    nameInp.className='save-name';
    nameInp.setAttribute('aria-label','Challenge name');
    const saveBtn=el('button','💾 Save current','config-btn save-btn');
    saveBtn.onclick=async()=>{
      const name=nameInp.value.trim();
      if(!name){nameInp.focus();return}
      saveBtn.disabled=true;saveBtn.textContent='Saving…';
      try{
        if(!await pushServer())return;
        const r=await fetch('api/saves',{method:'PUT',headers:apiHeaders(),body:JSON.stringify({name})});
        const j=await r.json();
        if(!r.ok){notify(j.error||'Save failed');return}
        notify('Saved "'+name+'"');nameInp.value='';
        renderWorkbook();
      }catch(e){notify('Save failed: '+e.message)}
      finally{saveBtn.disabled=false;saveBtn.textContent='💾 Save current'}
    };
    saveRow.append(nameInp,saveBtn);
    saveSec.append(saveRow);

    // List existing saves
    const saveList=el('div',null,'save-list');
    saveList.textContent='Loading saves…';
    saveSec.append(saveList);
    body.append(saveSec);

    // Async fetch the list
    fetch('api/saves',{headers:apiHeaders(),cache:'no-store'}).then(r=>r.json()).then(j=>{
      saveList.replaceChildren();
      const saves=j.saves||[];
      if(!saves.length){saveList.append(el('p','No saved challenges yet.','muted'));return}
      for(const s of saves){
        const row=el('div',null,'save-entry');
        const info=el('div',null,'save-info');
        info.append(el('strong',s.name));
        const meta=[];
        if(s.machines)meta.push(s.machines+' machine'+(s.machines===1?'':'s'));
        if(s.savedAt)meta.push(new Date(s.savedAt).toLocaleString());
        if(meta.length)info.append(el('span',' · '+meta.join(' · '),'muted'));
        row.append(info);
        const actions=el('div',null,'save-actions');
        const loadBtn=el('button','⬆ Load','config-btn');
        loadBtn.onclick=async()=>{
          if(!confirm('Load "'+s.name+'"? This replaces your current notebook. Make sure you\'ve saved first.'))return;
          loadBtn.disabled=true;loadBtn.textContent='Loading…';
          try{
            const r=await fetch('api/saves/load',{method:'PUT',headers:apiHeaders(),body:JSON.stringify({slug:s.slug})});
            const j=await r.json();
            if(!r.ok){notify(j.error||'Load failed');return}
            state=j.state;
            state.workspaces.forEach(w=>{w.attacker=w.attacker||'';w.domain=w.domain||''});
            state.workspaces.forEach(ensureMachineFields);
            save();fields();
            notify('Loaded "'+s.name+'"');
          }catch(e){notify('Load failed: '+e.message)}
          finally{loadBtn.disabled=false;loadBtn.textContent='⬆ Load'}
        };
        const delBtn=el('button','✕','danger-btn save-del');
        delBtn.title='Delete this save';
        delBtn.onclick=async()=>{
          if(!confirm('Permanently delete "'+s.name+'"?'))return;
          try{
            await fetch('api/saves',{method:'DELETE',headers:apiHeaders(),body:JSON.stringify({slug:s.slug})});
            renderWorkbook();
          }catch(e){notify('Delete failed: '+e.message)}
        };
        actions.append(loadBtn,delBtn);
        row.append(actions);
        saveList.append(row);
      }
    }).catch(()=>{saveList.textContent='Could not load saves (server offline?)'});
  }
}

/* ---------- Loot page ---------- */
/* Loot is split by group: the standalone boxes and the AD set are attacked
   separately, so their creds, spray lists and flags are kept apart. The group
   of a cred is the group of the box it came from; a cred with no box shows in
   both, because it could belong to either. The section for the box you are on
   comes first. */
/* 2026-12-10 (v9): Loot is now generic for any OSCP box or set. Each cred
   carries a scope (machine / domain / local) auto-set from the username and
   the box Domain field; rows merge by user+scope so a password and a hash for
   one account share a line; a dump importer (paste / file / drop) fills it from
   mimikatz, secretsdump or nxc output; the spray lists and a filled nxc spray
   panel build themselves. Nothing leaves the page. */
/* The service a cred was proven on. Free text, with the usual ones offered. */
const LOOT_VIA=['SMB 445','WinRM 5985','RDP 3389','SSH 22','MSSQL 1433','MySQL 3306','PostgreSQL 5432','FTP 21','LDAP 389','HTTP 80','HTTPS 443','local (su / runas)'];
function lootViaInput(val){
  const i=el('input',null,'loot-via-in');i.placeholder='service / port, more…';i.value=val||'';
  i.title='Every service this credential logs in to - comma separated, e.g. SMB 445, WinRM 5985, SSH 22';
  i.setAttribute('list','loot-via-list');return i;
}
/* `via` is one string, comma separated, so old states still read. */
const lootVias=c=>[...new Set(String(c.via||'').split(',').map(v=>v.trim()).filter(Boolean))];
function lootAddVia(c,v){
  v=(v||'').trim();if(!v)return;
  const vs=lootVias(c);if(vs.some(x=>x.toLowerCase()===v.toLowerCase()))return;
  vs.push(v);c.via=vs.join(', ');save();renderAll();
}
function lootRemoveVia(c,v){c.via=lootVias(c).filter(x=>x!==v).join(', ');save();renderAll()}
function lootViaList(){
  if($('loot-via-list'))return;
  const dl=document.createElement('datalist');dl.id='loot-via-list';
  LOOT_VIA.forEach(v=>{const o=document.createElement('option');o.value=v;dl.append(o)});
  document.body.append(dl);
}
const LOOT_KINDS=['password','ntlm','dcc2','net-ntlmv2','kerberoast','as-rep','shadow','key','ticket'];
const lootIsAd=m=>!!m&&(m.role==='member'||m.role==='dc');
function lootGroupOf(c){
  const n=(c.machine||c.source||'').trim();
  const m=n&&state.workspaces.find(w=>w.name===n);
  return m?(lootIsAd(m)?'ad':'sa'):'none';
}
/* What a cred shows in the Secret column: the NT half of an LM:NT pair (the
   only half anything uses), the rest as stored. The full value is copied. */
function lootShownSecret(c){
  const v=(c.secret||'').trim();
  if(/^[a-f0-9]{32}:[a-f0-9]{32}$/i.test(v))return v.split(':')[1];
  return v;
}

/* ───────── Scope: machine / domain / local, auto-set per cred ─────────
   name ends in $ → machine account; a cred whose parsed domain matches a box
   Domain field → domain-wide; everything else is local to the box it came
   from. A hand-set c.scope always wins, so the dropdown can fix a wrong guess. */
const LOOT_SCOPES=['local','domain','machine'];
function lootBoxOf(c){
  const n=(c.machine||c.source||'').trim();
  return n?state.workspaces.find(w=>w.name===n):null;
}
function autoScope(c){
  const u=(c.user||'').trim();
  if(u.endsWith('$'))return 'machine';
  const cd=(c.domain||'').trim().toLowerCase();
  if(!cd)return 'local';
  if(cd.includes('.'))return 'domain';        // an FQDN is always a domain
  // a NETBIOS name that matches any box Domain field (full or first label)
  const doms=new Set();
  state.workspaces.forEach(w=>{const d=(w.domain||'').trim().toLowerCase();if(d){doms.add(d);doms.add(d.split('.')[0])}});
  return doms.has(cd)?'domain':'local';
}
function lootScope(c){return LOOT_SCOPES.includes(c.scope)?c.scope:autoScope(c)}
/* Re-evaluate scope across the whole vault - on load and after an import -
   and fold same-user rows together. Machine accounts are machine; any user
   seen as a domain account anywhere (parsed domain matches a box domain, or
   an explicit domain row) wins, so a manual "local" row for a user the import
   found on the domain flips to domain; everything else keeps its scope or gets
   the auto one. Then exact duplicate rows (same user+scope+secret) are dropped,
   as are secrets equal to their username. */
const lootBareUser=u=>(u||'').trim().replace(/^[^\\/]+[\\/]/,'').replace(/\$$/,'');
function reconcileLootScopes(){
  const L=loot();const creds=L.creds;
  // drop secrets that are just the username
  for(let i=creds.length-1;i>=0;i--){
    const c=creds[i];const bu=lootBareUser(c.user).toLowerCase();
    if((c.kind==='password'||!c.kind)&&bu&&(c.secret||'').toLowerCase()===bu)creds.splice(i,1);
  }
  /* An NT hash with no domain from a non-DC box is a SAM entry: local, even when
     the same name (Administrator) is also a domain account, so it never folds
     into the domain row. */
  const samStyle=c=>(c.kind||c.type)==='ntlm'&&!(c.domain||'').trim()&&(lootBoxOf(c)||{}).role!=='dc';
  // users known to be domain accounts
  const domainUsers=new Set();
  for(const c of creds){
    if((c.user||'').trim().endsWith('$')||samStyle(c))continue;
    if(c.scope==='domain'||autoScope(c)==='domain')domainUsers.add(lootBareUser(c.user).toLowerCase());
  }
  for(const c of creds){
    if((c.user||'').trim().endsWith('$')){c.scope='machine';continue}
    if(c.scopeHand&&LOOT_SCOPES.includes(c.scope))continue;   // set in the Scope dropdown
    if(samStyle(c)){c.scope='local';continue}
    if(domainUsers.has(lootBareUser(c.user).toLowerCase())){c.scope='domain';continue}
    if(!LOOT_SCOPES.includes(c.scope))c.scope=autoScope(c);
  }
  // Older empty overrides meant reset. An editor snapshot marks a deliberate empty list.
  const spl=L.sprayLists||{};
  for(const [group,bases] of [[spl,L.listEditBases?.ad],[spl.__sa||{},L.listEditBases?.sa]]){
    for(const [name,value] of Object.entries(group)){
      if(typeof value==='string'&&!value.trim()&&!bases?.[name]&&!L.masterListBases?.[name])delete group[name];
    }
  }
  // hand-edits saved under the earlier list names follow the rename
  const RENAMED={'domain_users.txt':'users_domain.txt','local_users.txt':'users_local.txt',
    'domain_hashes.txt':'hashes_domain.txt','local_hashes.txt':'hashes_local.txt',
    'domain_passwords.txt':'passwords_domain.txt','local_passwords.txt':'passwords_local.txt'};
  for(const g of [spl,spl.__sa||{}])for(const [o,n] of Object.entries(RENAMED))
    if(typeof g[o]==='string'){if(g[n]==null)g[n]=g[o];delete g[o]}
  // dedupe exact rows
  const seen=new Set();
  for(let i=creds.length-1;i>=0;i--){
    const c=creds[i];
    const k=lootBareUser(c.user).toLowerCase()+'|'+(c.scope||'')+'|'+(lootShownSecret(c)||'').toLowerCase();
    if(seen.has(k)){creds.splice(i,1);continue}seen.add(k);
  }
}

/* ───────── Dump importer ─────────
   Parse a credential dump into {user, secret, kind, domain} records. Accepts
   mimikatz (sekurlsa::logonpasswords, lsadump::sam, lsadump::secrets),
   impacket secretsdump and nxc --sam / --lsa. Noise accounts and null/empty
   secrets are dropped. Everything is parsed in the browser - nothing is sent. */
const LOOT_DUMP_SKIP=/^(DWM-\d+|UMFD-\d+|LOCAL SERVICE|NETWORK SERVICE|Guest|DefaultAccount|WDAGUtilityAccount|ANONYMOUS LOGON|IUSR|Font Driver Host|Window Manager)$/i;
const LOOT_EMPTY_NT='31d6cfe0d16ae931b73c59d7e0c089c0';
function lootParseDump(text){
  const out=[];
  // A kerberos key printed as hex bytes ("0a 53 d4 ..") is not a password.
  const isHexBlob=s=>/^(?:[0-9a-f]{2} ){6,}[0-9a-f]{2}$/i.test((s||'').trim())||/^[0-9a-f]{32,}$/i.test((s||'').trim());
  const add=(user,secret,kind,domain,note)=>{
    user=(user||'').trim();secret=(secret||'').trim();domain=(domain||'').trim();
    if(!user||!secret)return;
    if(/^\(null\)$/i.test(secret))return;
    const bare=user.replace(/^\.\\/,'').replace(/\$$/,'');
    if(kind==='password'||!kind){
      if(secret.toLowerCase()===bare.toLowerCase())return;   // secret == username is noise (cloudbase-init)
      if(isHexBlob(secret))return;                            // kerberos hex key, not a password
      if(user.endsWith('$'))return;                           // machine accounts keep NTLM only
    }
    if(kind==='ntlm'){
      const parts=secret.split(':');
      const nt=parts.length>1?parts[parts.length-1]:parts[0];
      if(new RegExp('^'+LOOT_EMPTY_NT+'$','i').test(nt))return; // empty-password account
    }
    if(!user.endsWith('$')&&LOOT_DUMP_SKIP.test(bare))return;
    if(!note&&/^\? \(autologon\)/.test(user))note='autologon secret - check Winlogon DefaultUserName and DefaultDomainName before use';
    out.push({user:user.replace(/^\.\\/,''),secret,kind,domain,note});
  };
  const strip=l=>l.replace(/^(?:SMB|LDAP|WINRM|MSSQL|RDP|SSH)\s+\S+\s+\d+\s+\S+\s+/,'')
                  .replace(/^\[[+*\-!]\]\s*/,'').trim();
  // DOMAIN\user or DOMAIN/user (secretsdump NTDS / DCC2) -> [user, domain]
  const splitQual=q=>{const i=q.search(/[\\/]/);return i<0?[q,'']:[q.slice(i+1),q.slice(0,i)]};
  let mu='',md='';            // current Username / Domain inside a mimikatz block
  let lsaSecret='';           // secretsdump [*] LSA header for an unattributed plaintext
  for(const raw of String(text||'').split(/\r?\n/)){
    const l=strip(raw);
    if(!l)continue;
    let m;
    // secretsdump gives some real LSA passwords as:
    // [*] DefaultPassword / [*] _SC_service, then (Unknown User):plaintext.
    // Keep the value without guessing which account or domain owns it.
    const header=raw.trim().match(/^\[\*\]\s+(.+)$/);
    if(header){
      const name=header[1].trim();
      lsaSecret=/^DefaultPassword$/i.test(name)||/^_SC_.+/i.test(name)?name:'';
    }
    if((m=l.match(/^\(Unknown User\)\s*:\s*(.+)$/i))&&lsaSecret){
      if(/^DefaultPassword$/i.test(lsaSecret))add('? (autologon)',m[1],'password','');
      else add('? (service: '+lsaSecret.slice(4)+')',m[1],'password','',
        'LSA service secret '+lsaSecret+' - account unknown; check the service Log On account and scope before use');
      continue;
    }
    // user:rid:lm:nt:::  (secretsdump SAM / NTDS, nxc --sam)
    if((m=l.match(/^([^:\s]+):\d+:([a-f0-9]{32}):([a-f0-9]{32}):::/i))){
      const [u,dom]=splitQual(m[1]);
      add(u,m[2]+':'+m[3],'ntlm',dom);continue;
    }
    // domain cached creds (DCC2) - secretsdump writes these DOMAIN/user:$DCC2$
    if((m=l.match(/^([^:\s]+):(\$DCC2\$[^\s:]+)/i))){
      const [u,dom]=splitQual(m[1]);
      add(u,m[2],'dcc2',dom);continue;
    }
    // mimikatz logonpasswords: track Username / Domain, grab NTLM / Password
    if((m=l.match(/^\*?\s*Username\s*:\s*(.+)$/i))){mu=/^\(null\)$/i.test(m[1].trim())?'':m[1].trim();continue}
    if((m=l.match(/^\*?\s*Domain\s*:\s*(.+)$/i))){md=/^\(null\)$/i.test(m[1].trim())?'':m[1].trim();continue}
    if((m=l.match(/^\*?\s*NTLM\s*:\s*([a-f0-9]{32})$/i))){add(mu,m[1],'ntlm',md);continue}
    if((m=l.match(/^\*?\s*old\/text\s*:\s*(.+)$/i))){add(mu,m[1].trim(),'password',md,'former password (mimikatz old/text)');continue}
    if((m=l.match(/^\*?\s*(?:Password|cur\/text|text)\s*:\s*(.+)$/i))){add(mu,m[1].trim(),'password',md);continue}
    // mimikatz lsadump::sam - SAM accounts are local to the box, so clear domain
    // lsadump::sam "User : name" is local; lsadump::cache "User : DOMAIN\\name" carries its domain
    if((m=l.match(/^User\s*:\s*(.+)$/i))){const v=m[1].trim();if(/[\\/]/.test(v)){const[u,dom]=splitQual(v);mu=u;md=dom}else{mu=v;md=''}continue}
    // lsadump::cache "MsCacheV2 : <32 hex>" -> DCC2 in hashcat -m 2100 form (crack only, never passable)
    if((m=l.match(/^MsCacheV2\s*:\s*([a-f0-9]{32})$/i))){add(mu,'$DCC2$10240#'+mu+'#'+m[1],'dcc2',md);continue}
    if((m=l.match(/^Hash NTLM\s*:\s*([a-f0-9]{32})$/i))){add(mu,m[1],'ntlm',md);continue}
    // "with username : .\acct" (service secret) - attach the next secret to that
    // account, not to a row named after the service. .\user -> local, DOMAIN\user -> domain.
    const setFromAcct=acct=>{
      acct=(acct||'').trim();
      if(/^\.\\/.test(acct)){mu=acct.replace(/^\.\\/,'');md=''}
      else if(/[\\/]/.test(acct)){const[u,dom]=splitQual(acct);mu=u;md=dom}
      else{mu=acct;md=''}
    };
    // mimikatz lsadump::secrets  ("Secret : _SC_svc / service '..' with username : .\acct")
    if((m=l.match(/^Secret\s*:\s*(.+)$/i))){
      const s=m[1].trim();const wu=s.match(/with username\s*:\s*(.+)$/i);
      if(wu)setFromAcct(wu[1]);                 // attach to the service account
      else if(/^DefaultPassword$/i.test(s)){mu='? (autologon)';md=''}
      else{mu='';md=''}                         // _SC_ with no usable account -> skip its secret
      continue;
    }
    if((m=l.match(/^\s*with username\s*:\s*(.+)$/i))){setFromAcct(m[1]);continue}
    // nxc --lsa inline service secret with the account: _SC_svc:.\acct:password (rare)
    // inline autologon: DefaultPassword:value  or  DefaultPassword  value
    if((m=l.match(/^DefaultPassword[:\s]+(.+)$/i))){add('? (autologon)',m[1].trim(),'password','');continue}
    // nxc --lsa cleartext: DOMAIN\user:plaintext (not a hash line, no :::)
    if((m=l.match(/^([^:\s]+)\\([^:\s]+):([^:].*)$/))&&!/:::/.test(l)&&!/^[a-f0-9]{32}/i.test(m[3])&&!/^\$/.test(m[3])){
      add(m[2],m[3],'password',m[1]);continue;
    }
  }
  // dedupe exact (user, domain, NT-or-secret)
  const seen=new Set(),res=[];
  for(const c of out){
    const k=(c.user||'').toLowerCase()+'|'+(c.domain||'').toLowerCase()+'|'+(lootShownSecret(c)||'').toLowerCase();
    if(seen.has(k))continue;seen.add(k);res.push(c);
  }
  return res;
}
/* Fold parsed records into the vault, tagged to the box you are on, with the
   auto scope. A record that is already there (same user + scope + secret) is
   skipped, so re-importing the same dump never doubles a row. */
function lootApplyDump(text,boxName){
  const found=lootParseDump(text);
  if(!found.length){notify('No credentials recognised in that dump');return 0}
  const L=loot();
  const from=(boxName||current().name||'').trim();
  const keyOf=c=>(c.user||'').toLowerCase().replace(/\$$/,'')+'|'+lootScope(c)+'|'+(lootShownSecret(c)||'').toLowerCase();
  const have=new Set(L.creds.map(keyOf));
  const pasted=[];
  let n=0;
  for(const f of found){
    const c={user:f.user,secret:f.secret,kind:f.kind,domain:f.domain||'',
      machine:from,source:from,works:'',via:'',time:new Date().toISOString()};
    if(f.note)c.note=f.note;
    c.scope=autoScope(c);
    pasted.push(c);
    if(have.has(keyOf(c)))continue;
    have.add(keyOf(c));L.creds.push(c);n++;
  }
  reconcileLootScopes();
  // A saved list can deliberately omit a vault value. Pasting that value again
  // is an explicit restore, including when its account row was already present.
  const edited=(L.sprayLists=L.sprayLists||{});
  let restored=0;
  const appendEdited=(group,name,values)=>{
    if(group[name]==null)return;
    const lines=String(group[name]).split('\n').map(s=>s.trim()).filter(Boolean);
    const seen=new Set(lines);
    for(const value of values)if(value&&!seen.has(value)){
      lines.push(value);seen.add(value);restored++;
    }
    group[name]=lines.join('\n');
  };
  for(const groupName of ['ad','sa']){
    const subset=pasted.filter(c=>lootGroupOf(c)===groupName||lootGroupOf(c)==='none');
    const lists=sprayListsOf(subset,false);
    const group=groupName==='ad'?edited:edited.__sa||{};
    const names=groupName==='ad'?Object.keys(lists):['users_local.txt','passwords_local.txt','hashes_local.txt'];
    for(const name of names)appendEdited(group,name,lists[name]);
  }
  const master=sprayListsOf(pasted,false);
  appendEdited(edited,'user_mstr.txt',[...master['users_domain.txt'],...master['users_local.txt']]);
  appendEdited(edited,'passwords_mstr.txt',[...master['passwords_domain.txt'],...master['passwords_local.txt']]);
  save();renderAll();
  notify('Added '+n+' credential'+(n===1?'':'s')+' from the dump'
    +(restored?', restored '+restored+' edited list entr'+(restored===1?'y':'ies'):'')
    +(found.length-n?' ('+(found.length-n)+' already present)':''));
  return n;
}

/* Flag slots per box and the points each carries, matching machinePoints():
   a standalone is 10 for local.txt and 10 for proof.txt; an AD box scores on
   proof.txt alone (member 10, DC 20), local.txt is recorded for the report. */
function lootSlotPoints(m,type){
  if(m.role==='dc')return type==='proof.txt'?20:0;
  if(m.role==='member')return type==='proof.txt'?10:0;
  return 10;
}
function lootFlag(m,type){
  return loot().flags.find(f=>(f.machine||f.source)===m.name&&f.type===type);
}
function setLootFlag(m,type,value){
  const L=loot();value=(value||'').trim();
  const i=L.flags.findIndex(f=>(f.machine||f.source)===m.name&&f.type===type);
  if(value){
    const rec={machine:m.name,type,value,points:lootSlotPoints(m,type),time:new Date().toISOString()};
    if(i>=0)L.flags[i]={...L.flags[i],...rec};else L.flags.push(rec);
  }else if(i>=0)L.flags.splice(i,1);
  m.owned=m.owned||{user:false,root:false};
  if(type==='local.txt')m.owned.user=!!value;else m.owned.root=!!value;
  save();renderAll();
}

/* Read-only index of saved account and password records, in vault order. */
function lootPasswordInventory(creds){
  const table=el('table',null,'loot-inventory-table');
  table.setAttribute('aria-label','Account and password inventory');
  const header=table.createTHead().insertRow();
  for(const title of ['Account','Password','Scope']){
    const th=el('th',title);th.scope='col';header.append(th);
  }
  const rows=table.createTBody();
  creds.forEach((c,index)=>{
    const kind=credKind(c);
    if(kind!=='password' && (kind || c.secret || !c.user))return;
    const row=rows.insertRow();
    const account=el('th');account.scope='row';
    account.append(el('span','#'+(index+1),'loot-inventory-id'),
      document.createTextNode(c.user||'Unknown user'));
    row.append(account);
    row.insertCell().textContent=c.secret?'Recorded':'None saved';
    const scopeCell=row.insertCell();
    if(c.scope==='domain'){
      const badge=el('span',null,'loot-domain-badge');
      const icon=el('span','◆');icon.setAttribute('aria-hidden','true');
      badge.append(icon,document.createTextNode('Domain'));scopeCell.append(badge);
    }else{
      scopeCell.textContent=c.scope==='local'?'Local':c.scope==='machine'?'Machine':'Unknown';
    }
  });
  const count=rows.rows.length;
  const section=lootSection('password-inventory',`Account and password inventory (${count})`,true,'loot-inventory');
  if(count)section.append(table);
  else section.append(el('p','No account or password records yet.','loot-empty'));
  return section;
}

function renderLoot(){
  const body=$('loot-body');if(!body)return;
  const L=loot();
  body.replaceChildren();

  const LS_KEY='oscp-atlas-loot-open';
  let lsState={};try{lsState=JSON.parse(localStorage.getItem(LS_KEY)||'{}')}catch(e){}
  const lootSec=(key,titleText,dflt=true,cls='')=>{
    const d=document.createElement('details');d.className='page-section loot-section '+cls;
    d.dataset.key=key;
    if(lsState[key]!==undefined?lsState[key]:dflt)d.open=true;
    d.ontoggle=()=>{lsState[key]=d.open;try{localStorage.setItem(LS_KEY,JSON.stringify(lsState))}catch(e){}};
    const s=document.createElement('summary');s.className='page-section-head';s.textContent=titleText;
    d.append(s);return d;
  };

  const boxes={sa:state.workspaces.filter(m=>!lootIsAd(m)),ad:state.workspaces.filter(lootIsAd)};
  const here=lootIsAd(current())?'ad':'sa';
  const order=here==='ad'?['ad','sa']:['sa','ad'];
  const NAME={sa:'Standalone machines',ad:'AD set'};

  // 2026-12-12 (v9): score tally removed from the Loot top strip - the
  // workbook tiles now carry the flag inputs with per-slot point values, so
  // the number is visible where the flags live. The Dashboard still shows
  // the running total. examScore() stays live for other callers.
  /* 2026-12-16: a cred with no type cannot be grouped in the Active cred
     picker (it sits under UNKNOWN TYPE) and the commands cannot tell -p from
     -H for it. One line names them; the Type cell on each row is a picker. */
  const untyped=L.creds.filter(c=>credGroup(c)==='unknown');
  if(untyped.length){
    const names=[...new Set(untyped.map(c=>(c.user||'?').trim()||'?'))];
    body.append(el('div',`⚠ ${untyped.length} credential${untyped.length>1?'s have':' has'} no type (${names.slice(0,6).join(', ')}${names.length>6?', …':''}) - set Type on ${untyped.length>1?'their rows':'its row'} below so Active cred can group ${untyped.length>1?'them':'it'} and the commands know -p from -H.`,'loot-untyped-warn'));
  }
  // ----- Add a cred (one form; the box decides the section) -----
  const cForm=el('div',null,'loot-form');
  const cUser=el('input');cUser.placeholder='username';
  const cSecret=el('input');cSecret.placeholder='password / hash / key';
  const cKind=el('select');for(const k of LOOT_KINDS)cKind.append(el('option',k));
  const boxSel=(blank,extra)=>{
    const sel=el('select');const b=el('option',blank);b.value='';sel.append(b);
    if(extra){const u=el('option',extra);u.value=extra;sel.append(u)}
    for(const g of order){
      if(!boxes[g].length)continue;
      const og=document.createElement('optgroup');og.label=NAME[g];
      boxes[g].forEach(m=>{const o=el('option',m.name);o.value=m.name;og.append(o)});
      sel.append(og);
    }
    return sel;
  };
  const cMachine=boxSel('— from box —');cMachine.value=current().name;
  const cWorks=boxSel('— works on —','unknown');
  lootViaList();const cVia=lootViaInput('');
  const cAdd=el('button','+ Add cred');
  for(const [lab,inp] of [['User',cUser],['Secret',cSecret],['Type',cKind],['From box',cMachine],['Works on',cWorks],['Via',cVia]]){
    const l=el('label',lab);l.append(inp);cForm.append(l);
  }
  cForm.append(cAdd);
  cAdd.onclick=()=>{
    if(!cUser.value.trim()&&!cSecret.value.trim())return;
    const c={user:cUser.value.trim(),secret:cSecret.value.trim(),kind:cKind.value,machine:cMachine.value.trim(),source:cMachine.value.trim(),works:cWorks.value.trim(),via:cVia.value.trim(),time:new Date().toISOString()};
    c.scope=autoScope(c);L.creds.push(c);
    lsState.add=false;try{localStorage.setItem(LS_KEY,JSON.stringify(lsState))}catch(e){}
    save();renderAll();
  };
  const addSec=lootSec('add','Add credential',!L.creds.length,'loot-add');
  addSec.append(cForm);
  body.append(addSec);

  // ----- the vault: filter bar, bulk bar, sections (see lootCatalog) -----
  body.append(lootCatalog(order));
  body.append(lootImportSection(lootSec));

}

/* The dump importer: a paste box, a file picker (.txt/.log and secretsdump's
   .sam/.secrets/.ntds outputs) and a drop zone, all feeding the one parser. */
function lootImportSection(lootSec){
  const sec=lootSec('import','Import credential dump',false,'loot-import');
  sec.append(el('p','Paste or drop a credential dump from a box you own. It is parsed into Loot — nothing leaves this page. Machine, Guest, DWM-*/UMFD-* and null-secret accounts are skipped. Unknown-user DefaultPassword and _SC_ service passwords are kept with a ? label; identify the account and scope before use.','muted'));
  const ta=el('textarea',null,'loot-dump-ta');
  ta.placeholder='Paste sekurlsa::logonpasswords / lsadump::sam / lsadump::secrets, impacket secretsdump, or nxc --sam / --lsa output here';
  const readFiles=files=>{[...files].forEach(f=>{const r=new FileReader();r.onload=()=>lootApplyDump(String(r.result||''),current().name);r.readAsText(f)})};
  const row=el('div',null,'loot-dump-row');
  const parse=el('button','Parse & add to Loot','copy-btn loot-dump-go');
  parse.onclick=()=>{if(!ta.value.trim()){notify('Paste a dump first');return}lootApplyDump(ta.value,current().name);ta.value=''};
  const file=document.createElement('input');file.type='file';file.className='loot-dump-file';
  file.accept='.txt,.log,.sam,.secrets,.ntds,text/plain';file.multiple=true;
  file.id='loot-dump-file';
  file.onchange=()=>{readFiles(file.files);file.value=''};
  const pick=el('label','Choose file(s)…','loot-dump-pick');pick.setAttribute('for','loot-dump-file');
  row.append(parse,pick);
  // 2026-12-12 (v9): drop-hint line removed - the main paragraph above already
  // covers what the paste/drop accepts. Keeps the import section cleaner.
  sec.append(ta,row);
  // Drag and drop over the whole section
  const stop=e=>{e.preventDefault();e.stopPropagation()};
  ['dragenter','dragover'].forEach(ev=>sec.addEventListener(ev,e=>{stop(e);sec.classList.add('loot-drop-hot')}));
  sec.addEventListener('dragleave',e=>{stop(e);if(!sec.contains(e.relatedTarget))sec.classList.remove('loot-drop-hot')});
  sec.addEventListener('drop',e=>{
    stop(e);sec.classList.remove('loot-drop-hot');
    const files=(e.dataTransfer&&e.dataTransfer.files)||[];
    if(files.length)readFiles(files);
    else{const t=e.dataTransfer&&e.dataTransfer.getData('text');if(t)lootApplyDump(t,current().name)}
  });
  return sec;
}

/* ───────── Loot catalog (2026-12-16) ─────────
   The vault as sections, not one flat list per set:
     ⚡ Admin / Pwn3d! wins - a summary of every account nxc printed (Pwn3d!) for
     🔑 Local accounts   - sprayable with --local-auth
     🌐 Domain accounts  - sprayable at the DC (domain + machine scope)
     🔥 Crack-only       - DCC2 / Kerberos / NetNTLMv2: a crack queue, never sprayed
     📋 Bulk lists       - the users_ / passwords_ / hashes_ files + the list spray
     ❓ Unresolved       - autologon secrets with no owner yet
   One row per account (user + scope, and the box for a local account), every
   secret nested in it: the primary one shows, the rest fold under "N secrets".
   A filter bar narrows every section; "By box" swaps the category sections for
   one section per source box (pivot planning). Ticking rows opens a bulk bar:
   spray them all at a box, copy them as text, tag or delete them. */
const LOOT_UI={view:null,q:'',type:'',scope:'',status:'',box:'',sort:'pwn3d'};
const LOOT_SEL=new Set();    // ticked cred objects
const LOOT_OPEN=new Set();   // unfolded: 'sec|'+key, 'chips|'+key, 'hint|'+key
const LOOT_NEW_MS=30*60*1000;
function lootView(){
  if(!LOOT_UI.view){try{LOOT_UI.view=localStorage.getItem('oscp-atlas-loot-view')==='box'?'box':'category'}catch(e){LOOT_UI.view='category'}}
  return LOOT_UI.view;
}
function lootSection(key,titleText,dflt,cls){
  const LS_KEY='oscp-atlas-loot-open';
  let ls={};try{ls=JSON.parse(localStorage.getItem(LS_KEY)||'{}')}catch(e){}
  const d=document.createElement('details');d.className='page-section loot-section '+(cls||'');
  d.dataset.key=key;
  if(ls[key]!==undefined?ls[key]:dflt)d.open=true;
  d.ontoggle=()=>{let s={};try{s=JSON.parse(localStorage.getItem(LS_KEY)||'{}')}catch(e){}s[key]=d.open;try{localStorage.setItem(LS_KEY,JSON.stringify(s))}catch(e){}};
  const s=document.createElement('summary');s.className='page-section-head';s.textContent=titleText;
  d.append(s);return d;
}
/* one account per user + scope; a local account also per box (two SAMs) */
function lootAcctKey(c){
  const s=lootScope(c),u=lootBareUser(c.user).toLowerCase();
  return s==='local'?u+'|local|'+(c.machine||c.source||'').trim().toLowerCase():u+'|'+s;
}
/* a probe host / hostname / box name -> its workspace, and the short label
   ("IP 2 - MS01" -> MS01) the chips and the wins list show */
function lootWsOf(h){
  const v=String(h||'').trim().toLowerCase();if(!v)return null;
  const ids=w=>[w.name,w.target,...((w.ifaces||[]).map(i=>i&&i.ip))].map(x=>String(x||'').trim().toLowerCase());
  return state.workspaces.find(w=>ids(w).includes(v))
    ||state.workspaces.find(w=>{const n=(w.name||'').trim().toLowerCase();return n.endsWith(' '+v)||n.endsWith('-'+v)})||null;
}
function lootBoxLabel(w){const n=((w&&w.name)||'').trim();const m=n.match(/-\s*([^\s-][^-]*)$/);return m?m[1].trim():n}
const lootTypeKey=c=>{const k=credKind(c);return k==='password'?'password':(k==='ntlm'||k==='hash')?'ntlm':k==='dcc2'?'dcc2':credIsCrackOnly(c)?'crack':'other'};
function lootIsNew(c){const t=Date.parse(c.time||'');const d=Date.now()-t;return !!t&&d<LOOT_NEW_MS&&d>-60000}
function lootAccounts(rows){
  const m=new Map();
  for(const r of rows){const k=lootAcctKey(r.c);if(!m.has(k))m.set(k,{key:k,items:[]});m.get(k).items.push(r)}
  return [...m.values()].map(a=>{
    const cs=a.items.map(x=>x.c),c0=cs[0];
    a.user=c0.user||'';a.scope=lootScope(c0);
    a.admin=new Map();a.valid=new Map();a.fail=new Map();
    const put=(mp,lab,p)=>{if(!lab)return;if(!mp.has(lab))mp.set(lab,new Set());if(p)mp.get(lab).add(p)};
    for(const c of cs){
      for(const p of c.probes||[]){
        const w=lootWsOf(p.hostname)||lootWsOf(p.host);
        put(p.result==='admin'?a.admin:p.result==='fail'?a.fail:a.valid,w?lootBoxLabel(w):(p.hostname||p.host),p.proto);
      }
      for(const w of state.workspaces)
        if(getCredVal(c,w.name)==='valid'||getCredVal(c,w.target)==='valid'||(c.works&&c.works===w.name))put(a.valid,lootBoxLabel(w),'');
    }
    for(const k of a.admin.keys())a.valid.delete(k);
    for(const k of [...a.admin.keys(),...a.valid.keys()])a.fail.delete(k);
    a.status=a.admin.size?'pwn3d':a.valid.size?'valid':a.fail.size?'refused':'untested';
    a.time=Math.max(0,...cs.map(c=>Date.parse(c.time||'')||0));
    a.isNew=cs.some(lootIsNew);
    a.unresolved=/^\?/.test((a.user||'').trim());
    a.boxes=new Set(cs.map(c=>(c.machine||c.source||'').trim()).filter(Boolean));
    /* primary secret: the active one, then the one nxc proved (admin, then a
       login), then any usable secret over a crack-only one, newest first */
    const score=({c})=>(c.active?1e4:0)+(credIsCrackOnly(c)?-5e3:0)+(/^former/i.test(c.note||'')?-50:0)
      +((c.probes||[]).some(p=>p.result==='admin')?400:0)+((c.probes||[]).some(p=>p.result==='login')?200:0)
      +(state.workspaces.some(w=>getCredVal(c,w.name)==='valid')?200:0)+(Date.parse(c.time||'')||0)/1e13;
    a.items=[...a.items].sort((x,y)=>score(y)-score(x));
    a.primary=a.items[0];
    a.usable=a.items.filter(x=>!credIsCrackOnly(x.c));
    a.crack=a.items.filter(x=>credIsCrackOnly(x.c));
    return a;
  });
}
/* does an account pass the filter bar; `items` are the secrets the type filter looks at */
function lootMatch(a,items){
  const U=LOOT_UI,cs=items.map(x=>x.c);
  if(!cs.length)return false;
  if(U.q){const q=U.q.toLowerCase();
    if(!a.items.some(({c})=>[c.user,c.secret,c.machine,c.source,c.domain,c.note,...(c.tags||[])].some(v=>String(v||'').toLowerCase().includes(q))))return false}
  if(U.type&&!cs.some(c=>lootTypeKey(c)===U.type))return false;
  if(U.scope&&a.scope!==U.scope)return false;
  if(U.status&&a.status!==U.status)return false;
  if(U.box){const w=state.workspaces.find(x=>x.name===U.box);
    if(!w||!(a.boxes.has(w.name)||a.items.some(({c})=>credAccessOn(c,w))||a.admin.has(lootBoxLabel(w))||a.valid.has(lootBoxLabel(w))))return false}
  return true;
}
function lootFiltered(){const U=LOOT_UI;return !!(U.q||U.type||U.scope||U.status||U.box)}
function lootSort(list){
  const rank={pwn3d:0,valid:1,refused:2,untested:3};
  const nm=(x,y)=>lootBareUser(x.user).localeCompare(lootBareUser(y.user),undefined,{sensitivity:'base'});
  const by={
    pwn3d:(x,y)=>rank[x.status]-rank[y.status]||y.time-x.time||nm(x,y),
    added:(x,y)=>y.time-x.time||nm(x,y),
    box:(x,y)=>[...x.boxes].join().localeCompare([...y.boxes].join())||nm(x,y),
    type:(x,y)=>lootTypeKey(x.primary.c).localeCompare(lootTypeKey(y.primary.c))||nm(x,y),
    name:nm};
  return [...list].sort(by[LOOT_UI.sort]||by.pwn3d);
}

function lootCatalog(order){
  const wrap=el('div',null,'loot-catalog');
  const bar=el('div',null,'loot-filter');
  const bulk=el('div',null,'loot-bulk-bar');bulk.hidden=true;
  const list=el('div',null,'loot-list');
  const redraw=()=>lootRenderList(list,bulk,order);
  const pick=(key,label,opts)=>{
    const s=el('select',null,'loot-f-'+key);s.title=label;
    for(const [v,t] of opts){const o=el('option',t);o.value=v;s.append(o)}
    s.value=LOOT_UI[key];if(s.value!==LOOT_UI[key])s.value='';
    s.onchange=()=>{LOOT_UI[key]=s.value;redraw()};
    return s;
  };
  const q=el('input',null,'loot-f-q');q.type='search';q.placeholder='Search user, secret, box, tag…';q.value=LOOT_UI.q;
  q.oninput=()=>{LOOT_UI.q=q.value.trim();redraw()};
  bar.append(q,
    pick('type','Secret type',[['','Type: all'],['password','password'],['ntlm','NTLM'],['dcc2','DCC2'],['crack','Kerberos / other crack-only'],['other','other']]),
    pick('scope','Scope',[['','Scope: all'],['domain','domain'],['local','local'],['machine','machine']]),
    pick('status','What nxc said',[['','Status: all'],['pwn3d','Pwn3d!'],['valid','valid login'],['refused','refused'],['untested','untested']]),
    pick('box','Box: from it, or works on it',[['','Box: all'],...state.workspaces.map(w=>[w.name,lootBoxLabel(w)])]),
    pick('sort','Sort',[['pwn3d','Sort: Pwn3d! first'],['added','Sort: newest'],['box','Sort: box'],['type','Sort: type'],['name','Sort: name']]));
  const seg=el('div',null,'loot-view-seg');
  for(const [v,t] of [['category','By category'],['box','By box']]){
    const b=el('button',t,'loot-view-btn'+(lootView()===v?' on':''));b.dataset.view=v;
    b.onclick=()=>{LOOT_UI.view=v;try{localStorage.setItem('oscp-atlas-loot-view',v)}catch(e){}
      seg.querySelectorAll('button').forEach(x=>x.classList.toggle('on',x.dataset.view===v));redraw()};
    seg.append(b);
  }
  bar.append(seg);
  wrap.append(bar,bulk,list);
  redraw();
  return wrap;
}

function lootRenderList(list,bulk,order){
  const L=loot();
  for(const c of [...LOOT_SEL])if(!L.creds.includes(c))LOOT_SEL.delete(c);
  list.replaceChildren();
  const ctx={refresh:()=>lootBulkBar(bulk,list,order),redraw:()=>lootRenderList(list,bulk,order)};
  const rows=L.creds.map((c,idx)=>({c,idx}));
  const all=lootAccounts(rows);
  if(lootFiltered()){
    const n=all.filter(a=>lootMatch(a,a.items)).length;
    const f=el('div',`Filtered: ${n} of ${all.length} accounts match. `,'loot-filter-note');
    const clr=el('button','Clear filters','loot-filter-clear');
    clr.onclick=()=>{Object.assign(LOOT_UI,{q:'',type:'',scope:'',status:'',box:''});renderLoot()};
    f.append(clr);list.append(f);
  }
  /* ⚡ wins: a summary on top in both views; the full rows stay in their sections */
  const wins=lootSort(all.filter(a=>a.status==='pwn3d'&&!a.unresolved&&lootMatch(a,a.items)));
  if(wins.length){
    const ws=lootSection('wins',`Pwn3d! results (${wins.length})`,true,'loot-cat loot-cat-wins');
    ws.append(el('p','Pwn3d! is protocol-specific. WinRM confirms command access; it does not alone prove local admin.','loot-wins-note'),lootWinsList(wins));list.append(ws);
  }

  if(lootView()==='box'){
    const byBox=new Map();
    for(const w of state.workspaces)byBox.set(w.name,[]);
    for(const r of rows){const k=(r.c.machine||r.c.source||'').trim();const kk=byBox.has(k)?k:'';if(!byBox.has(kk))byBox.set(kk,[]);byBox.get(kk).push(r)}
    for(const [box,rs] of byBox){
      if(!rs.length)continue;
      const accts=lootSort(lootAccounts(rs).filter(a=>lootMatch(a,a.items)));
      const w=state.workspaces.find(x=>x.name===box);
      const sec=lootSection('box-'+(box||'none'),`🖥 ${box||'No box'}${w&&w.role?' · '+w.role:''} (${accts.length})`,true,'loot-cat loot-cat-box');
      sec.dataset.box=box;
      sec.append(lootAccountTable(accts,ctx,{empty:'Nothing from this box matches the filter.'}));
      list.append(sec);
    }
  }else{
    const usable=lootSort(all.filter(a=>!a.unresolved&&a.usable.length&&lootMatch(a,a.usable)));
    const crack=[];
    for(const a of lootSort(all.filter(a=>!a.unresolved)))for(const it of a.crack)if(lootMatch(a,[it]))crack.push({a,it});
    const unres=all.filter(a=>a.unresolved&&lootMatch(a,a.items));
    const accounts=lootSection('cat-accounts',`🔑 Accounts (${usable.length})`,true,'loot-cat loot-cat-accounts');
    accounts.append(lootAccountTable(usable,ctx,{groupByType:true,empty:lootFiltered()?'No account matches the filter.':'No accounts with a usable secret yet.'}));
    list.append(accounts);
    if(crack.length){
      const s3=lootSection('cat-crack',`🔥 Crack-only · DCC2 / Kerberos / NetNTLMv2 - crack first, cannot spray or pass (${crack.length})`,true,'loot-cat loot-cat-crack');
      s3.append(lootCrackTable(crack,ctx));
      list.append(s3);
    }
    if(unres.length){
      const s4=lootSection('cat-unres',`❓ Unresolved · whose secret is this? (${unres.length})`,true,'loot-cat loot-cat-unres');
      s4.append(lootAccountTable(unres,ctx,{empty:'Nothing unresolved matches the filter.'}));
      list.append(s4);
    }
  }

  /* 📋 the spray lists, per set (standalone / AD) as before */
  const NAME={sa:'Standalone machines',ad:'AD set'};
  const sets=order.map(g=>[g,L.creds.filter(c=>{const k=lootGroupOf(c);return k===g||k==='none'})]).filter(([,cs])=>cs.length);
  const master=masterSprayLists();
  const nLists=sets.reduce((n,[g,cs])=>n+Object.values(sprayListsOf(cs,g==='ad')).filter(v=>Array.isArray(v)&&v.length).length,0)
    +Object.values(master).filter(v=>v.length).length;
  const bs=lootSection('cat-bulk',`📋 Bulk lists (${nLists})`,false,'loot-cat loot-cat-bulk');
  if(Object.values(master).some(v=>v.length)||['user_mstr.txt','passwords_mstr.txt'].some(n=>L.sprayLists?.[n]!=null)){
    const group=el('div',null,'loot-master');
    group.append(el('h4','Master lists','loot-master-title'));
    for(const [name,lines] of Object.entries(master)){
      const block=el('div',null,'spray-block loot-master-block');
      const head=el('div',null,'spray-head');
      const edited=L.sprayLists?.[name]!=null;
      head.append(el('span',`${name} (${lines.length})${edited?' · edited':''}`,'spray-name'));
      const copy=el('button','Copy list','copy-btn');copy.onclick=()=>copyText(lines.join('\n'),copy);
      const file=el('button','Copy as file','copy-btn');
      file.onclick=()=>copyText('cat > '+name+" <<'EOF'\n"+lines.join('\n')+'\nEOF',file);
      const edit=el('button','✎ Edit','copy-btn');edit.title='Edit this list; new imports will still be added';
      const pre=el('pre',lines.join('\n')||'(none)','spray-pre');
      edit.onclick=()=>{
        const input=el('textarea',null,'spray-edit');input.value=lines.join('\n');
        pre.replaceWith(input);fitSprayEditor(input);input.focus();
        edit.hidden=true;copy.hidden=true;file.hidden=true;
        const saveButton=el('button','✓ Save','copy-btn');
        saveButton.onclick=()=>{
          const sprayLists=L.sprayLists=L.sprayLists||{};
          sprayLists[name]=input.value.replace(/\n+$/,'');
          const snapshots=L.masterListBases=L.masterListBases||{};
          snapshots[name]=masterBaseLists()[name];
          save();renderLoot();
        };
        const cancel=el('button','✕','copy-btn');cancel.onclick=()=>renderLoot();
        head.append(saveButton,cancel);
      };
      head.append(edit,copy,file);
      if(edited){
        const reset=el('button','↺','copy-btn');reset.title='Reset to passwords and users found in Loot';
        reset.onclick=()=>{delete L.sprayLists[name];delete (L.masterListBases||{})[name];save();renderLoot()};
        head.append(reset);
      }
      block.append(head,pre);
      group.append(block);
    }
    bs.append(group);
  }
  if(!sets.length)bs.append(el('p','No credentials yet.','loot-empty'));
  for(const [g,cs] of sets){
    const gw=el('div',null,'loot-group loot-group-'+g);gw.dataset.group=g;
    gw.append(el('h4',NAME[g]+' lists','loot-set-h'));
    const sp=lootSpray(cs,g);sp.open=true;sp.ontoggle=null;
    gw.append(sp);bs.append(gw);
  }
  list.append(bs);
  ctx.refresh();
}

/* the ⚡ summary: one line per Pwn3d! account - where it is admin, where it is
   only a login. The name jumps to the account's full row. */
function lootSecretControls(c){
  const group=el('span',null,'loot-secret-controls');
  const value=el('span','••••••','loot-secret');
  const show=el('button','Reveal','copy-btn');
  show.setAttribute('aria-pressed','false');
  show.onclick=()=>{
    const visible=show.getAttribute('aria-pressed')==='false';
    value.textContent=visible?(lootShownSecret(c)||'—'):'••••••';
    show.textContent=visible?'Hide':'Reveal';
    show.setAttribute('aria-pressed',String(visible));
  };
  const copy=el('button','Copy','copy-btn');
  copy.onclick=()=>copyText(c.secret||'',copy);
  group.append(value,show,copy);return group;
}
function lootWinsList(wins){
  const table=el('table',null,'loot-table loot-wins');
  table.setAttribute('aria-label','Pwn3d! results');
  const headings=table.createTHead().insertRow();
  for(const title of ['Account','Works on']){
    const cell=el('th',title);cell.scope='col';headings.append(cell);
  }
  const body=table.createTBody();
  for(const a of wins){
    const p=a.primary.c;
    const r=body.insertRow();r.className='loot-win';
    const nm=el('button',(p.domain&&a.scope!=='local'?p.domain+'\\':'')+lootBareUser(a.user),'loot-win-user');
    nm.title='Show the full row';
    nm.onclick=()=>{
      const tr=[...document.querySelectorAll('#loot-body tr[data-acct]')].find(t=>t.dataset.acct===a.key);
      if(!tr)return;
      let d=tr.closest('details');while(d){d.open=true;d=d.parentElement&&d.parentElement.closest('details')}
      tr.scrollIntoView({block:'center'});tr.classList.add('loot-flash');setTimeout(()=>tr.classList.remove('loot-flash'),1600);
    };
    r.insertCell().append(nm);
    const results=el('div',null,'loot-win-results');
    r.insertCell().append(results);
    for(const [host,protocols] of a.admin){
      const label=[host,...protocols].join(' · ');
      const badge=el('span',label+' · Pwn3d!','loot-win-pwn');
      const prawn=el('span',' 🦐');prawn.setAttribute('aria-hidden','true');
      badge.append(prawn);results.append(badge);
    }
    for(const [host,protocols] of a.valid){
      results.append(el('span',[host,...protocols].join(' · '),'loot-host'));
    }
  }
  return table;
}

/* account rows; the header box ticks every secret in the table */
function lootAccountTable(accts,ctx,opt){
  opt=opt||{};
  const wrap=el('div',null,'loot-creds');
  if(!accts.length){wrap.append(el('p',opt.empty||'None yet.','loot-empty'));return wrap}
  const tbl=el('table','','loot-table loot-cred-table');
  const cg=document.createElement('colgroup');
  for(const name of ['select','user','secret','scope','results','actions']){
    const col=document.createElement('col');col.className='loot-col-'+name;cg.append(col);
  }
  tbl.append(cg);
  const thead=el('thead');const htr=el('tr');
  const allCs=accts.flatMap(a=>a.items.map(x=>x.c));
  const th0=el('th',null,'loot-sel-cell');const cb=document.createElement('input');cb.type='checkbox';cb.className='loot-sel-all';
  cb.title='Tick every secret in this table';cb.checked=allCs.length&&allCs.every(c=>LOOT_SEL.has(c));
  cb.onchange=()=>{allCs.forEach(c=>cb.checked?LOOT_SEL.add(c):LOOT_SEL.delete(c));
    wrap.querySelectorAll('input.loot-sel').forEach(x=>x.checked=cb.checked);ctx.refresh()};
  th0.append(cb);htr.append(th0);
  for(const h of ['User','Secret','Scope','Works on',''])htr.append(el('th',h));
  thead.append(htr);tbl.append(thead);
  if(opt.groupByType){
    const groups=new Map(['Domain','Service','Local','Machine'].map(label=>[label,[]]));
    for(const account of accts){
      let group='Local';
      if(account.scope==='machine')group='Machine';
      else if(lootIsServiceAccount(account))group='Service';
      else if(account.scope==='domain')group='Domain';
      groups.get(group).push(account);
    }
    for(const [label,accounts] of groups){
      if(!accounts.length)continue;
      const body=tbl.createTBody();
      const heading=el('th',label+' accounts ('+accounts.length+')','loot-type-heading');
      heading.colSpan=htr.cells.length;heading.scope='rowgroup';
      body.insertRow().append(heading);
      for(const account of accounts)body.append(lootCredRow(account.items,account,ctx));
    }
  }else{
    const body=tbl.createTBody();
    for(const account of accts)body.append(lootCredRow(account.items,account,ctx));
  }
  wrap.append(tbl);
  return wrap;
}

/* Loot's Paths marker: 👑 the account already holds the domain (DA / EA
   member, DCSync, admin on a DC), 🎯 it has a route to Domain Admin. */
function lootPathsMark(leaf){
  const crack=leaf.crackFirst?' - crack this hash first, it cannot authenticate yet':'';
  const m=el('span',leaf.crown?'👑':'🎯','loot-paths-leaf'+(leaf.crown?' is-crown':''));
  m.title=leaf.crown?`Paths: already Domain Admin - ${leaf.crown}${crack}`
    :`Paths: a path to Domain Admin in ${leaf.cost} hop${leaf.cost===1?'':'s'}${crack}`;
  return m;
}
/* 🔥 the crack queue: one row per crack-only secret. Greyed once the account
   has a cleartext (cracked, or found elsewhere). ⚡ opens the rockyou command. */
function lootCrackTable(list,ctx){
  const L=loot();
  const wrap=el('div',null,'loot-creds');
  if(!list.length){wrap.append(el('p','No crack-only hash matches the filter.','loot-empty'));return wrap}
  const tbl=el('table','','loot-table loot-crack-table');
  const cg=document.createElement('colgroup');
  for(const w of ['1.9em','18%','','9.6em','22%','6.6em']){const c=document.createElement('col');if(w)c.style.width=w;cg.append(c)}
  tbl.append(cg);
  const thead=el('thead');const htr=el('tr');
  htr.append(el('th',null,'loot-sel-cell'));
  for(const h of ['User','Hash','Type','Status',''])htr.append(el('th',h));
  thead.append(htr);tbl.append(thead);
  const tb=el('tbody');
  for(const {a,it} of list){
    const c=it.c;
    const u=lootBareUser(c.user).toLowerCase();
    const clear=L.creds.find(x=>x!==c&&credKind(x)==='password'&&lootBareUser(x.user).toLowerCase()===u&&lootScope(x)===lootScope(c));
    const tr=el('tr',null,'loot-crack-row'+(clear||c.crack==='cracked'?' is-cracked':''));
    tr.dataset.acct=a.key;tr.dataset.scope=lootScope(c);
    const std=el('td',null,'loot-sel-cell');const cb=document.createElement('input');cb.type='checkbox';cb.className='loot-sel';
    cb.checked=LOOT_SEL.has(c);cb.onchange=()=>{cb.checked?LOOT_SEL.add(c):LOOT_SEL.delete(c);ctx.refresh()};
    std.append(cb);
    const utd=el('td',null,'mono loot-user');
    utd.append(el('span',c.user||'—','loot-user-name'),el('span',' ('+lootScope(c)+', '+lootKindLabel(c)+')','loot-user-tag'));
    if(lootIsNew(c))utd.append(el('span','NEW','loot-new'));
    const pui=pathsForLoot();
    const leaf=pui&&pui.leafFor({user:c.user,scope:lootScope(c),domain:c.domain||'',kind:credKind(c)});
    if(leaf)utd.prepend(lootPathsMark({...leaf,crackFirst:true}));
    const htd=el('td');
    const sp=lootSecretControls(c);
    htd.append(sp);
    const ci=lootCrackInfo(c);
    const ktd=el('td');ktd.append(el('span',lootKindLabel(c),'loot-kind '+credKind(c)));
    if(ci)ktd.append(el('span',' -m '+ci.mode,'muted loot-crack-mode'));ktd.className='loot-crack-kind';
    const short=s=>{s=(s||'').trim();return s.length>14?s.slice(0,12)+'…':s};
    const sttd=el('td',clear?'cracked → '+short(clear.secret):c.crack==='cracked'?'cracked - add the cleartext to Loot':c.crack==='exhausted'?'rockyou exhausted - check another path':'not cracked yet','loot-crack-status');
    if(clear){sttd.title='Click to copy the cleartext';sttd.onclick=()=>copyText(clear.secret||'',sttd)}
    const atd=el('td',null,'loot-acts');
    const go=el('button','⚡','loot-spray-btn');go.title='Crack it with rockyou';
    go.setAttribute('aria-label','Open hashcat steps for '+(c.user||'this hash'));
    go.onclick=ev=>{ev.stopPropagation();lootSprayCred(tr,[c])};
    const del=el('button','✕','loot-del');del.title='Delete this hash';
    del.onclick=()=>{const i=L.creds.indexOf(c);if(i>=0)L.creds.splice(i,1);save();renderAll()};
    atd.append(go);
    if(pathsEnabled()&&lootScope(c)!=='local'){
      const pb=el('button','⛓','loot-paths-btn');
      pb.title='Paths: open this account and show its shortest path to Domain Admin';
      pb.setAttribute('aria-label','Open Paths for '+(c.user||'this account'));
      pb.onclick=ev=>{ev.stopPropagation();openPathsFor(c)};
      atd.append(pb);
    }
    atd.append(del);
    tr.append(std,utd,htd,ktd,sttd,atd);tb.append(tr);
  }
  tbl.append(tb);wrap.append(tbl);
  return wrap;
}

/* the bulk bar: shows once a row is ticked */
function lootBulkBar(bar,list,order){
  const L=loot();
  const sel=L.creds.filter(c=>LOOT_SEL.has(c));
  bar.replaceChildren();
  bar.hidden=!sel.length;
  if(!sel.length)return;
  bar.append(el('span',`☑ ${sel.length} secret${sel.length>1?'s':''} selected`,'loot-bulk-n'));
  const tgt=el('select',null,'loot-bulk-target');tgt.title='Spray at';
  const o0=el('option','every box (domain creds: the DC)');o0.value='';tgt.append(o0);
  state.workspaces.filter(w=>(w.target||'').trim()).forEach(w=>{const o=el('option',lootBoxLabel(w)+' '+w.target.trim());o.value=w.target.trim();tgt.append(o)});
  const spray=el('button','⚡ Spray all against','loot-bulk-spray');
  const panel=el('div',null,'loot-spray-panel loot-bulk-panel');panel.hidden=true;
  spray.onclick=()=>{
    if(!panel.hidden){panel.hidden=true;return}
    const ips=tgt.value?[tgt.value]:[...new Set(state.workspaces.map(m=>(m.target||'').trim()).filter(Boolean))];
    if(!ips.length){notify('No box has a Target IP yet');return}
    panel.replaceChildren();
    for(const c of sel)panel.append(lootSprayBlock(c,ips,tgt.value||''));
    panel.hidden=false;
  };
  const exp=el('button','Export to text','loot-bulk-export');
  exp.title='Copy as user:secret lines (DOMAIN\\user for a domain cred)';
  exp.onclick=()=>copyText(sel.map(c=>{
    const u=lootBareUser(c.user);const d=lootScope(c)!=='local'&&(c.domain||'').trim();
    return (d?d+'\\':'')+u+':'+lootShownSecret(c);
  }).join('\n'),exp);
  const tag=el('button','Tag…','loot-bulk-tag');
  tag.onclick=()=>{
    const t=prompt(`Tag for ${sel.length} secret${sel.length>1?'s':''} (e.g. reuse, try-MS02). Empty clears their tags.`,'');
    if(t===null)return;
    const v=t.trim();
    sel.forEach(c=>{if(!v){delete c.tags;return}c.tags=[...new Set([...(c.tags||[]),v])]});
    save();renderAll();
  };
  const del=el('button','Delete','loot-bulk-del');
  del.onclick=()=>{
    if(!confirm(`Delete ${sel.length} secret${sel.length>1?'s':''} from Loot?`))return;
    L.creds=L.creds.filter(c=>!LOOT_SEL.has(c));LOOT_SEL.clear();save();renderAll();
  };
  const none=el('button','Clear','loot-bulk-clear');none.title='Untick everything';
  none.onclick=()=>{LOOT_SEL.clear();list.querySelectorAll('input.loot-sel,input.loot-sel-all').forEach(x=>x.checked=false);lootBulkBar(bar,list,order)};
  bar.append(spray,tgt,exp,tag,del,none,panel);
}

/* 2026-12-12 (v9): Spray-this-cred panel. Builds nxc smb/winrm/rdp lines
   across every known workspace IP, substituting the cred's user + secret and
   choosing -H for a hash / -p for a password. --continue-on-success so a hit
   on one host does not stop the sweep. Panel sits inline under the cred row
   and the user pastes the lines they want - running them server-side would
   need a new API surface and belongs on its own card. */
/* hashcat mode for a secret that cannot authenticate as it is: DCC2, Kerberos
   (TGS / AS-REP by etype) and NetNTLMv2 must be cracked first. '' = usable. */
function lootCrackMode(c){return (lootCrackInfo(c)||{}).mode||''}
function lootCrackInfo(c){
  const s=(c.secret||'').trim(),k=(c.kind||c.type||'').toLowerCase();
  let m;
  if(k==='dcc2'||/^\$DCC2\$/i.test(s))return {mode:'2100',name:'DCC2'};
  if((m=s.match(/^\$krb5tgs\$(\d+)\$/i)))return {mode:{17:'19600',18:'19700'}[m[1]]||'13100',name:'Kerberoast (TGS)'};
  if((m=s.match(/^\$krb5asrep\$(\d+)\$/i)))return {mode:{17:'32100',18:'32200'}[m[1]]||'18200',name:'AS-REP'};
  if(k==='kerberoast'||/^\$krb5/i.test(s))return {mode:'13100',name:'Kerberoast (TGS)'};
  if(k==='as-rep')return {mode:'18200',name:'AS-REP'};
  if(k==='net-ntlmv2')return {mode:'5600',name:'NetNTLMv2'};
  return null;
}
const LOOT_KIND_LABEL={ntlm:'NTLM',hash:'hash',dcc2:'DCC2',password:'password',kerberoast:'Kerberoast','as-rep':'AS-REP','net-ntlmv2':'NetNTLMv2',shadow:'shadow'};
function lootKindLabel(c){const k=c.kind||c.type||'password';return (LOOT_KIND_LABEL[k]||k)+(/^former/i.test(c.note||'')?' old':'')}
/* A user who appears more than once in the vault reads "name (scope, TYPE)"
   in the Active cred picker and the Loot table, so two Administrators differ. */
function lootDupUsers(){
  const n=new Map();
  for(const c of loot().creds){const k=lootBareUser(c.user).toLowerCase();if(k)n.set(k,(n.get(k)||0)+1)}
  return new Set([...n].filter(([,v])=>v>1).map(([k])=>k));
}
function lootCredLabel(c,dups){
  return (c.user||'cred')+(dups.has(lootBareUser(c.user).toLowerCase())?' ('+lootScope(c)+', '+lootKindLabel(c)+')':'');
}
const lootSq=s=>"'"+String(s).replace(/'/g,"'\\''")+"'";
/* Keep Loot's first crack attempt short: one plain rockyou command per hash.
   The stored crack state remains compatible with earlier Loot entries. */
const CRACK_LADDER_END="If rockyou is exhausted, check the hash format and other attack paths. A failed crack does not prove the password cannot be recovered.";
function lootCrackLadder(mode,file,secret){
  const base=`hashcat -m ${mode} ${file} /usr/share/wordlists/rockyou.txt`;
  return [
    [`echo ${lootSq(secret)} > ${file} && ${base}`,'Save the hash, then try plain rockyou.'],
  ];
}
/* Loot's per-hash crack state (cred.crack): has rockyou run on this hash.
   Next Moves reads it - an exhausted hash's "crack it" suggestion drops to LOW. */
const CRACK_STATE_LABEL={not_attempted:'not attempted',exhausted:'rockyou exhausted',cracked:'cracked'};
function lootCrackStatePicker(cred){
  const lab=el('label',null,'loot-crack-state');
  lab.append(el('span','Rockyou result: ','muted'));
  const sel=el('select',null,'loot-crack-sel');
  for(const [v,t] of Object.entries(CRACK_STATE_LABEL)){const o=el('option',t);o.value=v;sel.append(o)}
  sel.value=CRACK_STATE_LABEL[cred.crack]?cred.crack:'not_attempted';
  sel.onchange=()=>{if(sel.value==='not_attempted')delete cred.crack;else cred.crack=sel.value;save()};
  lab.append(sel);
  return lab;
}
/* One secret's block in the Spray panel. Domain (and machine) scope sprays the
   DC with -d <DOMAIN>; local scope sweeps every box with --local-auth. */
function lootSprayBlock(cred,ips,force){
  const wrap=el('div',null,'loot-spray-one');
  const user=(cred.user||'').trim();
  const shown=lootShownSecret(cred);
  const short=shown.length>24?shown.slice(0,24)+'…':shown;
  if(user.startsWith('?')){
    wrap.append(el('div',short+': no username yet - find the owner with the reg queries under this row, rename the row, then spray.','loot-spray-crack'));
    return wrap;
  }
  const ci=lootCrackInfo(cred);
  if(ci){
    const {mode,name}=ci;
    wrap.append(el('div',`${user} · ${name}`,'loot-spray-head'));
    wrap.append(el('div',`Crack first — the ${name} hash ${name==='DCC2'?'is one-way':'is crack-only'}; it can't authenticate. Try plain rockyou. Once cracked, add the cleartext to Loot.`,'loot-spray-crack'));
    const f=lootBareUser(user).replace(/[^\w.-]/g,'_')+'.'+mode+'.hash';
    for(const [cmd,explain] of lootCrackLadder(mode,f,(cred.secret||'').trim())){
      const row=el('div',null,'cmd-row loot-spray-cmd');
      const code=el('code',null,'cmd-code');previewControls(code,row,()=>cmd)();
      const copy=el('button','Copy','copy-btn');copy.onclick=()=>copyText(cmd,copy);
      row.append(code,copy);
      wrap.append(row,el('div',explain,'muted loot-spray-exp'));
    }
    wrap.append(el('div',CRACK_LADDER_END,'cmd-callout loot-crack-end'));
    wrap.append(lootCrackStatePicker(cred));
    return wrap;
  }
  const k=cred.kind||cred.type||'';
  const isHash=k==='ntlm'||k==='hash'||/^[a-f0-9]{32}(:[a-f0-9]{32})?$/i.test((cred.secret||'').trim());
  const dom=lootScope(cred)!=='local';
  const dcBox=state.workspaces.find(m=>m.role==='dc'&&(m.target||'').trim());
  const domain=((lootBoxOf(cred)||{}).domain||'').trim()||((dcBox||{}).domain||'').trim()||(cred.domain||'').trim()||'<DOMAIN>';
  const target=dom?(force||sub('$DC_IP')):ips.join(' ');   // nxc takes space-separated targets; a,b is one hostname to it
  const auth=isHash?`-H ${lootSq(shown)}`:`-p ${lootSq((cred.secret||'').trim())}`;
  const flag=dom?`-d ${lootSq(domain)}`:'--local-auth';
  const u=lootSq(lootBareUser(user));
  wrap.append(el('div',`Spray ${user} ${isHash?'NT hash':'password'} - `+(dom
    ?`domain cred: ${force?'':'DC '}${target}, -d ${domain}`
    :`local cred: ${ips.length} IP${ips.length>1?'s':''}, both auth scopes checked`),'loot-spray-head'));
  const matrix=`nxc_plus -t ${dom?target:ips.join(',')} -u ${u} ${auth}${dom?' -d '+lootSq(domain):''} --matrix --protocols smb,winrm,rdp,mssql --no-enum --no-deleg --no-nmap`;
  const matrixRow=el('div',null,'cmd-row loot-spray-cmd');
  const matrixCode=el('code',null,'cmd-code');previewControls(matrixCode,matrixRow,()=>matrix)();
  const matrixCopy=el('button','Copy','copy-btn');matrixCopy.onclick=()=>copyText(matrix,matrixCopy);
  matrixRow.append(matrixCode,matrixCopy);
  wrap.append(matrixRow,el('div','One pass: checks recorded hosts on SMB, WinRM, RDP and MSSQL, tries domain and local auth, then shows where this credential works. Closed ports are skipped.','muted loot-spray-exp'));
  const details=el('details',null,'loot-spray-fallbacks');
  const summary=document.createElement('summary');summary.textContent='Individual nxc commands';details.append(summary);
  const lines=[
    [`nxc smb ${target} -u ${u} ${auth} ${flag} --continue-on-success`,
     dom?'SMB auth against the DC - [+] = the domain cred is good.':'SMB auth on every known IP - (Pwn3d!) = local admin.'],
    [`nxc winrm ${target} -u ${u} ${auth} ${flag} --continue-on-success`,
     'WinRM - (Pwn3d!) = Remote Management Users or admin, straight to evil-winrm.'],
    [`nxc rdp ${target} -u ${u} ${auth} ${flag} --continue-on-success`,
     'RDP - needs 3389 open; a hit = xfreerdp3 straight in.'],
  ];
  for(const [cmd,explain] of lines){
    const row=el('div',null,'cmd-row loot-spray-cmd');
    const code=el('code',null,'cmd-code');previewControls(code,row,()=>cmd)();
    const copy=el('button','Copy','copy-btn');copy.onclick=()=>copyText(cmd,copy);
    row.append(code,copy);
    details.append(row,el('div',explain,'muted loot-spray-exp'));
  }
  wrap.append(details);
  return wrap;
}
function lootSprayCred(rowEl, creds){
  // Remove any existing panel for this row first (toggle behaviour)
  const next=rowEl.nextElementSibling;
  if(next&&next.classList&&next.classList.contains('loot-spray-row')){next.remove();return}
  const ips=[...new Set(state.workspaces.map(m=>(m.target||'').trim()).filter(Boolean))];
  if(!ips.length){alert('No workspace IPs recorded yet - set target on at least one machine.');return}
  const panel=el('tr',null,'loot-spray-row');
  const td=el('td');td.colSpan=rowEl.children.length||6;
  const box=el('div',null,'loot-spray-panel');
  for(const c of creds)box.append(lootSprayBlock(c,ips));
  box.append(el('div','Record every hit as a new cred (Loot auto-dedups) and mark the box (Pwn3d!) via its state picker - the dashboard score updates on the next render.','muted loot-spray-note'));
  td.append(box);panel.append(td);
  rowEl.after(panel);
}


/* A single account row: its secrets stacked in the Secret cell (the primary one
   shows, the rest fold under "N secrets ▸"), one Scope dropdown, one Works-on
   cell (three chips, the rest under "+N more ▸"), and ⚡ ⛓ ✎ actions. */
function lootCredRow(items,acct,ctx){
  const L=loot();
  const c0=items[0].c;
  const key=acct?acct.key:lootAcctKey(c0);
  ctx=ctx||{refresh(){}};
  const isAutologon=/^\? \(autologon\)/.test(c0.user||'');
  // the representative cred for works/via editing: the one with a known host
  const cw=(items.map(x=>x.c).find(c=>c.works&&c.works!=='unknown'))||c0;
  const tr=el('tr');tr.dataset.acct=key;tr.dataset.scope=lootScope(c0);
  if(items.some(it=>it.c.active))tr.classList.add('cred-active');

  // tick box: every secret of the row
  const ctd=el('td',null,'loot-sel-cell');
  const cb=document.createElement('input');cb.type='checkbox';cb.className='loot-sel';
  cb.title='Tick for the bulk bar (spray, export, tag, delete)';
  cb.checked=items.every(({c})=>LOOT_SEL.has(c));
  cb.onchange=()=>{items.forEach(({c})=>cb.checked?LOOT_SEL.add(c):LOOT_SEL.delete(c));ctx.refresh()};
  ctd.append(cb);tr.append(ctd);

  // User
  const utd=el('td',null,'mono loot-user');
  const userName=el('span',c0.user||'—','loot-user-name');utd.append(userName);
  if(lootScope(c0)==='domain'){userName.classList.add('loot-domain-name');const badge=el('span','◆ Domain','loot-domain-badge');badge.title='Domain account';utd.append(badge)}
  if(lootIsServiceAccount(c0)){userName.classList.add('loot-service-name');const badge=el('span','Service','loot-service-badge');badge.title='Service account';utd.append(badge)}
  if(lootDupUsers().has(lootBareUser(c0.user).toLowerCase())){
    const kinds=[...new Set([...items].sort((x,y)=>credIsCrackOnly(x.c)-credIsCrackOnly(y.c)).map(({c})=>lootKindLabel(c)))].join(' + ');
    utd.append(el('span',' ('+lootScope(c0)+', '+kinds+')','loot-user-tag'));
  }
  if(items.some(({c})=>lootIsNew(c))){const n=el('span','NEW','loot-new');n.title='Added in the last 30 minutes';utd.append(n)}
  if(c0.note&&!isAutologon){const n=el('span',' ⚠','loot-note');n.title=c0.note;utd.append(n)}
  const tags=[...new Set(items.flatMap(({c})=>c.tags||[]))];
  if(tags.length){
    const tw=el('span',null,'loot-tags');
    for(const t of tags){
      const chip=el('span',t,'loot-tag');
      const x=el('button','×','loot-via-x');x.title='Remove tag '+t;
      x.onclick=e=>{e.stopPropagation();items.forEach(({c})=>{if(c.tags){c.tags=c.tags.filter(v=>v!==t);if(!c.tags.length)delete c.tags}});save();renderAll()};
      chip.append(x);tw.append(chip);
    }
    utd.append(tw);
  }
  /* Paths: 👑 / 🎯 on any cred whose account holds or reaches Domain Admin in
     the imported BloodHound graph - the one to work, or to crack first */
  const pui=pathsForLoot();
  const pcred=c=>({user:c.user,scope:lootScope(c),domain:c.domain||'',kind:c.kind||c.type||''});
  const leaf=pui&&(items.map(({c})=>pui.leafFor(pcred(c))).find(x=>x&&!x.crackFirst)||items.map(({c})=>pui.leafFor(pcred(c))).find(Boolean));
  if(leaf)utd.prepend(lootPathsMark(leaf));   // in front: a long name is cut off at the end of the cell
  tr.append(utd);

  // Secret: one line per secret, type badge inline; past the first, folded
  const std=el('td',null,'loot-secret-cell');
  const open=LOOT_OPEN.has('sec|'+key);
  items.forEach(({c,idx},i)=>{
    const line=el('div',null,'loot-sline'+(credIsCrackOnly(c)?' is-crack':''));
    if(i>0&&!open)line.hidden=true;
    const star=el('button',c.active?'★':'☆','loot-star'+(c.active?' on':''));
    star.title=c.active?'Active cred — commands use this one':'Set as the cred commands use';
    star.onclick=()=>{const was=c.active;L.creds.forEach(x=>x.active=false);c.active=!was;save();renderAll()};
    const sp=lootSecretControls(c);
    let kind;
    if(credGroup(c)==='unknown'){
      kind=el('select',null,'loot-kind-set');kind.title='No type yet - pick one so Active cred can group this cred';
      const o0=el('option','set type…');o0.value='';kind.append(o0);
      for(const k of LOOT_KINDS){const o=el('option',k);o.value=k;kind.append(o)}
      kind.onchange=()=>{if(!kind.value)return;c.kind=kind.value;delete c.type;save();renderAll()};
    }else{
      kind=el('span',lootKindLabel(c),'loot-kind '+(c.kind||c.type||''));
      if(credIsCrackOnly(c))kind.title='Crack-only: it cannot authenticate - see Crack-only below';
    }
    const del=el('button','✕','loot-del');del.title='Delete this secret';
    del.onclick=()=>{const j=L.creds.indexOf(c);L.creds.splice(j>=0?j:idx,1);save();renderAll()};
    line.append(star,sp,kind,del);
    if(/^cloudbase-init$/i.test(lootBareUser(c.user))&&!LOOT_HASH_KINDS.has(c.kind||c.type||'')){
      const v=el('span','⚠ may rotate on reboot','loot-volatile');
      v.title='cloudbase-init resets this account\'s password every time its service starts (each boot or revert), so this cleartext may stop working after the next reboot or revert. Use it now; do not build on it.';
      line.append(v);
    }
    std.append(line);
    if(i===0&&items.length>1){
      const more=el('button',open?'▴ fold':`${items.length} secrets ▸`,'loot-more');
      more.title=items.map(({c})=>lootKindLabel(c)).join(' + ');
      more.onclick=ev=>{ev.stopPropagation();
        if(LOOT_OPEN.has('sec|'+key))LOOT_OPEN.delete('sec|'+key);else LOOT_OPEN.add('sec|'+key);
        const now=LOOT_OPEN.has('sec|'+key);
        std.querySelectorAll('.loot-sline').forEach((l,j)=>{if(j>0)l.hidden=!now});
        more.textContent=now?'▴ fold':`${items.length} secrets ▸`;
      };
      std.append(more);
    }
  });
  tr.append(std);

  // Scope
  const sctd=el('td',null,'loot-scope-cell');
  const scSel=document.createElement('select');scSel.className='loot-scope-sel';
  LOOT_SCOPES.forEach(sc=>{const o=el('option',sc);o.value=sc;if(lootScope(c0)===sc)o.selected=true;scSel.append(o)});
  scSel.title='Auto from the username and the box Domain field. Change it if it guessed wrong.';
  scSel.onchange=()=>{items.forEach(({c})=>{c.scope=scSel.value;c.scopeHand=true});save();renderAll()};
  sctd.append(scSel);tr.append(sctd);

  // Works on: the box picked / validity grid, then the nxc logins (admin first,
  // refusals last); three chips show, the rest fold under "+N more"
  const wtd=el('td');const wbox=el('div',null,'loot-works');wtd.append(wbox);
  const chips=[];
  const valid=state.workspaces.filter(m=>getCredVal(cw,m.name||m.target)==='valid'||getCredVal(cw,m.target)==='valid').map(m=>m.name);
  const hosts=[...new Set([(cw.works&&cw.works!=='unknown')?cw.works:'',...valid].filter(Boolean))];
  const viaFor=(host,proto)=>host===cw.works?lootVias(cw).find(v=>
    v.toLowerCase().split(/\s+/)[0]===String(proto).toLowerCase()):null;
  const hostFor=p=>state.workspaces.find(w=>w.target===p.host||w.name===p.host)?.name||p.hostname||p.host;
  const observed=items.flatMap(({c})=>(c.probes||[]).filter(p=>p.result!=='fail'));
  hosts.forEach(h=>{
    const vias=h===cw.works?lootVias(cw):[];
    if(!vias.length){if(!observed.some(p=>hostFor(p)===h))chips.push(el('span',h,'loot-host'));return}
    vias.forEach(v=>{
      if(observed.some(p=>hostFor(p)===h&&viaFor(h,p.proto)===v))return;
      const chip=el('span',h+' · '+v,'loot-host loot-host-via');
      const x=el('button','×','loot-via-x');x.title='Remove '+v;
      x.onclick=e=>{e.stopPropagation();lootRemoveVia(cw,v)};
      chip.append(x);chips.push(chip);
    });
  });
  /* Recorded login evidence belongs to Loot in either view. */
  {
    const good=[],bad=[];
    for(const {c} of items){
      const ps=c.probes||[];
      for(const p of ps.filter(q=>q.result!=='fail')){
        const chip=el('span',`${hostFor(p)} · ${viaFor(hostFor(p),p.proto)||p.proto}${p.result==='admin'?' · Pwn3d!':''}`,'loot-host loot-probe'+(p.result==='admin'?' is-admin':''));
        chip.title=`${p.result} on ${p.proto} at ${p.host}${p.hostname&&p.hostname!==p.host?' ('+p.hostname+')':''} - ${p.src||'manual'}`;
        const x=el('button','×','loot-via-x');x.title='Forget this login';
        x.onclick=e=>{e.stopPropagation();c.probes=c.probes.filter(q=>q!==p);save();renderAll()};
        chip.append(x);good.push([p.result==='admin'?0:1,chip]);
      }
      // refusals, one chip per box: an nxc_plus run refuses on many protocols at once
      const byBox=new Map();
      for(const p of ps.filter(q=>q.result==='fail')){const k=p.hostname||p.host;if(!byBox.has(k))byBox.set(k,[]);byBox.get(k).push(p)}
      for(const [box,fs] of byBox){
        const chip=el('span',`${box} ✗ ${fs.map(p=>p.proto).join(', ')}`,'loot-host loot-probe is-fail');
        chip.title=`refused on ${fs.map(p=>p.proto).join(', ')} at ${fs[0].host} - ${fs[0].src||'manual'}`;
        const x=el('button','×','loot-via-x');x.title='Forget these refusals';
        x.onclick=e=>{e.stopPropagation();c.probes=c.probes.filter(q=>!fs.includes(q));save();renderAll()};
        chip.append(x);bad.push(chip);
      }
    }
    good.sort((x,y)=>x[0]-y[0]);
    chips.push(...good.map(x=>x[1]),...bad);
  }
  if(!chips.length)wbox.append(el('span',cw.works==='unknown'?'untested':'—','muted'));
  const cOpen=LOOT_OPEN.has('chips|'+key);
  chips.forEach((ch,i)=>{if(i>=3&&!cOpen)ch.hidden=true;wbox.append(ch)});
  if(chips.length>3){
    const more=el('button',cOpen?'▴ fewer':`+ ${chips.length-3} more ▸`,'loot-more loot-chips-more');
    more.onclick=ev=>{ev.stopPropagation();
      if(LOOT_OPEN.has('chips|'+key))LOOT_OPEN.delete('chips|'+key);else LOOT_OPEN.add('chips|'+key);
      const now=LOOT_OPEN.has('chips|'+key);
      chips.forEach((ch,i)=>{if(i>=3)ch.hidden=!now});
      more.textContent=now?'▴ fewer':`+ ${chips.length-3} more ▸`;
    };
    wbox.append(more);
  }
  const controls=el('div',null,'loot-probes');wtd.append(controls);
  if(cw.works&&cw.works!=='unknown'){
    const add=document.createElement('select');add.className='loot-via-add';add.title='Also works over…';
    const o0=el('option','+ protocol');o0.value='';add.append(o0);
    LOOT_VIA.filter(v=>!lootVias(cw).includes(v)).forEach(v=>{const o=el('option',v);o.value=v;add.append(o)});
    const oOther=el('option','other…');oOther.value='__other';add.append(oOther);
    add.onchange=()=>{
      if(add.value==='__other'){const v=prompt('Service / port this credential also works on:');lootAddVia(cw,v);add.value='';return}
      lootAddVia(cw,add.value);
    };
    controls.append(add);
  }
  {
    const pr=el('div');
    const add=el('button','Mark result','loot-probe-add');
    add.onclick=ev=>{ev.stopPropagation();
      const f=el('div',null,'loot-probe-form');
      const bx=document.createElement('select');state.workspaces.forEach(w=>{const o=el('option',w.name);o.value=w.name;bx.append(o)});
      bx.value=current().name;bx.setAttribute('aria-label','Box');
      const secret=document.createElement('select');secret.setAttribute('aria-label','Credential used');
      items.forEach(({c},index)=>{const o=el('option',String(index+1)+' · '+lootKindLabel(c));o.value=String(index);secret.append(o)});
      if(items.length>1)f.append(secret);
      const pp=document.createElement('select');pp.setAttribute('aria-label','Protocol');['smb','winrm','mssql','rdp','ssh','wmi','ldap'].forEach(v=>{const o=el('option',v);o.value=v;pp.append(o)});
      const ad=document.createElement('input');ad.type='checkbox';const al=el('label',' Pwn3d! observed','loot-probe-admin');al.prepend(ad);
      const ok=el('button','Save result','copy-btn');
      ok.onclick=()=>{addProbe(items[Number(secret.value)].c,{host:bx.value,proto:pp.value,result:ad.checked?'admin':'login',src:'manual'});save();renderAll()};
      const cancel=el('button','Cancel','copy-btn');cancel.onclick=()=>pr.replaceChildren(add);
      f.append(bx,pp,al,ok,cancel);pr.replaceChildren(f);bx.focus();
    };
    pr.append(add);controls.prepend(pr);
  }
  tr.append(wtd);

  // Actions: ⚡ spray, ⛓ Paths, ✎ edit the representative cred's user / works / via
  const dtd=el('td',null,'loot-acts');
  const sprayBtn=el('button','⚡','loot-spray-btn');
  sprayBtn.title='Spray: nxc smb/winrm/rdp + nxc_plus lines for this account against every box in Loot (a crack-only hash shows its hashcat ladder)';
  sprayBtn.setAttribute('aria-label','Show ways to use '+(c0.user||'this credential'));
  sprayBtn.onclick=(ev)=>{ev.stopPropagation();lootSprayCred(tr,items.map(x=>x.c))};
  dtd.append(sprayBtn);
  /* Paths: domain and machine accounts only - a local account is not in the domain graph */
  if(pathsEnabled()&&(lootScope(c0)==='domain'||lootScope(c0)==='machine')){
    const pb=el('button','⛓','loot-paths-btn');
    pb.title='Paths: open this account and show its shortest path to Domain Admin';
    pb.setAttribute('aria-label','Open Paths for '+(c0.user||'this account'));
    pb.onclick=ev=>{ev.stopPropagation();openPathsFor(c0)};
    dtd.append(pb);
  }
  const editBtn=el('button','✎','loot-edit');editBtn.title='Edit user / works-on';
  editBtn.setAttribute('aria-label','Edit '+(c0.user||'this account'));
  editBtn.onclick=()=>{
    const uIn=el('input','','loot-edit-in');uIn.value=cw.user||'';
    const wIn=document.createElement('select');wIn.className='loot-edit-in';
    const wBlank=el('option','— works on —');wBlank.value='';wIn.append(wBlank);
    const wUnk=el('option','unknown');wUnk.value='unknown';if((cw.works||'')==='unknown')wUnk.selected=true;wIn.append(wUnk);
    state.workspaces.forEach(m=>{const op=el('option',m.name);op.value=m.name;if((cw.works||'')===m.name)op.selected=true;wIn.append(op)});
    utd.textContent='';utd.append(uIn);
    const vIn=lootViaInput(cw.via);vIn.classList.add('loot-edit-in');
    wtd.textContent='';wtd.append(wIn,vIn);
    dtd.textContent='';
    const saveBtn=el('button','✓','loot-save');saveBtn.title='Save';
    saveBtn.onclick=()=>{
      const nu=uIn.value.trim();
      // renaming the user applies to every secret merged into this row;
      // naming the autologon owner clears its "find the owner" note and ⚠
      if(nu&&nu!==cw.user)items.forEach(({c})=>{c.user=nu;if(isAutologon)delete c.note});
      cw.works=wIn.value.trim();cw.via=vIn.value.trim();save();renderAll();
    };
    const cancel=el('button','✕','loot-del');cancel.title='Cancel';cancel.onclick=()=>renderAll();
    dtd.append(saveBtn,cancel);
    uIn.focus();
  };
  dtd.append(editBtn);tr.append(dtd);
  if(!isAutologon)return tr;
  /* "Find the owner" for an autologon row: two reg queries to run on the box
     the dump came from. Folded behind the (?) on the row, not a box in the list. */
  const hintTr=el('tr',null,'loot-hint-row');
  hintTr.hidden=!LOOT_OPEN.has('hint|'+key);
  const htd=el('td');htd.colSpan=tr.children.length;
  const box=el('div',null,'loot-hint');
  box.append(el('div','Find the owner — run on the box the dump came from:','loot-hint-lab'));
  for(const cmd of ['reg query "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon" /v DefaultUserName',
                    'reg query "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon" /v DefaultDomainName']){
    const row=el('div',null,'cmd-row loot-hint-cmd');
    const code=el('code',null,'cmd-code');previewControls(code,row,()=>cmd)();
    const copy=el('button','Copy','copy-btn');copy.onclick=()=>copyText(cmd,copy);
    row.append(code,copy);box.append(row);
  }
  box.append(el('div','DefaultDomainName = the domain → set scope Domain; = the hostname → Local. Empty → leave as is. Then ✎ the row to the real username.','muted loot-hint-note'));
  htd.append(box);hintTr.append(htd);
  const q=el('button','?','loot-hint-btn');q.title='Whose is this? Show the two reg queries that name the autologon account';
  q.onclick=ev=>{ev.stopPropagation();
    if(LOOT_OPEN.has('hint|'+key))LOOT_OPEN.delete('hint|'+key);else LOOT_OPEN.add('hint|'+key);
    hintTr.hidden=!LOOT_OPEN.has('hint|'+key);
  };
  utd.querySelector('.loot-user-name').after(q);
  const frag=document.createDocumentFragment();frag.append(tr,hintTr);return frag;
}

/* Spray lists for one group (sprayListsOf, split by scope) and a filled nxc
   spray panel. A standalone set has no domain, so only the local lists show. */
const LOOT_HASH_KINDS=new Set(['hash','ntlm','dcc2','net-ntlmv2','kerberoast','as-rep','shadow']);
function lootSpray(creds,g){
  const L=loot();
  const d=document.createElement('details');d.className='loot-spray';
  const SK='oscp-atlas-spray-open-'+g;
  try{d.open=localStorage.getItem(SK)==='1'}catch(e){}
  d.ontoggle=()=>{try{localStorage.setItem(SK,d.open?'1':'0')}catch(e){}};
  const uniq=a=>[...new Set(a.filter(Boolean))];
  const built=sprayListsOf(creds,g==='ad');
  const machineAccts=uniq(creds.map(c=>(c.user||'').trim()).filter(u=>u.endsWith('$')));
  const names=g==='ad'
    ?['users_domain.txt','users_local.txt','passwords_domain.txt','passwords_local.txt','hashes_domain.txt','hashes_local.txt']
    :['users_local.txt','passwords_local.txt','hashes_local.txt'];
  const lists=names.map(n=>[n,built[n]]);

  const spAll=(L.sprayLists=L.sprayLists||{});
  const spL=g==='ad'?spAll:(spAll.__sa=spAll.__sa||{});
  const alwaysShow=g==='ad'?'users_domain.txt':'users_local.txt';
  const shown=lists.filter(([n,a])=>a.length||spL[n]!=null||n===alwaysShow);
  const sum=document.createElement('summary');sum.className='loot-h loot-spray-head';
  sum.textContent='Spray lists ('+(shown.length?shown.map(([n])=>n).join(', '):'none yet')+')';
  d.append(sum);

  const block=(name,arr)=>{
    const wrap=el('div',null,'spray-block');
    const head=el('div',null,'spray-head');
    const content=()=>{
      if(spL[name]==null)return arr.join('\n');
      if(!name.startsWith('passwords_'))return spL[name];
      const prior=new Set(L.listEditBases?.[g]?.[name]||[]);
      return [...new Set([...spL[name].split('\n'),...arr.filter(line=>!prior.has(line))].map(s=>s.trim()).filter(Boolean))].join('\n');
    };
    const count=()=>content().split('\n').filter(x=>x.trim()).length;
    const edited=spL[name]!=null;
    head.append(el('span',name+' ('+count()+')'+(edited?(name.startsWith('passwords_')?' · edited + Loot':' · edited'):''),'spray-name'));
    const editBtn=el('button','✎','copy-btn');editBtn.title='Hand-edit this list';
    const cList=el('button','Copy list','copy-btn');cList.onclick=()=>copyText(content(),cList);
    const cFile=el('button','Copy as file','copy-btn');cFile.title='A heredoc that writes '+name+' on Kali';
    cFile.onclick=()=>copyText('cat > '+name+" <<'EOF'\n"+content()+'\nEOF',cFile);
    head.append(editBtn,cList,cFile);
    if(edited){
      const rst=el('button','↺','copy-btn');rst.title='Reset to the built list';
      rst.onclick=()=>{delete spL[name];if(L.listEditBases?.[g])delete L.listEditBases[g][name];save();renderLoot()};head.append(rst);
    }
    const pre=el('pre',content()||'(none)','spray-pre');
    editBtn.onclick=()=>{
      const taE=el('textarea',null,'spray-edit');taE.value=content();
      pre.replaceWith(taE);fitSprayEditor(taE);taE.focus();
      editBtn.style.display='none';cList.style.display='none';cFile.style.display='none';
      const saveB=el('button','✓ Save','copy-btn');
      saveB.onclick=()=>{
        spL[name]=taE.value.replace(/\n+$/,'');
        const bases=L.listEditBases??={};
        (bases[g]??={})[name]=name.startsWith('passwords_')?arr.slice():[];
        save();renderLoot();
      };
      const cancelB=el('button','✕','copy-btn');cancelB.onclick=()=>renderLoot();
      head.append(saveB,cancelB);
    };
    wrap.append(head,pre);return wrap;
  };
  const grid=el('div',null,'loot-list-grid');
  d.append(grid);
  for(const [n,a] of shown){
    const card=block(n,a);
    grid.append(card);
    if(n==='users_domain.txt'&&g==='ad'){
      const add=document.createElement('details');add.className='spray-add';
      const as=document.createElement('summary');as.textContent='+ Add enumerated usernames'+(enumUsers().length?' ('+enumUsers().length+' added)':'');
      add.append(as);
      add.append(el('p','Accounts you have no password for are the ones worth spraying. Export them, then paste the file here: '
        +sub("nxc ldap $DC_IP -u '<USER>' -p '<PASS>' --users-export users.txt"),'muted'));
      const taU=el('textarea',null,'spray-add-ta');
      taU.placeholder='A plain list, raw nxc ldap --users output, or DOMAIN\\user lines';
      const btn=el('button','+ Add to users_domain.txt','copy-btn');btn.onclick=()=>{addEnumUsers(taU.value);taU.value=''};
      add.append(taU,btn);
      if(enumUsers().length){
        const clr=el('button','Clear '+enumUsers().length+' added','copy-btn');
        clr.onclick=()=>{if(confirm('Remove all usernames you added by hand?')){L.enumUsers=[];save();renderLoot()}};
        add.append(clr);
      }
      card.append(add);
    }
  }
  if(machineAccts.length)
    d.append(el('p','Left out of the user lists: '+machineAccts.join(', ')+' (machine accounts have random 120-character passwords).','muted spray-excluded'));

  d.append(lootSprayPanel(g));
  return d;
}

function fitSprayEditor(input){
  const resize=()=>{input.style.height='auto';input.style.height=input.scrollHeight+'px'};
  input.addEventListener('input',resize);
  requestAnimationFrame(resize);
}

/* The spray panel: an nxc_plus line (primary) and a plain nxc line (fallback),
   both aimed at the header Target IP - set it yourself to the host or address
   you want to sweep. Pick a list pair as the Active cred up top and both lines
   fill with the list files; the button saves those four files. */
function lootSprayPanel(g){
  const d=document.createElement('details');d.className='loot-spray-panel';
  const SK='oscp-atlas-spraypanel-'+g;
  try{d.open=localStorage.getItem(SK)==='1'}catch(e){}
  d.ontoggle=()=>{try{localStorage.setItem(SK,d.open?'1':'0')}catch(e){}};
  const sum=document.createElement('summary');sum.className='loot-h loot-spray-head';
  sum.textContent='Spray these lists at the Target IP';d.append(sum);
  const sp=sprayPair();
  d.append(el('p',sp?('Spraying '+sp.users+' + '+sp.secrets+' (change it in Active cred). Target is the header Target IP.')
    :'Showing a single cred. Pick a list pair in Active cred to spray the lists.','muted'));
  const lines=[['nxc_plus',"nxc_plus -t $IP -u user -p '<PASS>'"],
               ['nxc (fallback)',"nxc smb $IP -u user -p '<PASS>'"]];
  for(const [lab,raw] of lines){
    const resolved=sub(raw);
    const r=el('div',null,'spray-cmd');
    r.append(el('div',lab,'spray-cmd-lab'));
    const code=el('code',null,'cmd-code spray-cmd-code');
    const copy=el('button','Copy','copy-btn');copy.onclick=()=>copyText(resolved,copy);
    const rowc=el('div',null,'cmd-row');rowc.append(code,copy);previewControls(code,rowc,()=>resolved)();
    r.append(rowc);d.append(r);
  }
  const dl=el('button','Download lists','copy-btn spray-dl');
  dl.title='Save users_, passwords_ and hashes_ (domain + local) .txt';
  dl.onclick=()=>downloadSprayLists();
  d.append(dl);
  return d;
}

/* ---------- Theme ---------- */
const THEME_KEY='oscp-atlas-theme';
function applyTheme(mode){
  const dark=mode==='dark';
  document.documentElement.classList.toggle('dark',dark);
  const btn=$('theme');if(btn)btn.textContent=dark?'☀ Light':'🌙 Dark';
  try{localStorage.setItem(THEME_KEY,mode)}catch(e){}
}
(function initPageSections(){
  const PS_KEY='oscp-atlas-ps-open';
  let ps={};
  try{ps=JSON.parse(localStorage.getItem(PS_KEY)||'{}')}catch(e){}
  document.querySelectorAll('.page-section').forEach(d=>{
    const k=d.id;
    if(ps[k]!==undefined)d.open=ps[k];
    d.ontoggle=()=>{ps[k]=d.open;try{localStorage.setItem(PS_KEY,JSON.stringify(ps))}catch(e){}};
  });
})();

(function initTheme(){
  let mode='light';
  try{mode=localStorage.getItem(THEME_KEY)||(window.matchMedia&&window.matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light')}catch(e){}
  applyTheme(mode);
})();

/* ---------- Tab layout (top / side) ---------- */
const TABPOS_KEY='oscp-atlas-tabpos';
function applyTabPos(pos){
  const side=pos==='side';
  document.body.classList.toggle('tabs-side',side);
  const btn=$('toggle-tabpos');
  if(btn){btn.textContent=side?'▤':'▥';btn.title=side?'Tabs on the side — click for tabs on top':'Tabs on top — click for tabs on the side'}
  try{localStorage.setItem(TABPOS_KEY,pos)}catch(e){}
}
(function initTabPos(){
  let pos='top';
  try{pos=localStorage.getItem(TABPOS_KEY)||'top'}catch(e){}
  applyTabPos(pos);
})();

/* ---------- Sidebar width (side tab layout) ---------- */
const SIDEW_KEY='oscp-atlas-sidew',SIDEW_MIN=200,SIDEW_MAX=560;
function applySideWidth(px){
  const w=Math.round(Math.min(SIDEW_MAX,Math.max(SIDEW_MIN,px)));
  document.documentElement.style.setProperty('--side-w',w+'px');
  try{localStorage.setItem(SIDEW_KEY,String(w))}catch(e){}
  return w;
}
function sideWidth(){
  return parseInt(getComputedStyle(document.documentElement).getPropertyValue('--side-w'),10)||300;
}
(function initSideWidth(){
  let w=300;
  try{const s=parseInt(localStorage.getItem(SIDEW_KEY),10);if(Number.isFinite(s))w=s}catch(e){}
  applySideWidth(w);
})();
/* ---------- Colour palette ---------- */
const PALETTE_KEY='oscp-atlas-palette';
const PALETTES=['signal','ember','ice','mono'];
const PALETTE_NAMES={signal:'Signal',ember:'Ember',ice:'Ice',mono:'Muted'};
function applyPalette(name){
  const p=PALETTES.includes(name)?name:'signal';
  document.documentElement.setAttribute('data-palette',p);
  const b=$('palette');
  if(b){b.textContent='🎨 '+PALETTE_NAMES[p];b.title='Colour palette: '+PALETTE_NAMES[p]+' — click to change'}
  try{localStorage.setItem(PALETTE_KEY,p)}catch(e){}
}
(function initPalette(){
  let p='signal';
  try{p=localStorage.getItem(PALETTE_KEY)||'signal'}catch(e){}
  applyPalette(p);
})();

/* ---------- Icon-rail collapse ---------- */
const RAIL_KEY='oscp-atlas-rail';
function applyRail(on){
  document.body.classList.toggle('rail',on);
  const btn=$('rail-toggle');
  if(btn){
    btn.title=on?'Expand tab sidebar':'Collapse tab sidebar to icons';
    btn.setAttribute('aria-label',btn.title);
    const chev=btn.querySelector('.rail-chev');if(chev)chev.textContent=on?'»':'«';
  }
  try{localStorage.setItem(RAIL_KEY,on?'1':'0')}catch(e){}
}
(function initRail(){
  let on=false;
  try{on=localStorage.getItem(RAIL_KEY)==='1'}catch(e){}
  applyRail(on);
})();

(function initResizer(){
  const rz=$('tab-resizer');if(!rz)return;
  let dragging=false;
  rz.addEventListener('mousedown',e=>{
    dragging=true;rz.classList.add('dragging');
    document.body.style.userSelect='none';document.body.style.cursor='col-resize';
    e.preventDefault();
  });
  window.addEventListener('mousemove',e=>{if(dragging)applySideWidth(e.clientX)});
  window.addEventListener('mouseup',()=>{
    if(!dragging)return;
    dragging=false;rz.classList.remove('dragging');
    document.body.style.userSelect='';document.body.style.cursor='';
  });
  rz.addEventListener('dblclick',()=>applySideWidth(300));
  rz.addEventListener('keydown',e=>{
    if(e.key==='ArrowLeft'){applySideWidth(sideWidth()-16);e.preventDefault()}
    else if(e.key==='ArrowRight'){applySideWidth(sideWidth()+16);e.preventDefault()}
    else if(e.key==='Home'){applySideWidth(300);e.preventDefault()}
  });
})();

/* ---------- Reset (with warning) ---------- */
function resetAll(){
  const w=current();
  const done=data.filter(i=>isDone(chk(w,i.id).status)).length;
  const L=state.loot||{creds:[],flags:[]};
  const msg='⚠ RESET EVERYTHING?\n\nThis erases ALL progress on ALL machines:\n'
    +`• ${state.workspaces.length} workspace(s)\n`
    +`• every status, note and flag\n`
    +`• ${(L.creds||[]).length} saved cred(s) and ${(L.flags||[]).length} flag(s) in Loot\n\n`
    +'This CANNOT be undone. Export a backup first if unsure.\n\nType OK to wipe.';
  if(!confirm(msg))return;
  if(!confirm('Last chance — really erase everything and start fresh?'))return;
  state={version:2,active:0,workspaces:[fresh('Practice lab')],loot:{creds:[],flags:[]}};
  setPhase(data.length?data[0].phase:'All');
  save();fields();setPage('checklist');
  notify('All progress reset. Fresh start — '+data.length+' tasks ready.');
}

/* ---------- Events ---------- */
document.querySelectorAll('.page-btn').forEach(b=>b.onclick=()=>setPage(b.dataset.page));
updateExamBadge();
// the clock has to tick without re-rendering the checklist beneath it
setInterval(updateExamBadge,30000);
const rpt=$('report-draft');
if(rpt)rpt.onclick=downloadReportDraft;
// The tab strip is the navigation: it starts open. The old first-visit fold
// belonged to the click that switched to exam mode; the layout is permanent
// now, and folding on load hid every tab in a fresh browser.
const themeBtn=$('theme');if(themeBtn)themeBtn.onclick=()=>applyTheme(document.documentElement.classList.contains('dark')?'light':'dark');
const resetBtn=$('reset');if(resetBtn)resetBtn.onclick=resetAll;
const cfgPaths=$('cfg-paths');if(cfgPaths)cfgPaths.onchange=()=>{pathsState().enabled=cfgPaths.checked;save();applyPathsFlag()};
/* Paths high contrast: black canvas, white edges and labels, bright fills - for exam screenshots. This browser only. */
const cfgPathsHc=$('cfg-paths-hc');
if(cfgPathsHc){try{cfgPathsHc.checked=localStorage.getItem('oscp-atlas-paths-hc')==='1'}catch(e){}
  cfgPathsHc.onchange=()=>{try{localStorage.setItem('oscp-atlas-paths-hc',cfgPathsHc.checked?'1':'0')}catch(e){};if(page==='paths')renderPaths()}}
const CFG_KEY='oscp-atlas-config-open';
const tc=$('toggle-config');if(tc)tc.onclick=()=>{
  const open=$('config-bar').classList.toggle('collapsed')===false;
  try{localStorage.setItem(CFG_KEY,open?'1':'0')}catch(e){}
};
const tn=$('toggle-notes');if(tn)tn.onclick=()=>$('notes-panel').classList.toggle('collapsed');
const ncl=$('notes-close');if(ncl)ncl.onclick=()=>$('notes-panel').classList.add('collapsed');
const tp=$('toggle-tabpos');if(tp)tp.onclick=()=>applyTabPos(document.body.classList.contains('tabs-side')?'top':'side');
const rt=$('rail-toggle');if(rt)rt.onclick=()=>applyRail(!document.body.classList.contains('rail'));
const pal=$('palette');if(pal)pal.onclick=(e)=>{
  e.stopPropagation();
  // Remove any existing popup
  let old=document.querySelector('.palette-popup');if(old){old.remove();return}
  const popup=el('div',null,'palette-popup');
  const SWATCHES={
    signal:['#ff5d52','#18c8e0','#ffb01f','#c07bff','#2fd98a'],
    ember:['#ff4d4d','#ff8c1a','#ffd11a','#ff5fa8','#7bd938'],
    ice:['#ff5f7a','#36b6ff','#4fd6c4','#8f8cff','#5fe0a0'],
    mono:['#e06c62','#9aa3ad','#d9b25a','#a99ec4','#79b894']
  };
  for(const p of PALETTES){
    const row=el('button',null,'pal-option');
    const cur=document.documentElement.getAttribute('data-palette')||'signal';
    if(p===cur)row.classList.add('pal-active');
    const name=el('span',PALETTE_NAMES[p],'pal-label');
    const dots=el('span',null,'pal-dots');
    for(const c of SWATCHES[p]){const d=el('span',null,'pal-dot');d.style.background=c;dots.append(d)}
    row.append(name,dots);
    row.onclick=(ev)=>{ev.stopPropagation();applyPalette(p);popup.remove()};
    popup.append(row);
  }
  pal.parentElement.style.position='relative';
  pal.parentElement.append(popup);
  const shut=()=>{popup.remove();document.removeEventListener('click',shut)};
  setTimeout(()=>document.addEventListener('click',shut),0);
};
const fs=$('filesync');
if(fs)fs.onclick=()=>{
  if(serverSync)pushServer();
  else if(syncState==='reconnect')reconnectFile();
  else if(fileHandle)writeFileNow();
  else linkFile();
};

$('workspace').onchange=()=>{state.active=Number($('workspace').value);save();fields()};
$('new').onclick=()=>{const name=prompt('Machine / workspace name (e.g. Standalone 1, Standalone 2, Standalone 3, AD Set)');if(!name?.trim())return;const m=fresh(name.trim());const cur=current();if(cur){m.attacker=cur.attacker||''}state.workspaces.push(m);state.active=state.workspaces.length-1;save();fields()};
function propagateDomain(w){
  if(w&&(w.role==='member'||w.role==='dc')&&!(w.domain||'').trim()){
    const ad=state.workspaces.find(m=>m!==w&&(m.role==='member'||m.role==='dc')&&(m.domain||'').trim());
    if(ad){w.domain=ad.domain;return true}
  }
  return false;
}
for(const key of ['domain'])$(key).oninput=()=>{current()[key]=$(key).value;save();renderAll()};
// Attacker IP (your tun0) is the same across the whole exam, so it maps to
// every machine — except any you deliberately gave a different value.
$('attacker').oninput=()=>{
  const nv=$('attacker').value;
  const old=current().attacker||'';
  for(const m of state.workspaces){
    if((m.attacker||'')===old||!(m.attacker||'').trim())m.attacker=nv;
  }
  current().attacker=nv;
  save();renderAll();
};
// Target IP is the primary interface's address — write through so
// ensureMachineFields (which reads target back FROM the primary iface) can't
// clobber what you just typed.
$('target').oninput=()=>{
  const w=current();
  ensureMachineFields(w);
  const prim=w.ifaces.find(f=>f.primary)||w.ifaces[0];
  if(prim)prim.ip=$('target').value;
  w.target=$('target').value;
  save();renderAll();
};
$('notebook-name').oninput=()=>{state.notebookName=$('notebook-name').value;save()};
$('cfg-cred').onchange=()=>{
  const v=$('cfg-cred').value;const creds=(state.loot&&state.loot.creds)||[];
  creds.forEach(c=>c.active=false);
  if(v.startsWith('L:')){setSprayPair(v.slice(2));}       // a spray list pair
  else{setSprayPair('');if(v!==''&&creds[+v])creds[+v].active=true;}
  save();renderAll();
  // a crack-only pick stays picked, but says why no auth line will take it
  const a=activeCred();
  if(credIsCrackOnly(a))showCredTip($('cfg-cred'),credCrackTip(a));
  else document.querySelectorAll('.cred-tip').forEach(e=>e.remove());
};
$('search').oninput=renderChecklist;$('filter').onchange=renderChecklist;
(function(){
  const gs=$('global-search'),ls=$('search'),cnt=$('search-count');
  if(!gs)return;
  let matchIdx=-1,marks=[];
  function focusMatch(){
    for(let tried=0;tried<marks.length;tried++){
      const mark=marks[matchIdx];
      const card=mark.closest('.task-card');
      if(card){
        card.classList.remove('collapsed');
        card.querySelector('.collapse-btn')?.setAttribute('aria-expanded','true');
        card.querySelector('.search-card-match')?.remove();
      }
      for(let d=mark.closest('details');d&&card?.contains(d);d=d.parentElement?.closest('details'))d.open=true;
      if(mark.getClientRects().length){
        mark.classList.add('hl-current');
        mark.scrollIntoView({behavior:'smooth',block:'center'});
        if(cnt)cnt.textContent=(matchIdx+1)+' / '+marks.length;
        return;
      }
      matchIdx=(matchIdx+1)%marks.length;
    }
    if(cnt)cnt.textContent='';
  }
  function updateMarks(){
    marks=Array.from(document.querySelectorAll('#checks mark'));
    const old=document.querySelector('mark.hl-current');
    if(old)old.classList.remove('hl-current');
    if(!marks.length){if(cnt)cnt.textContent='';matchIdx=-1;return}
    matchIdx=0;
    focusMatch();
  }
  function go(dir){
    if(!marks.length)return;
    marks[matchIdx].classList.remove('hl-current');
    matchIdx=(matchIdx+dir+marks.length)%marks.length;
    focusMatch();
  }
  gs.addEventListener('input',function(){
    if(ls)ls.value=gs.value;
    const cp=$('page-checklist');
    if(cp&&cp.hidden){
      document.querySelectorAll('.page-btn').forEach(function(b){b.classList.toggle('active',b.dataset.page==='checklist')});
      document.querySelectorAll('.page').forEach(function(p){p.hidden=true});
      cp.hidden=false;
    }
    renderChecklist();
    updateMarks();
  });
  gs.addEventListener('keydown',function(e){
    if(e.key==='Escape'){gs.value='';if(ls)ls.value='';renderChecklist();updateMarks();return}
    if(e.key==='Enter'){e.preventDefault();go(e.shiftKey?-1:1)}
  });
  var pb=$('search-prev'),nb=$('search-next');
  if(pb)pb.onclick=function(){go(-1)};
  if(nb)nb.onclick=function(){go(1)};
})();
$('add').onclick=()=>{const text=$('evidence').value.trim();if(!text)return;current().entries.push({type:$('type').value,text,time:new Date().toISOString()});$('evidence').value='';renderChecklist();save()};
/* The Export/Import buttons were removed from the header. The functions stay
   reachable from the console so a backup is still possible without them:
     atlasExport()            download a full JSON backup
     atlasImport()            pick a file and restore
   Server-side state and its 50 rolling snapshots are unaffected either way. */
function atlasExport(){download(state,'oscp-atlas-backup-'
  +new Date().toISOString().slice(0,19).replace(/[:T]/g,'-')+'.json')}
function atlasImport(){const f=$('file');if(f)f.click()}
window.atlasExport=atlasExport;window.atlasImport=atlasImport;
const nf=$('nmap-file');
if(nf)nf.onchange=()=>{const f=nf.files[0];if(f)handleNmapFile(f);nf.value=''};
const _fi=$('file');
if(_fi)_fi.onchange=async()=>{const f=$('file').files[0];if(!f)return;try{if(f.size>5000000)throw Error('Backup exceeds 5 MB');const next=JSON.parse(await f.text());if(!valid(next))throw Error('Not a valid Atlas v2 backup');if(!confirm('Replace workspaces? Export your current backup first.'))return;state=next;applyUserLayout();migrateDomainChecks();save();fields();renderAll();notify('Backup imported.')}catch(e){notify('Import failed: '+e.message)}finally{$('file').value=''}};
$('legacy').onclick=()=>{try{const old=JSON.parse(localStorage.getItem('oscp_checked')||'{}');if(!old||Array.isArray(old)||typeof old!=='object'||!Object.values(old).every(x=>typeof x==='boolean'))throw Error('Unexpected legacy data');current().legacy=old;save();renderChecklist();notify('Legacy completion IDs copied. Original browser data was not changed.')}catch(e){notify('Legacy read failed: '+e.message)}};

(async()=>{try{
  const saved=localStorage.getItem(KEY);
  if(saved){const parsed=JSON.parse(saved);if(!valid(parsed))throw Error('Stored backup is invalid; existing data has not been overwritten');state=parsed;
    state.workspaces.forEach(w=>{w.attacker=w.attacker||'';w.domain=w.domain||''});
  }

  // Prefer the inlined copy so the app works from file:// with no web server.
  // Fall back to fetch when served over http, e.g. during development.
  if(Array.isArray(window.__CURRICULUM__)&&window.__CURRICULUM__.length){
    // Copy, never alias: mergeCustomPhases() splices into `data`, and aliasing
    // meant the user's custom tasks were spliced into the global curriculum
    // itself. Anything re-reading window.__CURRICULUM__ then saw a polluted,
    // ever-growing list.
    data=window.__CURRICULUM__.slice();
  }else{
    const response=await fetch('curriculum.json');
    if(!response.ok)throw Error('Curriculum HTTP '+response.status);
    data=await response.json();
  }
  mergeCustomPhases();
  indexTaskScope();
  indexTaskNumbers();
  applyUserLayout();
  // Promote pre-V4 per-workspace progress on tasks that are now domain-scoped.
  const promoted=migrateDomainChecks();
  if(promoted)save();
  // Put the user back where they were rather than resetting to the first phase
  const view=loadView();
  if(view&&view.phase)view.phase=migratePhase(view.phase);
  phase=(view&&view.phase&&data.some(i=>i.phase===view.phase))
    ? view.phase
    : (data.length?data[0].phase:'All');
  fields();
  if(view&&(['checklist','summary','findings','workbook','loot'].includes(view.page)||(view.page==='paths'&&pathsEnabled()))&&view.page!==page){
    setPage(view.page);
  }
  // Restore the saved config-bar open/closed choice; fall back to opening it
  // on a fresh start (no target yet) so the IP fields are visible.
  {
    const cb=$('config-bar');
    let pref=null;try{pref=localStorage.getItem(CFG_KEY)}catch(e){}
    if(cb){
      if(pref==='1')cb.classList.remove('collapsed');
      else if(pref==='0')cb.classList.add('collapsed');
      else if(!(current().target||'').trim())cb.classList.remove('collapsed');
    }
  }
  const nb=$('notice');if(nb)nb.hidden=true;
}catch(e){notify('Startup failed: '+e.message)}

/* The sticky task head sits under the app bar and the filter row; both change
   height with the viewport, so measure rather than trust --header-h. */
function setStickTop(){
  const h=document.querySelector('body>header');const f=document.querySelector('.filters');
  let t=h?h.offsetHeight:0;
  if(f&&getComputedStyle(f).position==='sticky')t+=f.offsetHeight;
  document.documentElement.style.setProperty('--stick-top',t+'px');
}
setStickTop();window.addEventListener('resize',setStickTop);

/* Durable-storage setup runs AFTER the app is usable and can never block it.
   Both of these can hang indefinitely in some browsers, so they are raced
   against a timeout rather than awaited in the startup path. */
setTimeout(async()=>{
  const cap=(p,ms)=>Promise.race([p,new Promise(r=>setTimeout(()=>r(undefined),ms))]);
  try{
    if(navigator.storage&&navigator.storage.persist)await cap(navigator.storage.persist(),2500);
  }catch(e){}
  // Server storage wins when present; the file picker is the standalone fallback
  try{
    if(await cap(initServerSync(),6000))return;
  }catch(e){}
  try{
    const fromFile=await cap(restoreFromFile(),5000);
    if(fromFile&&(fromFile.savedAt||0)>(state.savedAt||0)){
      state=fromFile;
      state.workspaces.forEach(w=>{w.attacker=w.attacker||'';w.domain=w.domain||''});
      fields();
      notify('Loaded the newer copy from your linked file.');
    }
  }catch(e){setSync('off')}
},0);
})();
