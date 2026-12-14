/* Atlas Paths - parser: a BloodHound collector zip (or its JSON files) -> one
   compact attack graph. Plain JS, no build step: in the browser it registers
   window.AtlasPaths.parser (JSZip from vendor/jszip.min.js), in node it is a
   module and a CLI (node paths/parser.js <zip> prints the summary).

   Formats read:
     - bloodhound-python legacy and SharpHound 1.x (meta.version 4/5):
       computers carry LocalAdmins / RemoteDesktopUsers / DcomUsers /
       PSRemoteUsers, as {Results:[...]} (v5) or a bare array (v4)
     - SharpHound CE / bloodhound-ce-python (meta.version 5/6): computers carry
       LocalGroups, local group SID ends in -544/-555/-562/-580
   Everything a file lacks is simply absent from the graph: a -c Default
   collection or a missing file gives fewer edges, never an exception.

   The graph keeps only the 23 OSCP-common edges (EDGE_KINDS). ADCS ESC1-15,
   Azure / AzureAD and cross-forest trusts are out of scope on purpose: their
   rights are dropped here, and trusts only raise a warning. */
(function (root) {
  'use strict';

  const EDGE_KINDS = [
    'MemberOf', 'AdminTo', 'HasSession', 'CanRDP', 'CanPSRemote', 'ExecuteDCOM',
    'SQLAdmin', 'Owns', 'GenericAll', 'GenericWrite', 'WriteDacl', 'WriteOwner',
    'ForceChangePassword', 'AddMember', 'AddSelf', 'AllowedToDelegate',
    'AllowedToAct', 'GpLink', 'AllExtendedRights', 'DCSync', 'ReadLAPSPassword',
    'ReadGMSAPassword', 'Contains'];

  /* ACE RightName -> edge kind. GetChanges / GetChangesAll are not edges: a
     principal holding both on the domain gets one DCSync edge. Names a
     collector spells differently are folded in here. */
  const ACE_KIND = {
    Owns: 'Owns', GenericAll: 'GenericAll', GenericWrite: 'GenericWrite',
    WriteDacl: 'WriteDacl', WriteOwner: 'WriteOwner',
    ForceChangePassword: 'ForceChangePassword', 'User-Force-Change-Password': 'ForceChangePassword',
    AddMember: 'AddMember', AddMembers: 'AddMember', AddSelf: 'AddSelf',
    AllExtendedRights: 'AllExtendedRights', ReadLAPSPassword: 'ReadLAPSPassword',
    ReadGMSAPassword: 'ReadGMSAPassword'};

  /* Local group RID on a computer -> the edge its members get (CE LocalGroups). */
  const LOCAL_GROUP_KIND = {544: 'AdminTo', 555: 'CanRDP', 562: 'ExecuteDCOM', 580: 'CanPSRemote'};
  /* Legacy computer fields -> the same edges. */
  const LEGACY_GROUP_FIELD = {LocalAdmins: 'AdminTo', RemoteDesktopUsers: 'CanRDP',
    DcomUsers: 'ExecuteDCOM', PSRemoteUsers: 'CanPSRemote'};
  const SESSION_FIELDS = ['Sessions', 'PrivilegedSessions', 'RegistrySessions'];

  const TYPES = {user: 'User', computer: 'Computer', group: 'Group', domain: 'Domain',
    ou: 'OU', gpo: 'GPO', container: 'Container'};
  /* meta.type / file name suffix -> node type of its objects */
  const FILE_TYPES = {users: 'User', computers: 'Computer', groups: 'Group', domains: 'Domain',
    ous: 'OU', gpos: 'GPO', containers: 'Container'};

  const up = s => (typeof s === 'string' ? s.trim().toUpperCase() : '');
  const normType = t => TYPES[String(t || '').toLowerCase()] || (t ? 'Other' : 'Unknown');
  /* {Results:[...]} (v5/v6), a bare array (v4), or nothing */
  const results = x => (Array.isArray(x) ? x : (x && Array.isArray(x.Results) ? x.Results : []));
  const memberId = m => (typeof m === 'string' ? m
    : m && (m.ObjectIdentifier || m.MemberId || m.MemberSID || m.ObjectID));
  const memberType = m => (m && typeof m === 'object' ? (m.ObjectType || m.MemberType) : undefined);

  function readJson(text) {
    if (typeof text !== 'string') return text;
    return JSON.parse(text.replace(/^\uFEFF/, ''));
  }

  function fileType(name, doc) {
    const t = doc && doc.meta && String(doc.meta.type || '').toLowerCase();
    if (FILE_TYPES[t]) return t;
    const m = /(?:^|[_\-/\\])(users|computers|groups|domains|ous|gpos|containers)\.json$/i.exec(name || '');
    return m ? m[1].toLowerCase() : null;
  }

  /* files: {name: jsonText | parsedObject}. Returns the graph object. */
  function parseFiles(files, opts) {
    opts = opts || {};
    const nodes = [], index = new Map(), edges = [], seen = new Set(), warnings = [];
    const sources = [];
    let dataVersion = 0, sawLocalGroups = false, sawLegacyGroups = false, trusts = 0;
    const repl = {};   // domain id -> {GetChanges: [principal ids], GetChangesAll: [...]}

    function node(id, type) {
      id = up(id);
      if (!id) return -1;
      let i = index.get(id);
      if (i === undefined) {
        i = nodes.length;
        index.set(id, i);
        nodes.push({id, type: type || 'Unknown', name: id, stub: true});
      } else if (type && (nodes[i].type === 'Unknown' || nodes[i].type === 'Other')) {
        nodes[i].type = type;
      }
      return i;
    }
    function edge(src, dst, kind, srcType, dstType) {
      const s = node(src, srcType), d = node(dst, dstType);
      if (s < 0 || d < 0 || s === d) return;
      const k = EDGE_KINDS.indexOf(kind);
      const key = s + ':' + d + ':' + k;
      if (k < 0 || seen.has(key)) return;
      seen.add(key);
      edges.push([s, d, k]);
    }

    /* pass 1: every object becomes a real node, so stubs only remain for SIDs
       no file describes (a well-known principal, a partial collection). */
    const docs = [];
    for (const name of Object.keys(files || {})) {
      let doc;
      try { doc = readJson(files[name]); } catch (e) { warnings.push(`${name}: not JSON (${e.message}) - skipped`); continue; }
      const t = fileType(name, doc);
      if (!t) continue;
      const data = doc && Array.isArray(doc.data) ? doc.data : [];
      const v = Number(doc && doc.meta && doc.meta.version) || 0;
      dataVersion = Math.max(dataVersion, v);
      sources.push({file: name, type: t, version: v, count: data.length});
      docs.push([t, data]);
      for (const o of data) {
        if (!o || o.IsDeleted) continue;
        const i = node(o.ObjectIdentifier || o.ObjectSid || o.Properties && o.Properties.objectid, FILE_TYPES[t]);
        if (i < 0) continue;
        describe(nodes[i], o, FILE_TYPES[t]);
      }
    }
    if (!docs.length) warnings.push('no BloodHound JSON files found (users.json, computers.json, groups.json ...)');

    /* pass 2: edges */
    for (const [t, data] of docs) {
      for (const o of data) {
        if (!o || o.IsDeleted) continue;
        const id = up(o.ObjectIdentifier || o.ObjectSid || o.Properties && o.Properties.objectid);
        if (!id) continue;
        const type = FILE_TYPES[t];

        if (o.PrimaryGroupSID) edge(id, o.PrimaryGroupSID, 'MemberOf', type, 'Group');
        for (const m of o.Members || []) edge(memberId(m), id, 'MemberOf', normType(memberType(m)), 'Group');
        for (const c of o.ChildObjects || []) edge(id, memberId(c), 'Contains', type, normType(memberType(c)));
        for (const l of o.Links || []) edge(l && (l.GUID || l.Guid), id, 'GpLink', 'GPO', type);

        aces(o, id, type);

        for (const d of o.AllowedToDelegate || []) {
          const tid = memberId(d);
          if (tid && /^S-1-/i.test(tid)) edge(id, tid, 'AllowedToDelegate', type, normType(memberType(d)) === 'Unknown' ? 'Computer' : normType(memberType(d)));
        }
        for (const a of o.AllowedToAct || []) edge(memberId(a), id, 'AllowedToAct', normType(memberType(a)), type);
        for (const s of o.SPNTargets || []) {
          if (s && /sqladmin/i.test(s.Service || '')) edge(id, s.ComputerSID || s.ComputerSid, 'SQLAdmin', type, 'Computer');
        }

        if (type === 'Computer') {
          const n = nodes[index.get(id)];
          n.collect = {admins: collectState(o, 'admins'), sessions: collectState(o, 'sessions')};
          for (const f of SESSION_FIELDS) {
            for (const s of results(o[f])) {
              const u = s && (s.UserSID || s.UserId || s.UserSid);
              if (u) edge(id, u, 'HasSession', 'Computer', 'User');
            }
          }
          for (const f of Object.keys(LEGACY_GROUP_FIELD)) {
            if (o[f] === undefined) continue;
            sawLegacyGroups = true;
            for (const m of results(o[f])) edge(memberId(m), id, LEGACY_GROUP_FIELD[f], normType(memberType(m)), 'Computer');
          }
          for (const g of o.LocalGroups || []) {
            sawLocalGroups = true;
            const rid = Number(String(g && g.ObjectIdentifier || '').split('-').pop());
            const kind = LOCAL_GROUP_KIND[rid];
            if (!kind) continue;
            for (const m of results(g)) {
              const mt = normType(memberType(m));
              if (mt === 'Other' || mt === 'Unknown' && !/^S-1-5-21-/i.test(memberId(m) || '')) continue;  // LocalUser / LocalGroup: not a domain principal
              edge(memberId(m), id, kind, mt, 'Computer');
            }
          }
        }
        if (type === 'Domain') trusts += (o.Trusts || []).length;
      }
    }

    function aces(o, id, type) {
      const rights = new Map();   // principal -> Set of replication rights (domain object only)
      for (const a of o.Aces || []) {
        const p = a && (a.PrincipalSID || a.PrincipalSid);
        if (!p) continue;
        const r = a.RightName;
        if (r === 'GetChanges' || r === 'GetChangesAll') {
          if (!rights.has(up(p))) rights.set(up(p), {type: normType(a.PrincipalType), rights: new Set()});
          rights.get(up(p)).rights.add(r);
          continue;
        }
        const kind = ACE_KIND[r];
        if (kind) edge(p, id, kind, normType(a.PrincipalType), type);
      }
      for (const [p, v] of rights) {
        if (v.rights.has('GetChanges') && v.rights.has('GetChangesAll')) edge(p, id, 'DCSync', v.type, type);
        /* Kept per right too: AD splits them by default (Domain Controllers hold
           GetChangesAll, Enterprise DCs GetChanges), so a principal can hold the
           pair only through two groups. graph.js adds DCSync for that case once
           it has resolved nested membership. */
        if (type === 'Domain') for (const r of v.rights) {
          const d = repl[id] = repl[id] || {GetChanges: [], GetChangesAll: []};
          const i = node(p, v.type);
          if (i >= 0 && !d[r].includes(i)) d[r].push(i);
        }
      }
    }

    if (trusts) warnings.push(`${trusts} domain trust(s) collected - cross-domain and cross-forest paths are out of scope`);

    const count = t => nodes.filter(n => n.type === t && !n.stub).length;
    return {
      format: 'atlas-paths', version: 1,
      importedAt: opts.now || Date.now(),
      source: {name: opts.name || '', collector: sawLocalGroups ? 'ce' : (sawLegacyGroups ? 'legacy' : 'unknown'),
        dataVersion, files: sources},
      kinds: EDGE_KINDS.slice(),
      nodes, edges, repl, warnings,
      counts: {users: count('User'), computers: count('Computer'), groups: count('Group'),
        domains: count('Domain'), edges: edges.length}};
  }

  /* What the collector managed on one computer, so an empty answer can say
     why per host: 'ok' (data), 'empty' (collected, nothing in it), 'failed:
     <reason>' (FailureReason, or CE Status not connectable), 'absent' (the
     field is not in the file - not collected at all, e.g. -c DCOnly). */
  function collectState(o, what) {
    const st = o.Status;
    if (st && typeof st === 'object' && st.Connectable === false) return 'failed: ' + (st.Error || 'not connectable');
    let fields;
    if (what === 'admins') {
      const lg = (o.LocalGroups || []).find(g => /-544$/.test(String(g && g.ObjectIdentifier || '')));
      fields = lg ? [lg] : (o.LocalAdmins !== undefined ? [o.LocalAdmins] : []);
    } else fields = SESSION_FIELDS.filter(f => o[f] !== undefined).map(f => o[f]);
    if (!fields.length) return 'absent';
    if (fields.some(f => results(f).length)) return 'ok';
    /* one field that ran cleanly makes it "empty", not "failed": bloodhound-
       python collects Sessions but leaves PrivilegedSessions / RegistrySessions
       at Collected: false on every host */
    const ran = f => Array.isArray(f) || (f && f.Collected !== false && !f.FailureReason);
    if (fields.some(ran)) return 'empty';
    const why = fields.map(f => f && (f.FailureReason || (f.Collected === false ? 'not collected' : ''))).find(Boolean);
    return 'failed: ' + (why || 'not collected');
  }

  /* Properties -> the flags the queries read. Collector property names are
     lower-case in every version. */
  function describe(n, o, type) {
    const p = o.Properties || {};
    delete n.stub;
    n.type = type;
    if (p.name) n.name = up(p.name);
    const sam = p.samaccountname || (!p.name ? '' : type === 'Computer'
      ? String(p.name).split('.')[0] + '$'        // MS01.CORP.LOCAL -> ms01$
      : String(p.name).split('@')[0]);
    if (sam) n.sam = String(sam).toLowerCase();
    if (p.domain) n.domain = up(p.domain);
    else if (p.name && String(p.name).includes('@')) n.domain = up(String(p.name).split('@').pop());
    if (p.enabled !== undefined) n.enabled = !!p.enabled;
    const spns = Array.isArray(p.serviceprincipalnames) ? p.serviceprincipalnames : [];
    if (p.hasspn || (type === 'User' && spns.length)) n.hasspn = true;
    if (spns.length) n.spns = spns.slice(0, 8);
    if (p.dontreqpreauth) n.asrep = true;
    if (p.passwordnotreqd) n.pwnotreqd = true;
    if (p.unconstraineddelegation) n.unconstrained = true;
    if (p.admincount) n.admincount = true;
    if (p.isdc || o.IsDC) n.isdc = true;
    if (p.operatingsystem) n.os = String(p.operatingsystem);
    if (p.haslaps) n.haslaps = true;
    if (p.description) n.description = String(p.description).slice(0, 200);
  }

  async function parseZip(data, opts) {
    const JSZip = root.JSZip || (typeof require === 'function' ? require('../vendor/jszip.min.js') : null);
    if (!JSZip) throw new Error('JSZip is not loaded (vendor/jszip.min.js)');
    const zip = await JSZip.loadAsync(data);
    const files = {};
    const names = Object.keys(zip.files).filter(n => !zip.files[n].dir && /\.json$/i.test(n));
    for (const n of names) files[n] = await zip.files[n].async('string');
    return parseFiles(files, opts);
  }

  /* Merge a newly imported graph into the one already loaded, by object id.
     A node seen in both keeps the newer properties (a stub never overwrites
     a described node, and a per-host collection result the new zip lacks
     keeps the old one); edges and replication rights are the union, so a
     second collection from inside a box adds its sessions to the first.
     Returns {graph, mode: 'merged'|'replaced', added: {users, computers,
     edges}}. A zip from another domain replaces instead of mixing two. */
  function mergeGraphs(old, add) {
    if (!old || !old.nodes) return {graph: add, mode: 'replaced', added: null};
    const doms = g => new Set(g.nodes.filter(n => n.type === 'Domain' && !n.stub).map(n => n.id));
    const od = doms(old), nd = doms(add);
    if (od.size && nd.size && ![...nd].some(d => od.has(d))) return {graph: add, mode: 'replaced', reason: 'domain changed', added: null};
    const nodes = old.nodes.map(n => Object.assign({}, n));
    const index = new Map(nodes.map((n, i) => [n.id, i]));
    const before = {users: 0, computers: 0};
    for (const n of nodes) if (!n.stub) { if (n.type === 'User') before.users++; if (n.type === 'Computer') before.computers++; }
    const map = add.nodes.map(n => {
      let i = index.get(n.id);
      if (i === undefined) { i = nodes.length; index.set(n.id, i); nodes.push(Object.assign({}, n)); return i; }
      const cur = nodes[i];
      if (n.stub && !cur.stub) return i;                              // a stub never overwrites a described node
      const collect = cur.collect || n.collect ? Object.assign({}, cur.collect || {}) : undefined;
      if (collect) for (const [k, v] of Object.entries(n.collect || {})) if (v && v !== 'absent') collect[k] = v;
      nodes[i] = Object.assign({}, n);
      if (collect) nodes[i].collect = collect;
      return i;
    });
    const kinds = old.kinds.slice();
    const kmap = add.kinds.map(k => { let j = kinds.indexOf(k); if (j < 0) { j = kinds.length; kinds.push(k); } return j; });
    const edges = old.edges.map(e => e.slice());
    const seen = new Set(edges.map(e => e.join(':')));
    let addedEdges = 0;
    for (const [s, d, k] of add.edges) {
      const e = [map[s], map[d], kmap[k]], key = e.join(':');
      if (!seen.has(key)) { seen.add(key); edges.push(e); addedEdges++; }
    }
    const repl = {};
    for (const g of [old, add]) {
      const m = g === old ? (i => i) : (i => map[i]);
      for (const [dom, r] of Object.entries(g.repl || {})) {
        const t = repl[dom] = repl[dom] || {GetChanges: [], GetChangesAll: []};
        for (const right of ['GetChanges', 'GetChangesAll']) for (const i of r[right] || []) if (!t[right].includes(m(i))) t[right].push(m(i));
      }
    }
    const count = t => nodes.filter(n => n.type === t && !n.stub).length;
    const counts = {users: count('User'), computers: count('Computer'), groups: count('Group'), domains: count('Domain'), edges: edges.length};
    const graph = Object.assign({}, add, {nodes, edges, kinds, repl, counts,
      warnings: [...new Set([...(old.warnings || []), ...(add.warnings || [])])],
      source: Object.assign({}, add.source, {merged: [...((old.source && old.source.merged) || [old.source && old.source.name].filter(Boolean)), add.source && add.source.name].filter(Boolean)})});
    return {graph, mode: 'merged', mergedWith: old.source && old.source.name,
      added: {users: counts.users - before.users, computers: counts.computers - before.computers, edges: addedEdges}};
  }

  const api = {EDGE_KINDS, parseFiles, parseZip, mergeGraphs};
  if (typeof module === 'object' && module.exports) module.exports = api;
  else (root.AtlasPaths = root.AtlasPaths || {}).parser = api;

  /* node paths/parser.js <bloodhound.zip>  - summary of one import */
  if (typeof require === 'function' && typeof module === 'object' && require.main === module) {
    const file = process.argv[2];
    if (!file) { console.error('usage: node paths/parser.js <bloodhound.zip>'); process.exit(2); }
    parseZip(require('fs').readFileSync(file), {name: require('path').basename(file)}).then(g => {
      const byKind = {};
      for (const e of g.edges) byKind[g.kinds[e[2]]] = (byKind[g.kinds[e[2]]] || 0) + 1;
      const flag = f => g.nodes.filter(n => n[f] && n.enabled !== false).map(n => n.sam || n.name);
      console.log(`${g.source.name}: ${g.counts.users} users, ${g.counts.computers} computers, ` +
        `${g.counts.groups} groups, ${g.counts.edges} relationships (collector ${g.source.collector}, data v${g.source.dataVersion})`);
      for (const f of g.source.files) console.log(`  ${f.file}: ${f.type} v${f.version} x${f.count}`);
      console.log('  edges: ' + EDGE_KINDS.map(k => `${k} ${byKind[k] || 0}`).join(', '));
      console.log('  stub nodes (referenced, not collected): ' + g.nodes.filter(n => n.stub).length);
      console.log('  kerberoastable: ' + flag('hasspn').filter(s => s !== 'krbtgt').join(', '));
      console.log('  AS-REP roastable: ' + flag('asrep').join(', '));
      console.log('  password not required: ' + flag('pwnotreqd').join(', '));
      console.log('  unconstrained delegation: ' + g.nodes.filter(n => n.unconstrained).map(n => n.sam || n.name).join(', '));
      const lab = i => g.nodes[i].sam || g.nodes[i].name;
      const pairs = k => g.edges.filter(e => g.kinds[e[2]] === k).map(e => `${lab(e[0])} -> ${lab(e[1])}`);
      console.log('  DCSync: ' + pairs('DCSync').join(', '));
      console.log('  AdminTo: ' + pairs('AdminTo').slice(0, 12).join(', '));
      console.log('  sessions: ' + pairs('HasSession').slice(0, 12).join(', '));
      for (const w of g.warnings) console.log('  warning: ' + w);
    }).catch(e => { console.error(e.message); process.exit(1); });
  }
})(typeof window !== 'undefined' ? window : globalThis);
