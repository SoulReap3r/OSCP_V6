/* Atlas Paths - graph: the parsed BloodHound graph in memory, plus the
   operations every query is built from.

     const G = AtlasPaths.graph.build(parsed)   // parsed = parser.js output
     G.find('celia.almeda') / G.find('S-1-5-21-...')        -> node index
     G.groupsOf(i), G.membersOf(i)                           nested, cached
     G.owned({creds, manual})                                -> {set, why}
     G.shortest(sources, targets, {kinds, free, maxCost})    -> path | null
     G.reach(targets, opts) + G.pathFrom(reach, i)           every node's way in

   Edges point the way an attacker moves: member -> group, principal -> the
   object it has rights over, computer -> the user logged on there. A path is
   a list of steps {from, to, kind}. Cost is 1 per edge unless the kind is in
   opts.free (MemberOf for "ACL hops", where group inheritance is free).
   The domain object ends a path (DCSync, rights on it) and is never a hop:
   "domain -Contains-> every user" would make everything reachable after
   takeover and bury the real routes.

   Plain JS, browser (window.AtlasPaths.graph) and node (module.exports). */
(function (root) {
  'use strict';

  /* Rights an object grants over another - the ACL family the "ACL path"
     query walks (with MemberOf free). */
  const ACL_KINDS = ['Owns', 'GenericAll', 'GenericWrite', 'WriteDacl', 'WriteOwner',
    'ForceChangePassword', 'AddMember', 'AddSelf', 'AllExtendedRights', 'DCSync',
    'ReadLAPSPassword', 'ReadGMSAPassword'];

  /* High value by SID, so a German or French domain works the same.
     Domain RIDs: Domain Admins 512, Domain Controllers 516, Schema Admins 518,
     Enterprise Admins 519. Builtin (S-1-5-32-x): Administrators 544,
     Account Operators 548, Server Operators 549, Print Operators 550,
     Backup Operators 551. S-1-5-9 Enterprise Domain Controllers. */
  const HV_DOMAIN_RIDS = new Set([512, 516, 518, 519]);
  const HV_BUILTIN_RIDS = new Set([544, 548, 549, 550, 551]);

  /* Loot kinds that cannot authenticate until cracked (Loot's own split: DCC2,
     NetNTLMv2, Kerberos roast hashes, /etc/shadow). A cached DCC2 for a Domain
     Admin is a lead, not ownership. */
  const CRACK_ONLY = new Set(['dcc2', 'net-ntlmv2', 'kerberoast', 'as-rep', 'shadow']);

  const rid = id => Number(String(id).split('-').pop());
  const isBuiltin = id => /S-1-5-32-\d+$/i.test(id);
  const isDomainSid = id => /^S-1-5-21-[\d-]+$/i.test(id);

  /* "CORP\celia", "celia@corp.local", "celia" -> {user:'celia', dom:'corp'|''} */
  function splitUser(u, domain) {
    let user = String(u || '').trim(), dom = String(domain || '').trim();
    let m = /^([^\\/]+)[\\/](.+)$/.exec(user);
    if (m) { dom = dom || m[1]; user = m[2]; }
    m = /^([^@]+)@(.+)$/.exec(user);
    if (m) { user = m[1]; dom = dom || m[2]; }
    return {user: user.toLowerCase(), dom: dom.toLowerCase()};
  }
  /* "corp" matches "CORP.LOCAL"; "corp.local" matches "CORP.LOCAL" */
  function sameDomain(a, b) {
    if (!a || !b) return true;
    a = a.toLowerCase(); b = b.toLowerCase();
    return a === b || a === b.split('.')[0] || b === a.split('.')[0];
  }

  function build(parsed) {
    const nodes = parsed.nodes.map(n => Object.assign({}, n));
    const kinds = parsed.kinds.slice();
    const K = Object.fromEntries(kinds.map((k, i) => [k, i]));
    const edges = parsed.edges.map(e => e.slice(0, 3));
    const index = new Map(nodes.map((n, i) => [n.id, i]));
    const seen = new Set(edges.map(e => e.join(':')));
    const notes = [];

    function addEdge(s, d, k, why) {
      const key = s + ':' + d + ':' + k;
      if (s < 0 || d < 0 || s === d || seen.has(key)) return false;
      seen.add(key);
      edges.push([s, d, k, why || 1]);     // 4th field: derived here, not in the collection
      return true;
    }

    /* Domain Controllers are implicit members of Enterprise Domain
       Controllers (S-1-5-9); the collectors do not list that membership. */
    const dcGroups = nodes.map((n, i) => (n.type === 'Group' && isDomainSid(n.id) && rid(n.id) === 516 ? i : -1)).filter(i => i >= 0);
    const edcs = nodes.map((n, i) => (/(^|-)S-1-5-9$/i.test(n.id) ? i : -1)).filter(i => i >= 0);

    const out = () => nodes.map(() => []);
    let OUT = out(), IN = out();
    function index_() {
      OUT = out(); IN = out();
      for (const [s, d, k] of edges) { OUT[s].push([d, k]); IN[d].push([s, k]); }
    }
    index_();
    const isDC = i => nodes[i].isdc || OUT[i].some(([d, k]) => k === K.MemberOf && dcGroups.includes(d));
    for (let i = 0; i < nodes.length; i++) {
      if (nodes[i].type !== 'Computer' || !isDC(i)) continue;
      nodes[i].isdc = true;
      for (const e of edcs) addEdge(i, e, K.MemberOf, 'EDC');
    }
    index_();

    /* ---- nested membership (memoised) ---- */
    const groupsMemo = new Map();
    function groupsOf(i) {           // every group i is in, transitively
      if (groupsMemo.has(i)) return groupsMemo.get(i);
      const got = new Set(), stack = [i];
      while (stack.length) {
        const x = stack.pop();
        for (const [d, k] of OUT[x]) if (k === K.MemberOf && !got.has(d)) { got.add(d); stack.push(d); }
      }
      got.delete(i);
      groupsMemo.set(i, got);
      return got;
    }
    const membersMemo = new Map();
    function membersOf(g) {          // every principal in g, transitively (groups included)
      if (membersMemo.has(g)) return membersMemo.get(g);
      const got = new Set(), stack = [g];
      while (stack.length) {
        const x = stack.pop();
        for (const [s, k] of IN[x]) if (k === K.MemberOf && !got.has(s)) { got.add(s); stack.push(s); }
      }
      got.delete(g);
      membersMemo.set(g, got);
      return got;
    }

    /* ---- effective DCSync: GetChanges and GetChangesAll held through two
       different groups (the AD default for DCs) still add up to DCSync. ---- */
    /* GenericAll or AllExtendedRights on the domain object include both
       replication rights, so their holders can DCSync too. */
    const domains = nodes.map((n, i) => (n.type === 'Domain' ? i : -1)).filter(i => i >= 0);
    const full = new Map(domains.map(d => [d, new Set()]));
    for (const d of domains) {
      for (const [s, k] of IN[d]) {
        if (k !== K.GenericAll && k !== K.AllExtendedRights) continue;
        full.get(d).add(s);
        if (addEdge(s, d, K.DCSync, kinds[k] + ' on the domain')) notes.push(`${label(s)}: DCSync through ${kinds[k]} on the domain`);
      }
    }
    index_();
    for (const [domId, r] of Object.entries(parsed.repl || {})) {
      const dom = index.get(domId);
      if (dom === undefined) continue;
      const holds = (x, right) => r[right].includes(x) || full.get(dom).has(x);
      const has = (i, right) => holds(i, right) || [...groupsOf(i)].some(g => holds(g, right));
      for (let i = 0; i < nodes.length; i++) {
        const t = nodes[i].type;
        if ((t === 'User' || t === 'Computer') && has(i, 'GetChanges') && has(i, 'GetChangesAll')) {
          const direct = OUT[i].some(([d, k]) => k === K.DCSync && d === dom)
            || [...groupsOf(i)].some(g => OUT[g].some(([d, k]) => k === K.DCSync && d === dom));
          if (!direct && addEdge(i, dom, K.DCSync, 'split rights')) notes.push(`${label(i)}: DCSync through two groups`);
        }
      }
    }
    index_();

    /* ---- high value ---- */
    const hvGroups = new Set();
    nodes.forEach((n, i) => {
      if (n.type !== 'Group') return;
      if ((isDomainSid(n.id) && HV_DOMAIN_RIDS.has(rid(n.id))) || (isBuiltin(n.id) && HV_BUILTIN_RIDS.has(rid(n.id)))
        || /(^|-)S-1-5-9$/i.test(n.id)) hvGroups.add(i);
    });
    const hv = new Set(hvGroups);
    for (const g of hvGroups) for (const m of membersOf(g)) hv.add(m);
    nodes.forEach((n, i) => { if (n.type === 'Domain' || n.isdc) hv.add(i); });

    /* Groups whose rights every user (or every admin) has by default: Everyone,
       Authenticated Users, Users, Pre-Windows 2000, Domain Users, Domain
       Computers, and the built-in admin / operator groups. "Hide default
       routes" steers paths around them, so only a non-default ACL shows. */
    const defaultGroups = new Set(nodes.map((n, i) => {
      if (n.type !== 'Group') return -1;
      const id = n.id;
      if (/(^|-)S-1-1-0$|(^|-)S-1-5-11$/i.test(id)) return i;
      if (isBuiltin(id) && [544, 545, 548, 549, 550, 551, 554].includes(rid(id))) return i;
      if (isDomainSid(id) && [513, 515].includes(rid(id))) return i;
      return -1;
    }).filter(i => i >= 0));

    /* the role a protected group plays, by SID - an English label even when
       the domain names its groups in another language */
    const ROLE = {512: 'Domain Admins', 516: 'Domain Controllers', 518: 'Schema Admins', 519: 'Enterprise Admins'};
    const BROLE = {544: 'Administrators', 548: 'Account Operators', 549: 'Server Operators', 550: 'Print Operators', 551: 'Backup Operators'};
    function role(i) {
      const n = nodes[i];
      if (!n || n.type !== 'Group') return '';
      if (/(^|-)S-1-5-9$/i.test(n.id)) return 'Enterprise DCs';
      if (isDomainSid(n.id) && ROLE[rid(n.id)]) return ROLE[rid(n.id)];
      if (isBuiltin(n.id) && BROLE[rid(n.id)]) return BROLE[rid(n.id)];
      return '';
    }

    const byRid = (r, builtin) => nodes.map((n, i) => (n.type === 'Group'
      && (builtin ? isBuiltin(n.id) : isDomainSid(n.id)) && rid(n.id) === r ? i : -1)).filter(i => i >= 0);
    const daGroups = byRid(512), eaGroups = byRid(519);
    /* What "to Domain Admin" means on the exam: in Domain Admins / Enterprise
       Admins, DCSync on the domain, or admin on a DC. */
    const takeover = new Set([...daGroups, ...eaGroups,
      ...nodes.map((n, i) => (n.type === 'Domain' || n.isdc ? i : -1)).filter(i => i >= 0)]);

    /* ---- lookup ---- */
    function find(q) {
      if (typeof q === 'number') return q >= 0 && q < nodes.length ? q : -1;
      const s = String(q || '').trim();
      if (!s) return -1;
      const byId = index.get(s.toUpperCase());
      if (byId !== undefined) return byId;
      const {user, dom} = splitUser(s);
      const hit = nodes.findIndex(n => (n.sam === user || (n.name || '').toLowerCase() === s.toLowerCase())
        && sameDomain(dom, n.domain));
      return hit;
    }

    /* ---- owned: domain / machine Loot creds + manual marks ----
       creds: [{user, scope, domain?, kind?}] as Loot keeps them. A LOCAL cred
       owns nothing: MS01's own Administrator is not CORP\Administrator. A
       crack-only hash owns nothing until its cleartext is in Loot.
       boxes: [{name, root}] - Atlas workspaces; one with its proof captured
       owns its computer node (matched by name, computerFor).
       manual: {nodeId: true|false} - false un-owns a node a cred would own. */
    /* The domain account a Loot cred is for, or -1: a local cred is not in
       the domain graph at all. Ignores the kind - a crack-only hash is still
       that account (Loot shows its path), it just does not own it yet. */
    function accountOf(c) {
      if (!c || (c.scope !== 'domain' && c.scope !== 'machine')) return -1;
      const {user, dom} = splitUser(c.user, c.domain);
      if (!user) return -1;
      const want = c.scope === 'machine' && !user.endsWith('$') ? user + '$' : user;
      return nodes.findIndex(n => (n.type === 'User' || n.type === 'Computer') && n.sam === want && sameDomain(dom, n.domain));
    }
    /* The computer an Atlas workspace is, by its name: "IP 2 - MS01" -> ms01$.
       A word of the name must equal the computer's short name. -1 if none. */
    function computerFor(boxName) {
      const words = new Set(String(boxName || '').toLowerCase().split(/[^a-z0-9-]+/).filter(w => w.length > 1));
      if (!words.size) return -1;
      return nodes.findIndex(n => n.type === 'Computer' && !n.stub
        && (words.has(String(n.sam || '').replace(/\$$/, '')) || words.has(String(n.name || '').toLowerCase().split('.')[0])));
    }
    function owned(opt) {
      opt = opt || {};
      const set = new Set(), why = new Map();
      /* a box whose proof is captured (admin / SYSTEM there): its computer is owned */
      for (const b of opt.boxes || []) {
        if (!b || !b.root) continue;
        const i = computerFor(b.name);
        if (i >= 0) { set.add(i); why.set(i, 'box'); }
      }
      for (const c of opt.creds || []) {
        if (!c || CRACK_ONLY.has(String(c.kind || c.type || '').toLowerCase())) continue;
        const i = accountOf(c);
        if (i < 0) continue;
        if (!why.has(i)) why.set(i, 'loot');
        set.add(i);
      }
      for (const [id, on] of Object.entries(opt.manual || {})) {
        const i = index.get(String(id).toUpperCase());
        if (i === undefined) continue;
        if (on) { set.add(i); why.set(i, 'manual'); } else { set.delete(i); why.delete(i); }
      }
      return {set, why};
    }

    /* ---- search ----
       0-1 BFS (deque) so free edges cost nothing. A disabled user is never
       stepped onto - its password is useless - but may be a source. */
    function opts_(o) {
      o = o || {};
      return {
        kinds: o.kinds ? new Set(o.kinds.map(k => K[k]).filter(k => k !== undefined)) : null,
        free: new Set((o.free || []).map(k => K[k]).filter(k => k !== undefined)),
        maxCost: o.maxCost === undefined ? Infinity : o.maxCost,
        avoid: o.avoid || null};
    }
    const steppable = (i, o) => nodes[i].enabled !== false && !(o.avoid && o.avoid.has(i));

    function shortest(sources, targets, o) {
      o = opts_(o);
      const src = [...sources].filter(i => i >= 0), tgt = targets instanceof Set ? targets : new Set(targets);
      if (!src.length || !tgt.size) return null;
      const dist = new Float64Array(nodes.length).fill(Infinity);
      const prev = new Int32Array(nodes.length).fill(-1), prevK = new Int32Array(nodes.length).fill(-1);
      const dq = [];
      for (const s of src) { dist[s] = 0; dq.push(s); }
      if (src.some(s => tgt.has(s))) return path_(src.find(s => tgt.has(s)), prev, prevK, 0);
      let head = 0;
      const front = [];           // free-edge pushes go to the front
      while (front.length || head < dq.length) {
        const x = front.length ? front.pop() : dq[head++];
        if (tgt.has(x)) return path_(x, prev, prevK, dist[x]);
        if (nodes[x].type === 'Domain' && dist[x] > 0) continue;   // the domain is the end of the game, not a hop
        for (const [d, k] of OUT[x]) {
          if (o.kinds && !o.kinds.has(k) && !o.free.has(k)) continue;
          if (!steppable(d, o)) continue;
          const w = o.free.has(k) ? 0 : 1, nd = dist[x] + w;
          if (nd < dist[d] && nd <= o.maxCost) {
            dist[d] = nd; prev[d] = x; prevK[d] = k;
            if (w === 0) front.push(d); else dq.push(d);
          }
        }
      }
      return null;
    }
    function path_(end, prev, prevK, cost) {
      const steps = [];
      for (let x = end; prev[x] >= 0; x = prev[x]) steps.unshift({from: prev[x], to: x, kind: kinds[prevK[x]]});
      const start = steps.length ? steps[0].from : end;
      return {start, end, cost, steps, nodes: [start, ...steps.map(s => s.to)]};
    }

    /* Reverse search from the targets: for every node, its distance to the
       nearest target and the next hop. One pass answers "has a path to DA?"
       for every user at once (Loot's leaf icon, Kerberoastable with a path). */
    function reach(targets, o) {
      o = opts_(o);
      const dist = new Float64Array(nodes.length).fill(Infinity);
      const next = new Int32Array(nodes.length).fill(-1), nextK = new Int32Array(nodes.length).fill(-1);
      const dq = [], front = [];
      for (const t of targets) if (t >= 0) { dist[t] = 0; dq.push(t); }
      let head = 0;
      while (front.length || head < dq.length) {
        const x = front.length ? front.pop() : dq[head++];
        if (!steppable(x, o) && dist[x] > 0) continue;
        for (const [s, k] of IN[x]) {
          if (nodes[s].type === 'Domain') continue;               // never route through the domain object
          if (o.kinds && !o.kinds.has(k) && !o.free.has(k)) continue;
          const w = o.free.has(k) ? 0 : 1, nd = dist[x] + w;
          if (nd < dist[s] && nd <= o.maxCost) {
            dist[s] = nd; next[s] = x; nextK[s] = k;
            if (w === 0) front.push(s); else dq.push(s);
          }
        }
      }
      return {dist, next, nextK};
    }
    function pathFrom(r, i) {
      if (i < 0 || r.dist[i] === Infinity) return null;
      const steps = [];
      for (let x = i; r.next[x] >= 0; x = r.next[x]) steps.push({from: x, to: r.next[x], kind: kinds[r.nextK[x]]});
      return {start: i, end: steps.length ? steps[steps.length - 1].to : i, cost: r.dist[i], steps,
        nodes: [i, ...steps.map(s => s.to)]};
    }

    /* users and computers by sAMAccountName (what Loot and nxc use), the rest by name */
    function label(i) {
      if (i < 0 || !nodes[i]) return '?';
      const n = nodes[i];
      return (n.type === 'User' || n.type === 'Computer') && n.sam ? n.sam : n.name;
    }
    const describe = p => (p ? [label(p.start), ...p.steps.map(s => `-${s.kind}-> ${label(s.to)}`)].join(' ') : null);

    return {
      nodes, kinds, edges, notes, source: parsed.source, counts: parsed.counts, importedAt: parsed.importedAt,
      out: i => OUT[i], in: i => IN[i], K,
      find, groupsOf, membersOf, accountOf, computerFor, owned, shortest, reach, pathFrom, label, describe,
      isHighValue: i => hv.has(i), role, highValue: () => new Set(hv), hvGroups: () => new Set(hvGroups),
      daGroups: () => daGroups.slice(), eaGroups: () => eaGroups.slice(), takeover: () => new Set(takeover),
      defaultGroups: () => new Set(defaultGroups)};
  }

  const api = {build, ACL_KINDS, CRACK_ONLY, splitUser, sameDomain};
  if (typeof module === 'object' && module.exports) module.exports = api;
  else (root.AtlasPaths = root.AtlasPaths || {}).graph = api;
})(typeof window !== 'undefined' ? window : globalThis);
