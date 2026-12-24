/* Atlas Paths - Next Moves rule engine. Pure condition -> template, no
   inference, nothing ever runs: it suggests, you decide.

     const out = AtlasPaths.nextRules.evaluate(rules, state)   // state: state-adapter.js
     // out: [{id, key, tier, confidence, text, short, command, cardId, why, cred, node, path}]
     // short: the one-line form of a HIGH rule, for the loose-ends strip on the card tabs ('' when the rule has none)

   A rule (paths/rules.json):
     {id, tier: definite|heuristic, confidence: high|med|low,
      match: <condition>, where: {...}, require: {...},
      text, command, cardId,
      crack: true, textExhausted}     <- a "crack this hash" rule
   A crack rule reads the bound cred's Loot crack state: 'cracked' drops the
   suggestion (nothing left to crack), 'exhausted' (the whole rockyou / best66
   / rockyou-30000 ladder ran clean) demotes it to LOW, swaps in textExhausted
   and drops the command - per OffSec it is the wrong path, not a bigger run.
   `match` names one condition below; it yields one binding per thing it
   found (a cred on a box, an owned node, ...), and each binding becomes one
   suggestion. `require` holds facts about the whole state (graph loaded,
   sessions count) that must hold for the rule to look at all.

   Templates are filled in two passes. Here: the engine's own {tokens} from
   the binding - {cred.user} {cred.bare} {cred.prefix} {cred.scopeflag}
   {cred.secret} {cred.scopeflag} {target.name} {target.ip} {probe.proto} {probe.result} {node} {to} {edge.kind} {hops}
   {path} {count} {names} {boxes.ips} {boxes.names} {step.command}
   {session.user} {session.server} {pivot.subnet} {pivot.via}. Then the
   page runs Atlas's own sub() with the binding's cred, so <USER> <PASS>
   <DOMAIN> <NTHASH> $DC_IP and the pass-the-hash switches behave exactly as
   on cards. $IP never appears in a rule: on a card it is the box you have
   selected, here it would be the wrong box - {target.ip} is the box the
   rule is about (check.py enforces it). */
(function (root) {
  'use strict';

  const PROTO_NAME = {smb: 'SMB', winrm: 'WinRM', rdp: 'RDP', ssh: 'SSH', mssql: 'MSSQL', ldap: 'LDAP', wmi: 'WMI', any: 'any protocol'};
  const pname = p => PROTO_NAME[p] || String(p || '').toUpperCase();
  const asList = v => (v === undefined || v === null ? null : Array.isArray(v) ? v : [v]);

  /* ---- conditions: (state, where) -> [binding] ----
     A binding carries what the templates and the "Why?" line need, and a
     `key` that names it for Hide. */
  const CONDITIONS = {
    /* a cred's known login on a box, for a protocol: nxc_plus import, a
       "login works here" tick, Loot "works on", the validity grid */
    credProbe(state, w) {
      const protos = asList(w.protocol), results = asList(w.result) || ['login', 'admin'];
      const best = new Map();
      for (const c of state.creds) {
        if (!c.usable) continue;
        for (const p of c.probes) {
          if (!results.includes(p.result) || (protos && !protos.includes(p.proto))) continue;
          const boxName = p.box ? p.box.name : p.host;
          const key = `${c.bare.toLowerCase()}|${boxName}|${p.proto}`;
          const prev = best.get(key);
          if (!prev || (p.result === 'admin' && prev.probe.result !== 'admin')) best.set(key, {key, cred: c, box: p.box, host: p.host, probe: p});
        }
      }
      return [...best.values()].map(b => Object.assign(b, {
        why: `${b.cred.user} ${b.probe.result === 'admin' ? 'shows admin (Pwn3d!)' : 'logged in'} on ${pname(b.probe.proto)} at `
          + `${b.box ? `${b.box.name}${b.box.ip ? ' (' + b.box.ip + ')' : ''}` : b.host} - from ${b.probe.src}`}));
    },
  };

  /* the boxes a list command goes to: those with the port open, else every box with an IP */
  function boxesFor(state, port) {
    const withIp = state.boxes.filter(b => b.ip);
    const ports = asList(port);
    if (!ports) return withIp;
    const hit = withIp.filter(b => ports.some(p => b.ports.has(String(p))));
    return hit.length ? hit : withIp;
  }
  /* one cred per account: cleartext beats a hash */
  function bestCreds(creds) {
    const m = new Map();
    for (const c of creds) {
      const k = c.bare.toLowerCase() + '|' + c.scope;
      const prev = m.get(k);
      if (!prev || (prev.hash && !c.hash)) m.set(k, c);
    }
    return [...m.values()];
  }
  const Q = () => (root.AtlasPaths && root.AtlasPaths.queries) || (typeof require === 'function' ? require('./queries.js') : null);
  /* the env Paths' step commands are filled from: the actor's Loot secret, a box's IP, the DC */
  function stepEnv(state) {
    const best = new Map();
    for (const c of state.creds) {
      if (!c.usable || c.node < 0) continue;
      const v = c.hash ? {kind: 'nt', value: c.nt} : {kind: 'password', value: c.secret};
      if (!best.has(c.node) || (v.kind === 'password' && best.get(c.node).kind !== 'password')) best.set(c.node, v);
    }
    const dc = state.boxes.find(b => b.role === 'dc');
    return {dcIp: dc ? dc.ip : '', secretFor: i => best.get(i) || null,
      ipFor: i => { const b = state.boxes.find(x => x.node === i && x.ip); return b ? b.ip : null; }};
  }
  function firstCommand(state, path) {
    const q = Q();
    if (!q || !path) return undefined;
    return q.stepCommands(state.G, path, stepEnv(state)).find(Boolean);
  }
  const credFor = (state, node) => bestCreds(state.creds.filter(c => c.usable && c.node === node))[0] || null;
  const names = (G, xs, max) => { const a = xs.map(G.label); return a.length > max ? a.slice(0, max).join(', ') + ` +${a.length - max} more` : a.join(', '); };

  Object.assign(CONDITIONS, {
    /* a Loot cred by type, scope, or a pattern in its name */
    lootCred(state, w) {
      const kinds = asList(w.kinds), scopes = asList(w.scopes), re = w.userMatch ? new RegExp(w.userMatch, 'i') : null;
      const pick = state.creds.filter(c => (w.usable === false || c.usable) && (!kinds || kinds.includes(c.kind === 'hash' ? 'ntlm' : c.kind))
        && (!scopes || scopes.includes(c.scope)) && (!re || re.test(c.bare)));
      return bestCreds(pick).map(c => {
        // A reuse check is about assigned targets, including hosts whose SMB
        // scan has not been imported yet. A local SAM hash has no DC target.
        const boxes = w.allAssigned
          ? state.boxes.filter(b => b.ip && (c.scope !== 'local' || b.role !== 'dc'))
          : boxesFor(state, w.port);
        return {key: `${c.bare.toLowerCase()}|${c.scope}`, cred: c, boxes,
          why: `Loot holds ${c.hash ? 'an NT hash' : c.kind === 'password' ? 'a password' : 'a ' + c.kind} for ${c.user} (${c.scope})`
            + (re ? ` and the name matches /${w.userMatch}/` : '')
            + (w.allAssigned ? ` - ${boxes.length} assigned target(s); reachability is unverified`
              : w.port ? ` - ${boxes.length} box(es) with port ${asList(w.port).join('/')} open` : '')};
      });
    },
    /* a Loot cred whose account the graph marks: kerberoastable, or with a path to Domain Admin */
    credOnGraph(state, w) {
      const G = state.G;
      if (!G) return [];
      const kinds = asList(w.kinds);
      const r = w.flag === 'pathToDA' ? G.reach(G.takeover()) : null;
      const out = [];
      for (const c of bestCreds(state.creds.filter(c => c.node >= 0 && (!kinds || kinds.includes(c.kind))))) {
        const n = G.nodes[c.node];
        if (w.flag === 'hasspn' && !(n.hasspn && n.sam !== 'krbtgt' && n.enabled !== false)) continue;
        let path = null;
        if (r) { path = G.pathFrom(r, c.node); if (!path) continue; }
        out.push({key: `${c.bare.toLowerCase()}|${c.kind}`, cred: c, node: c.node, path, boxes: boxesFor(state, w.port),
          why: w.flag === 'hasspn' ? `${c.user} has an SPN (kerberoastable) in the BloodHound graph and Loot holds its cleartext - a cracked roast`
            : `Loot holds a ${c.kind} for ${c.user}, and the graph gives that account a path to Domain Admin in ${path.cost} hop(s)`});
      }
      return out;
    },
    /* boxes: proof captured, admin, nothing looted from them yet. group: one suggestion for all */
    box(state, w) {
      /* local admin on a box = Pwn3d! on SMB or WMI; on MSSQL it is sysadmin in SQL, on WinRM / RDP / SSH a shell */
      const adminOn = b => state.creds.find(c => c.usable && c.probes.some(p => p.box === b && p.result === 'admin' && (p.proto === 'smb' || p.proto === 'wmi')));
      const hits = state.boxes.filter(b => {
        const admin = adminOn(b);
        if (w.proof && !b.proof) return false;
        if (w.proofOrAdmin && !b.proof && !admin) return false;
        if (w.noLoot && state.creds.some(c => c.foundOn && (c.foundOn === b.name || b.ips.includes(c.foundOn)))) return false;
        return true;
      });
      if (w.group) return hits.length ? [{key: 'boxes', boxes: hits, why: `proof captured on ${hits.map(b => b.name).join(', ')}`
        + (w.proof && state.sessions === 0 ? ' and the BloodHound import has 0 sessions' : '')}] : [];
      return hits.map(b => {
        const admin = adminOn(b);
        return {key: b.name, box: b, cred: admin || null,
          why: `${b.name}: ${b.proof ? 'proof captured' : `${admin.user} shows admin`} and no Loot cred was found on it yet`};
      });
    },
    /* how many accounts the graph flags: AS-REP, kerberoastable, password-not-required */
    graphFlagCount(state, w) {
      const G = state.G;
      if (!G) return [];
      const field = {asrep: 'asrep', hasspn: 'hasspn', pwnotreqd: 'pwnotreqd'}[w.flag];
      let xs = G.nodes.map((n, i) => i).filter(i => G.nodes[i].type === 'User' && G.nodes[i][field] && G.nodes[i].enabled !== false && G.nodes[i].sam !== 'krbtgt');
      // a roastable account whose cleartext is already in Loot is done
      if (w.flag === 'hasspn') xs = xs.filter(i => !state.creds.some(c => c.node === i && c.usable && !c.hash));
      if (!xs.length) return [];
      let cred = null;
      if (w.withCred) {
        cred = bestCreds(state.creds.filter(c => c.usable && c.scope === 'domain'))[0];
        if (!cred) return [];
      }
      return [{key: w.flag, count: xs.length, names: names(G, xs, 5), cred,
        why: `the BloodHound graph flags ${xs.length} enabled account(s) ${w.flag === 'asrep' ? 'DONT_REQ_PREAUTH' : w.flag === 'hasspn' ? 'with an SPN and no cracked password in Loot' : 'PASSWD_NOTREQD'}`
          + (cred ? `, and you hold a domain cred (${cred.user})` : '')}];
    },
    /* an Owned account in a group, by the end of the group SID (any language) */
    ownedMember(state, w) {
      const G = state.G;
      if (!G || !state.owned) return [];
      const out = [];
      for (const o of state.owned) {
        const g = [...G.groupsOf(o)].find(x => {
          const id = G.nodes[x].id, rid = Number(String(id).split('-').pop());
          return rid === w.rid && (w.builtin ? /S-1-5-32-\d+$/i.test(id) : /^S-1-5-21-/i.test(id));
        });
        if (g === undefined) continue;
        out.push({key: G.nodes[o].id, node: o, to: g, cred: credFor(state, o),
          why: `${G.label(o)} is Owned and a member (nested included) of ${G.label(g)} (SID ends -${w.rid})`});
      }
      return out;
    },
    /* an Owned account with a right of these kinds over a node - optionally only high-value ones */
    ownedEdge(state, w) {
      const G = state.G;
      if (!G || !state.owned) return [];
      const kinds = new Set(asList(w.kinds).map(k => G.K[k]).filter(k => k !== undefined));
      const out = [], seen = new Set();
      for (const o of state.owned) {
        for (const x of [o, ...G.groupsOf(o)]) {
          for (const [d, k] of G.out(x)) {
            if (!kinds.has(k) || (w.toHighValue && !G.isHighValue(d)) || state.owned.has(d)) continue;
            const key = `${G.nodes[o].id}|${G.kinds[k]}|${G.nodes[d].id}`;
            if (seen.has(key)) continue;
            seen.add(key);
            const path = G.shortest([o], [d], {kinds: [G.kinds[k]], free: ['MemberOf'], maxCost: 1});
            out.push({key, node: o, to: d, path, cred: credFor(state, o), stepCommand: firstCommand(state, path),
              why: `${G.label(o)} is Owned and has ${G.kinds[k]} over ${G.label(d)}` + (x !== o ? ` (through ${G.label(x)})` : '') + (w.toHighValue ? ', a high-value account' : '')});
          }
        }
      }
      return out;
    },
    /* an Owned account that can DCSync: both replication rights, GenericAll or AllExtendedRights on the domain */
    ownedDCSync(state) {
      const G = state.G;
      if (!G || !state.owned) return [];
      const doms = G.nodes.map((n, i) => (n.type === 'Domain' ? i : -1)).filter(i => i >= 0);
      const out = [];
      for (const o of state.owned) {
        const path = G.shortest([o], doms, {kinds: ['DCSync', 'GenericAll', 'AllExtendedRights'], free: ['MemberOf'], maxCost: 1});
        if (!path) continue;
        out.push({key: G.nodes[o].id, node: o, path, cred: credFor(state, o), stepCommand: firstCommand(state, path),
          why: `${G.label(o)} is Owned and holds ${path.steps[path.steps.length - 1].kind} on the domain`});
      }
      return out;
    },
    /* the shortest way from any Owned account to Domain Admin */
    pathToDA(state) {
      const G = state.G;
      if (!G || !state.owned || !state.owned.size) return [];
      const r = G.reach(G.takeover());
      const best = [...state.owned].filter(o => r.dist[o] < Infinity && r.dist[o] > 0).sort((a, b) => r.dist[a] - r.dist[b])[0];
      if (best === undefined) return [];
      const path = G.pathFrom(r, best);
      return [{key: G.nodes[best].id, node: best, path, cred: credFor(state, best), stepCommand: firstCommand(state, path),
        why: `the Paths graph has a ${path.cost}-hop path from ${G.label(best)} (Owned) to Domain Admin`}];
    },
    /* 2026-12-16: a domain user logged on to a box (nxc --loggedon-users, from an
       nxc_plus paste): their Kerberos tickets sit in that box's LSASS. Machine
       accounts and local logons are left out - no domain TGT to take. */
    boxSession(state) {
      const out = [];
      for (const b of state.boxes) for (const x of b.sessions || []) {
        if (x.isMachine || !x.isDomain) continue;
        out.push({key: `${b.name}|${x.domain.toLowerCase()}\\${x.user.toLowerCase()}`, box: b, session: x,
          why: `nxc_plus saw ${x.domain}\\${x.user} logged on to ${b.name}${x.logonServer ? ' (logon server ' + x.logonServer + ')' : ''}`});
      }
      return out;
    },
    /* 2026-12-16: a dual-homed box (nxc --interfaces, from an nxc_plus paste): a subnet only reachable through it */
    boxPivot(state) {
      const out = [];
      for (const b of state.boxes) for (const p of b.pivots || []) {
        out.push({key: `${b.name}|${p.subnet}`, box: b, pivot: p,
          why: `nxc_plus found a second interface on ${b.name}${p.via ? ' (' + p.via + ')' : ''} in ${p.subnet}`});
      }
      return out;
    },
    /* a cred not yet tried on some boxes (no probe and no ✓/✗ in the validity grid) */
    credUntested(state, w) {
      const scopes = asList(w.scopes);
      const out = [];
      for (const c of bestCreds(state.creds.filter(c => c.usable && (!scopes || scopes.includes(c.scope))))) {
        const tried = new Set(state.creds.filter(x => x.bare.toLowerCase() === c.bare.toLowerCase()).flatMap(x => x.probes.map(p => p.box)).filter(Boolean));
        const boxes = state.boxes.filter(b => b.ip && !tried.has(b));
        if (!boxes.length) continue;
        out.push({key: `${c.bare.toLowerCase()}|${c.scope}`, cred: c, boxes,
          why: `${c.user} has no recorded login attempt on ${boxes.map(b => b.name).join(', ')}`});
      }
      return out;
    },
  });

  /* facts about the whole state a rule may require */
  function requireOk(state, r) {
    r = r || {};
    if (r.graph === true && !state.graph) return false;
    if (r.sessions !== undefined && state.sessions !== r.sessions) return false;
    if (r.ownedAny && !(state.owned && state.owned.size)) return false;
    return true;
  }

  /* ---- template pass 1: the engine's tokens ---- */
  const q = v => "'" + String(v).replace(/'/g, "'\\''") + "'";
  function fill(tpl, b, state) {
    if (!tpl) return '';
    const G = state.G;
    const c = b.cred, box = b.box;
    const tokens = {
      'cred.user': c && c.user, 'cred.bare': c && c.bare, 'cred.secret': c && c.secret,
      // impacket identity prefix: DOMAIN/ for a domain account, ./ for a local one
      'cred.prefix': c && (c.scope === 'local' ? './' : "'<DOMAIN>'/"),
      // nxc: -d DOMAIN for a domain account, --local-auth for a local one
      'cred.scopeflag': c && (c.scope === 'local' ? '--local-auth' : "-d '<DOMAIN>'"),
      'target.name': box ? box.name : b.host, 'target.ip': box ? (box.ip || b.host) : b.host,
      'probe.proto': b.probe && pname(b.probe.proto), 'probe.result': b.probe && b.probe.result,
      node: G && b.node !== undefined && b.node >= 0 ? G.label(b.node) : undefined,
      to: G && b.to !== undefined && b.to >= 0 ? G.label(b.to) : undefined,
      'edge.kind': b.path && b.path.steps.length ? b.path.steps[b.path.steps.length - 1].kind : undefined,
      hops: b.path ? String(b.path.cost) : undefined,
      'hops.label': b.path ? `${b.path.cost} hop${b.path.cost === 1 ? '' : 's'}` : undefined, path: G && b.path ? G.describe(b.path) : undefined,
      count: b.count !== undefined ? String(b.count) : undefined,
      names: b.names, 'boxes.ips': b.boxes && b.boxes.map(x => x.ip || x.name).join(' '),
      'boxes.names': b.boxes && b.boxes.map(x => x.name).join(', '), 'step.command': b.stepCommand,
      'boxes.count': b.boxes && String(b.boxes.length),
      'session.user': b.session && `${b.session.domain}\\${b.session.user}`, 'session.server': b.session && b.session.logonServer,
      'pivot.subnet': b.pivot && b.pivot.subnet, 'pivot.via': b.pivot && b.pivot.via,
    };
    return tpl.replace(/\{([a-z.]+)\}/g, (m, k) => (tokens[k] !== undefined && tokens[k] !== null ? String(tokens[k]) : m));
  }

  const RANK = {high: 0, med: 1, low: 2};
  function evaluate(rules, state) {
    const out = [];
    rules.forEach((r, order) => {
      const cond = CONDITIONS[r.match];
      if (!cond || !requireOk(state, r.require)) return;
      for (const b of cond(state, r.where || {})) {
        /* textByResult: the same rule says more when the probe was admin (Pwn3d!) than a plain login */
        const cs = r.crack && b.cred ? b.cred.crack : null;
        if (cs === 'cracked') continue;
        const done = cs === 'exhausted';
        const text = done ? (r.textExhausted || r.text) : (b.probe && r.textByResult && r.textByResult[b.probe.result]) || r.text;
        const cmd = done ? '' : !b.cred && r.commandNoCred !== undefined ? r.commandNoCred : r.command;
        const addressCommands = b.box?.ips?.length > 1 && cmd?.includes('{target.ip}')
          ? b.box.ips.map(ip => ({ip, command: fill(cmd, {...b, box: {...b.box, ip}}, state)})) : [];
        if (r.command && /\{step\.command\}/.test(r.command) && !b.stepCommand && !r.commandNoCred) b.stepCommand = '';
        const confidence = b.probe && r.confidenceByResult && r.confidenceByResult[b.probe.result] || r.confidence;
        out.push({id: r.id, key: r.id + '|' + b.key, tier: r.tier, confidence: done ? 'low' : confidence, order,
          text: fill(text, b, state), short: (done ? 'low' : confidence) === 'high' ? fill(r.short, b, state) : '', command: fill(cmd, b, state), cardId: r.cardId,
          why: done ? b.why + ' - the crack ladder already ran on this hash and exhausted' : b.why,
          cred: b.cred ? b.cred.raw : null, node: b.node, path: b.path || null, addressCommands});
      }
    });
    out.sort((a, b) => (RANK[a.confidence] - RANK[b.confidence]) || (a.order - b.order) || a.key.localeCompare(b.key));
    /* two rules that end in the same command for the same cred are one move: keep the higher-ranked */
    const seen = new Set();
    return out.filter(x => {
      if (!x.command) return true;
      const k = x.command + '\u0000' + (x.cred ? x.cred.user + '\u0000' + x.cred.secret : '');
      if (seen.has(k)) return false;
      seen.add(k);
      return true;
    });
  }

  const api = {evaluate, fill, CONDITIONS, pname};
  if (typeof module === 'object' && module.exports) module.exports = api;
  else (root.AtlasPaths = root.AtlasPaths || {}).nextRules = api;
})(typeof window !== 'undefined' ? window : globalThis);
