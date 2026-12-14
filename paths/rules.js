/* Atlas Paths - Next Moves rule engine. Pure condition -> template, no
   inference, nothing ever runs: it suggests, you decide.

     const out = AtlasPaths.nextRules.evaluate(rules, state)   // state: state-adapter.js
     // out: [{id, key, tier, confidence, text, command, cardId, why, cred, node, path}]

   A rule (paths/rules.json):
     {id, tier: definite|heuristic, confidence: high|med|low,
      match: <condition>, where: {...}, require: {...},
      text, command, cardId}
   `match` names one condition below; it yields one binding per thing it
   found (a cred on a box, an owned node, ...), and each binding becomes one
   suggestion. `require` holds facts about the whole state (graph loaded,
   sessions count) that must hold for the rule to look at all.

   Templates are filled in two passes. Here: the engine's own {tokens} from
   the binding - {cred.user} {cred.bare} {cred.prefix} {cred.scopeflag}
   {target.name} {target.ip} {probe.proto} {probe.result} {node} {to} {hops}
   {path} {count} {names} {boxes.ips} {boxes.names} {step.command}. Then the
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
      'cred.user': c && c.user, 'cred.bare': c && c.bare,
      // impacket identity prefix: DOMAIN/ for a domain account, ./ for a local one
      'cred.prefix': c && (c.scope === 'local' ? './' : "'<DOMAIN>'/"),
      // nxc: -d DOMAIN for a domain account, --local-auth for a local one
      'cred.scopeflag': c && (c.scope === 'local' ? '--local-auth' : "-d '<DOMAIN>'"),
      'target.name': box ? box.name : b.host, 'target.ip': box ? (box.ip || b.host) : b.host,
      'probe.proto': b.probe && pname(b.probe.proto), 'probe.result': b.probe && b.probe.result,
      node: G && b.node !== undefined && b.node >= 0 ? G.label(b.node) : undefined,
      to: G && b.to !== undefined && b.to >= 0 ? G.label(b.to) : undefined,
      hops: b.path ? String(b.path.cost) : undefined, path: G && b.path ? G.describe(b.path) : undefined,
      count: b.count !== undefined ? String(b.count) : undefined,
      names: b.names, 'boxes.ips': b.boxes && b.boxes.map(x => x.ip || x.name).join(' '),
      'boxes.names': b.boxes && b.boxes.map(x => x.name).join(', '), 'step.command': b.stepCommand,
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
        out.push({id: r.id, key: r.id + '|' + b.key, tier: r.tier, confidence: r.confidence, order,
          text: fill(r.text, b, state), command: fill(r.command, b, state), cardId: r.cardId,
          why: b.why, cred: b.cred ? b.cred.raw : null, node: b.node, path: b.path || null});
      }
    });
    out.sort((a, b) => (RANK[a.confidence] - RANK[b.confidence]) || (a.order - b.order) || a.key.localeCompare(b.key));
    return out;
  }

  const api = {evaluate, fill, CONDITIONS, pname};
  if (typeof module === 'object' && module.exports) module.exports = api;
  else (root.AtlasPaths = root.AtlasPaths || {}).nextRules = api;
})(typeof window !== 'undefined' ? window : globalThis);
