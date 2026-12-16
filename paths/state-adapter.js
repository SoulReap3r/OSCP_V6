/* Atlas Paths - Next Moves state reader. Turns what Atlas already holds
   (Loot creds, the workbook's boxes, the validity grid, the Paths graph)
   into one plain object the rule engine reads. Pure: it never writes.

     AtlasPaths.nextState.build({creds, boxes, credVal, G, owned})

   creds: Loot rows {user, secret, kind, scope, domain, machine|source,
          works, via, probes: [{host, proto, result, src, t}],
          crack: cracked|exhausted|not_attempted (the crack ladder on this hash)}
   boxes: workspaces {name, target, ifaces: [{ip}], role, owned: {user,
          root}, access, ports: [{port, open}],
          sessions: [{user, domain, logonServer, isDomain, isMachine}],
          pivots: [{subnet, via}]}   (both from an nxc_plus paste)
   credVal: state.credVal - {credKey: {host: {s: valid|invalid|locked}}}
   G: graph.js object or null; owned: G.owned(...).set or null

   Every login a cred is known to have - from an nxc_plus import, a "login
   works here" tick, the old works-on / via fields, or a ✓ in the validity
   grid - becomes a probe {box, proto, result: login|admin|fail, src}. */
(function (root) {
  'use strict';

  const CRACK_ONLY = new Set(['dcc2', 'net-ntlmv2', 'kerberoast', 'as-rep', 'shadow']);
  /* Loot's per-hash crack state: has the OffSec ladder (rockyou, best66,
     rockyou-30000) run on this hash, and how did it end. */
  const CRACK_STATES = new Set(['cracked', 'exhausted', 'not_attempted']);
  const PROTO = {smb: 'smb', winrm: 'winrm', wsman: 'winrm', rdp: 'rdp', ssh: 'ssh', mssql: 'mssql', sql: 'mssql',
    ldap: 'ldap', ldaps: 'ldap', wmi: 'wmi', rpc: 'wmi', ftp: 'ftp', vnc: 'vnc', mysql: 'mysql', postgresql: 'postgresql',
    http: 'http', https: 'http', any: 'any'};
  /* "WinRM 5985", "SMB", "mssql" -> winrm / smb / mssql */
  const proto = p => PROTO[String(p || '').trim().split(/[\s/:]+/)[0].toLowerCase()] || String(p || '').trim().toLowerCase();
  const isIp = s => /^\d{1,3}(\.\d{1,3}){3}$/.test(String(s || '').trim());
  const bare = u => String(u || '').trim().replace(/^[^\\/]+[\\/]/, '').replace(/@.*$/, '');
  const credKey = c => (c.user || '') + '\u0000' + (c.secret || '');

  function build(input) {
    input = input || {};
    const G = input.G || null;
    const owned = input.owned || new Set();

    const boxes = (input.boxes || []).map((w, i) => {
      const ips = [...new Set([w.target, ...((w.ifaces || []).map(f => f && f.ip))].map(x => String(x || '').trim()).filter(Boolean))];
      const ports = new Set((w.ports || []).filter(p => p && p.open !== false).map(p => String(p.port)));
      const o = w.owned || {};
      return {i, name: String(w.name || '').trim(), ip: ips[0] || '', ips, role: w.role || '', proof: !!o.root, userFlag: !!o.user,
        access: w.access || '', ports, node: G ? G.computerFor(w.name) : -1,
        /* 2026-12-16: from an nxc_plus paste - who is logged on, which subnets sit behind it */
        sessions: (w.sessions || []).filter(x => x && x.user).map(x => ({user: String(x.user), domain: String(x.domain || ''),
          logonServer: String(x.logonServer || ''), isDomain: !!x.isDomain, isMachine: !!x.isMachine || /\$$/.test(String(x.user))})),
        pivots: (w.pivots || []).filter(x => x && x.subnet).map(x => ({subnet: String(x.subnet), via: String(x.via || '')}))};
    });
    /* a probe's host -> a box: by name, by any of its IPs, or by a word of
       the name ("MS02" finds "IP 3 - MS02"; nxc logs the internal IP) */
    function boxFor(host) {
      const h = String(host || '').trim();
      if (!h) return null;
      const hl = h.toLowerCase(), short = hl.split('.')[0];
      return boxes.find(b => b.name.toLowerCase() === hl) || boxes.find(b => b.ips.includes(h))
        || boxes.find(b => b.name.toLowerCase().split(/[^a-z0-9-]+/).includes(short)) || null;
    }

    const creds = (input.creds || []).map((c, i) => {
      const kind = String(c.kind || c.type || '').toLowerCase();
      const secret = String(c.secret || '').trim();
      const nt = (kind === 'ntlm' || kind === 'hash') ? ((/([0-9a-f]{32})$/i.exec(secret) || [])[1] || '').toLowerCase() : '';
      const out = {i, raw: c, key: credKey(c), user: String(c.user || '').trim(), bare: bare(c.user), secret, kind,
        scope: c.scope || 'local', domain: String(c.domain || '').trim(), foundOn: String(c.machine || c.source || '').trim(),
        usable: !CRACK_ONLY.has(kind) && !!secret && !/^\?/.test(String(c.user || '')), hash: !!nt, nt, probes: [],
        crack: CRACK_STATES.has(c.crack) ? c.crack : 'not_attempted',
        node: G ? G.accountOf({user: c.user, scope: c.scope, domain: c.domain}) : -1};
      const add = (host, p, result, src, alt) => {
        const box = boxFor(host) || (alt ? boxFor(alt) : null);
        out.probes.push({box, host: String(host || ''), proto: proto(p), result, src});
      };
      // an import stores the IP and nxc's hostname: either finds the box
      for (const p of c.probes || []) if (p) add(p.host, p.proto, p.result === 'admin' ? 'admin' : p.result === 'fail' ? 'fail' : 'login', p.src || 'probe', p.hostname);
      if (c.works && c.works !== 'unknown') {
        const vias = String(c.via || '').split(',').map(v => v.trim()).filter(Boolean);
        for (const v of vias.length ? vias : ['any']) add(c.works, v, 'login', 'Loot "works on"');
      }
      for (const [host, v] of Object.entries((input.credVal || {})[out.key] || {})) {
        const s = v && v.s;
        if (s === 'valid') add(host, 'any', 'login', 'validity grid');
        else if (s === 'invalid' || s === 'locked') add(host, 'any', 'fail', 'validity grid');
      }
      return out;
    });

    const sessions = G ? G.edges.filter(e => e[2] === G.K.HasSession).length : 0;
    return {creds, boxes, boxFor, G, owned, sessions, graph: !!G,
      importedAt: G ? G.importedAt : null};
  }

  const api = {build, proto, CRACK_ONLY, CRACK_STATES};
  if (typeof module === 'object' && module.exports) module.exports = api;
  else (root.AtlasPaths = root.AtlasPaths || {}).nextState = api;
})(typeof window !== 'undefined' ? window : globalThis);
