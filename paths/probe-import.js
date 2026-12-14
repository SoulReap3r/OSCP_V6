/* Atlas Paths - read nxc_plus results into login probes for Next Moves.

     AtlasPaths.probeImport.parse(text, fileName) -> {format, successes, skipped}
     successes: [{proto, ip, port, host, domain, user, secret, hash, admin, local, src}]

   Two inputs, both what nxc_plus already writes:
   - the text log (~/YYYY-MM-DD_HH-MM-SS.txt, also plain nxc output): every
     "PROTO  IP  PORT  HOST  [+] DOMAIN\user:secret (Pwn3d!)" line
   - the --json-output file: targets[].successes[] with is_admin
   Guest logins and failures are skipped; Kerberos ticket logins are skipped
   (no secret to match). Pure: nothing is written here - app.js applies the
   result to Loot. */
(function (root) {
  'use strict';

  const WINDOWS = new Set(['smb', 'winrm', 'wmi', 'rdp', 'mssql', 'ldap']);
  const PROTO = {smb: 'smb', winrm: 'winrm', wsman: 'winrm', rdp: 'rdp', ssh: 'ssh', mssql: 'mssql', ldap: 'ldap', ldaps: 'ldap',
    rpc: 'wmi', wmi: 'wmi', ftp: 'ftp', vnc: 'vnc', nfs: 'nfs'};
  const isHash = s => /^([0-9a-f]{32}:)?[0-9a-f]{32}$/i.test(s);
  /* nxc: PROTO  IP  PORT  HOST  [+] [DOMAIN\]user:secret [flags] - anywhere in the line (timestamped logs) */
  const LINE = /\b([A-Z][A-Z0-9]{1,7})\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\d{1,5})\s+(\S+)\s+\[\+\]\s+(.+)$/;

  function fromLine(line, src) {
    const m = LINE.exec(line.replace(/\x1b\[[0-9;]*m/g, ''));
    if (!m) return null;
    const [, P, ip, port, host, rest0] = m;
    const proto = PROTO[P.toLowerCase()];
    if (!proto) return null;
    let rest = rest0.trim();
    if (/\(guest\)/i.test(rest)) return {skip: 'guest'};
    const admin = /\(pwn3d!?\)/i.test(rest);
    // drop the flags nxc appends: (Pwn3d!), (admin), "with UAC - Windows - Shell access!", "Linux - Shell access!"
    rest = rest.replace(/\s*\((pwn3d!?|admin[^()]*)\)/ig, '').replace(/\s*(with UAC - )?(Windows|Linux|Network Devices)( - Shell access!)?\s*$/i, '').trim();
    const c = /^(?:([^\\\s]+)\\)?([^:\s]+):(.*)$/.exec(rest);
    if (!c) return null;
    const [, domain, user, secret] = c;
    if (!secret) return {skip: 'no secret'};
    const local = !WINDOWS.has(proto) || (domain && domain.toLowerCase() === host.toLowerCase());
    return {proto, ip, port: Number(port), host, domain: domain || '', user, secret, hash: isHash(secret), admin, local, src};
  }

  function fromJson(doc, src) {
    const out = [];
    for (const t of (doc && doc.targets) || []) {
      for (const s of t.successes || []) {
        if (!s || s.is_guest || s.auth_type === 'kerberos' || !s.secret) continue;
        const proto = PROTO[String(s.protocol || '').toLowerCase()] || String(s.protocol || '').toLowerCase();
        out.push({proto, ip: t.real_ip || t.target || '', port: 0, host: t.hostname || t.target || '', domain: s.domain || '', user: s.user,
          secret: s.secret, hash: s.auth_type === 'hash' || isHash(s.secret), admin: !!s.is_admin, local: s.scope === 'local', src});
      }
    }
    return out;
  }

  function parse(text, name) {
    const src = 'nxc_plus ' + (name || 'import');
    const t = String(text || '').trim();
    if (t.startsWith('{')) {
      try { const doc = JSON.parse(t); return {format: 'json', successes: dedupe(fromJson(doc, src)), skipped: 0}; } catch (e) { /* not JSON: fall through to lines */ }
    }
    const out = [];
    let skipped = 0;
    for (const line of t.split(/\r?\n/)) {
      if (!line.includes('[+]')) continue;
      const s = fromLine(line, src);
      if (!s) continue;
      if (s.skip) { skipped++; continue; }
      out.push(s);
    }
    return {format: 'log', successes: dedupe(out), skipped};
  }
  /* nxc_plus logs each login once per run, but a log of several runs repeats them */
  function dedupe(xs) {
    const seen = new Set();
    return xs.filter(s => { const k = [s.proto, s.ip, s.user.toLowerCase(), s.secret, s.admin].join('|'); if (seen.has(k)) return false; seen.add(k); return true; });
  }

  const api = {parse, fromLine};
  if (typeof module === 'object' && module.exports) module.exports = api;
  else (root.AtlasPaths = root.AtlasPaths || {}).probeImport = api;
})(typeof window !== 'undefined' ? window : globalThis);
