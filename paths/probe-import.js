/* Atlas Paths - read nxc_plus results into login probes for Next Moves.

     AtlasPaths.probeImport.parse(text, name) -> {format, successes, failures, skipped}
     successes: [{proto, ip, port, host, domain, user, secret, hash, admin, local, src}]
     failures:  the same shape (admin false): a login that was tried and refused

   Three inputs, all what nxc_plus already prints or writes, as a file or
   pasted from the terminal:
   - raw nxc lines, as in the text log (~/YYYY-MM-DD_HH-MM-SS.txt) or plain nxc
     output: "PROTO  IP  PORT  HOST  [+] DOMAIN\user:secret (Pwn3d!)", and the
     [-] lines the same way
   - nxc_plus's console summary, what scrolls past in the terminal: a host
     header (" MS01  10.0.0.11"), then "── LOGINS ·  password X", then rows
     "[+] SMB  445  corp.local\user  Pwn3d!  LABEL" and
     "[-] user — no auth on smb, wmi (STATUS_LOGON_FAILURE)"
   - the --json-output file: targets[].successes[] with is_admin
   Guest logins, null sessions and network errors (timeouts, refused) are
   skipped; Kerberos ticket logins are skipped (no secret to match). SSH's
   "Pwn3d! with UAC" is not taken as admin - nxc guesses it, and nxc_plus
   tells you to trust SMB and WMI instead. Pure: nothing is written here -
   app.js applies the result to Loot. */
(function (root) {
  'use strict';

  const WINDOWS = new Set(['smb', 'winrm', 'wmi', 'rdp', 'mssql', 'ldap']);
  const PROTO = {smb: 'smb', winrm: 'winrm', wsman: 'winrm', rdp: 'rdp', ssh: 'ssh', mssql: 'mssql', ldap: 'ldap', ldaps: 'ldap',
    rpc: 'wmi', wmi: 'wmi', ftp: 'ftp', vnc: 'vnc', nfs: 'nfs'};
  const isHash = s => /^([0-9a-f]{32}:)?[0-9a-f]{32}$/i.test(s);
  const strip = s => String(s).replace(/\x1b\[[0-9;?]*[A-Za-z]/g, '').replace(/\r/g, '');
  /* nxc: PROTO  IP  PORT  HOST  [+]/[-] [DOMAIN\]user:secret [flags] - anywhere in the line (timestamped logs) */
  const LINE = /\b([A-Z][A-Z0-9]{1,7})\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\d{1,5})\s+(\S+)\s+\[([+-])\]\s+(.+)$/;
  /* a refusal that says nothing about the password: the box did not answer */
  const NETWORK = /timed? ?out|timeout|Max retries|Connection (refused|reset|error)|Errno|unreachable|NetBIOSTimeout|STATUS_IO_TIMEOUT|No route|Name or service|SMB SessionError: code: 0xc000020c|could not connect|EOF/i;
  /* the flags nxc appends after the secret */
  const SHELL_TAIL = /\s*(with UAC - )?(Windows|Linux|Network Devices)( - Shell access!)?\s*$/i;

  function rec(proto, ip, port, host, domain, user, secret, admin, src) {
    const local = !WINDOWS.has(proto) || (!!domain && domain.toLowerCase() === String(host).toLowerCase());
    return {proto, ip, port: Number(port) || 0, host, domain: domain || '', user, secret, hash: isHash(secret), admin: !!admin, local, src};
  }

  /* raw nxc line -> {ok: rec} | {fail: rec} | {skip: why} | null */
  function fromLine(line, src) {
    const m = LINE.exec(strip(line));
    if (!m) return null;
    const [, P, ip, port, host, mark, rest0] = m;
    const proto = PROTO[P.toLowerCase()];
    if (!proto) return null;
    let rest = rest0.trim();
    if (mark === '-') {
      const c = /^(?:([^\\\s]+)\\)?([^:\s]*):(\S*)\s*(.*)$/.exec(rest);
      if (!c || !c[2] || !c[3]) return {skip: 'null session'};
      if (NETWORK.test(c[4])) return {skip: 'network'};
      return {fail: rec(proto, ip, port, host, c[1], c[2], c[3], false, src)};
    }
    if (/\(guest\)/i.test(rest)) return {skip: 'guest'};
    const uac = proto === 'ssh' && /with UAC/i.test(rest);
    const admin = /\(pwn3d!?\)/i.test(rest) && !uac;
    rest = rest.replace(/\s*\((pwn3d!?|admin[^()]*)\)/ig, '').replace(SHELL_TAIL, '').trim();
    const c = /^(?:([^\\\s]+)\\)?([^:\s]+):(.*)$/.exec(rest);
    if (!c) return null;
    const [, domain, user, secret] = c;
    if (!secret) return {skip: 'no secret'};
    return {ok: rec(proto, ip, port, host, domain, user, secret, admin, src)};
  }

  /* nxc_plus's console summary: state carried line to line (host, the LOGINS section's shared secret) */
  const HOST_HEAD = /^\s*(\S+)\s+(\d{1,3}(?:\.\d{1,3}){3})\b/;
  const ROW_OK = /^\s*\[\+\]\s+([A-Z]{2,7})\s+(?:(\d{1,5})\s+)?(?:([^\\\s]+)\\)?([^\s:\\]+)(\s+\(local\))?(?::(\S+))?\s*(?:\((hash|kerberos|password)\))?\s*(Pwn3d!)?\s*(.*)$/;
  const ROW_FAIL = /^\s*\[-\]\s+(\S+)\s+—\s+no auth on\s+([a-z, ]+?)\s*(?:\((.*)\))?\s*$/;
  function summary(lines, src) {
    const ok = [], fail = [];
    let host = '', ip = '', inLogins = false, secret = '', prevBar = false;
    for (const raw of lines) {
      const line = strip(raw);
      if (/^\s*━{8,}/.test(line)) { prevBar = true; continue; }
      if (prevBar) { const h = HOST_HEAD.exec(line); if (h) { host = h[1]; ip = h[2]; inLogins = false; } prevBar = false; }
      const sec = /^\s*──\s+([A-Z][A-Z :/]+?)\s+(?:·\s+(.*?)\s*)?─/.exec(line);
      if (sec) {
        inLogins = sec[1].trim() === 'LOGINS';
        const s = inLogins && /^(password|hash)\s+(\S+)$/.exec((sec[2] || '').trim());
        secret = s ? s[2] : '';
        continue;
      }
      if (!inLogins || !ip) continue;
      let m = ROW_OK.exec(line);
      if (m) {
        const proto = PROTO[m[1].toLowerCase()];
        const sec2 = m[6] || secret;
        if (!proto || !sec2 || m[7] === 'kerberos') continue;
        const admin = !!m[8] && !/not admin/i.test(m[9]);
        const r = rec(proto, ip, m[2], host, m[3] || '', m[4], sec2, admin, src);
        if (m[5]) r.local = true;
        ok.push(r);
        continue;
      }
      m = ROW_FAIL.exec(line);
      if (m && secret && !NETWORK.test(m[3] || '')) {
        for (const p of m[2].split(/,\s*/)) {
          const proto = PROTO[p.trim()];
          if (proto) { const r = rec(proto, ip, 0, host, '', m[1], secret, false, src); r.anyScope = true; fail.push(r); }
        }
      }
    }
    return {ok, fail};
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
      try { const doc = JSON.parse(t); return {format: 'json', successes: dedupe(fromJson(doc, src)), failures: [], skipped: 0}; } catch (e) { /* not JSON: fall through to lines */ }
    }
    const lines = t.split(/\n/);
    const ok = [], fail = [];
    let skipped = 0, raw = 0;
    for (const line of lines) {
      if (!line.includes('[+]') && !line.includes('[-]')) continue;
      const s = fromLine(line, src);
      if (!s) continue;
      raw++;
      if (s.skip) { if (s.skip === 'guest') skipped++; continue; }
      (s.ok ? ok : fail).push(s.ok || s.fail);
    }
    const sum = summary(lines, src);
    ok.push(...sum.ok); fail.push(...sum.fail);
    const format = sum.ok.length || sum.fail.length ? (raw ? 'log + summary' : 'summary') : 'log';
    /* nxc ssh prints the IP where the other protocols print the hostname: borrow it */
    const names = new Map();
    for (const x of ok.concat(fail)) if (x.host && x.host !== x.ip) names.set(x.ip, x.host);
    for (const x of ok.concat(fail)) if (x.host === x.ip && names.has(x.ip)) x.host = names.get(x.ip);
    const successes = dedupe(ok);
    /* a refusal next to a success for the same user, secret, box and protocol is the other scope (local vs domain): not news */
    const won = new Set(successes.map(s => key(s)));
    return {format, successes, failures: dedupe(fail).filter(f => !won.has(key(f))), skipped};
  }
  const key = s => [s.proto, s.ip, s.user.toLowerCase(), s.secret].join('|');
  /* nxc_plus logs each login once per run, but a log of several runs repeats them; a repeat that says admin wins */
  function dedupe(xs) {
    const seen = new Map();
    for (const s of xs) {
      const k = key(s) + '|' + (s.local ? 'l' : 'd');
      const had = seen.get(k);
      if (!had) seen.set(k, s); else if (s.admin && !had.admin) had.admin = true;
    }
    return [...seen.values()];
  }

  const api = {parse, fromLine};
  if (typeof module === 'object' && module.exports) module.exports = api;
  else (root.AtlasPaths = root.AtlasPaths || {}).probeImport = api;
})(typeof window !== 'undefined' ? window : globalThis);
