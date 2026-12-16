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
   app.js applies the result to Loot.

   2026-12-16: parse(...).loot carries what nxc_plus dumped, not only who
   logged in - {hashes, secrets, sessions, pivots}, each tied to the host
   block it came from (" MS01  10.0.0.11" header, or the nxc column prefix
   in a raw log):
   - "── LOOT: SAM HASHES (LOCAL)": user:RID:LM:NT::: -> a local NT hash
     (the empty-password hash 31d6cfe0... is skipped)
   - the end-of-run "[+] PLAINTEXT (n)" list -> cleartext secrets. nxc_plus
     prints it for the whole run, so a secret is tied to the one host whose
     "── LOOT: LSA SECRETS" block says it harvested plaintext (no host when
     several did). DOMAIN\user is a domain account, a bare name local.
   - "── LOOT: GPP PASSWORDS / GPP AUTOLOGIN (SYSVOL)": Password: + userName:,
     and Usernames/Domains/Passwords: ['...'] lists
   - "── LOGGED-ON USERS": DOMAIN\user  logon_server: X -> a session
   - "── NETWORK INTERFACES": DUAL-HOMED -> pivot subnet(s) ... (via ip), and
     the end-of-run "[!] 10.x.x.0/24  via <host ip>" lines -> a pivot
   Any of them may be missing; a truncated paste reads what is there. */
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
      const sec = /^\s*──\s+([A-Z][A-Z0-9 :/()-]*?[A-Z)])\s+(?:·\s+(.*?)\s*)?─/.exec(line);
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

  /* ---- loot: what nxc_plus dumped (SAM, LSA / GPP plaintext, sessions, pivots) ---- */
  const EMPTY_NT = '31d6cfe0d16ae931b73c59d7e0c089c0';
  const SAM = /^([^\s:]+):(\d+):([0-9a-f]{32}):([0-9a-f]{32}):::/i;
  const SESSION = /^([^\\\s]+)\\(\S+)\s+logon_server:\s*(\S*)\s*$/i;
  const NXC_COL = /^\s*([A-Z][A-Z0-9]{1,7})\s+(\d{1,3}(?:\.\d{1,3}){3})\s+\d{1,5}\s+(\S+)\s+(.*)$/;
  const GPP_LIST = /^(Usernames|Domains|Passwords):\s*\[(.*)\]\s*$/i;
  const pyList = v => (String(v).match(/'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)"/g) || []).map(x => x.slice(1, -1));
  /* "oscp.exam\celia" -> domain account; "MS01\mary" (the box itself) or "mary" -> local */
  function who(name, host) {
    const m = /^([^\\]+)\\(.+)$/.exec(name);
    if (!m) return {user: name, domain: '', scope: 'local'};
    const d = m[1], hs = String(host || '').toLowerCase().split('.')[0];
    return d.toLowerCase().split('.')[0] === hs && hs ? {user: m[2], domain: '', scope: 'local'} : {user: m[2], domain: d, scope: 'domain'};
  }
  function lootOf(lines, src) {
    const hashes = [], secrets = [], sessions = [], pivots = [];
    let host = '', ip = '', sec = '', prevBar = false, inPlain = false, gpp = null;
    const lsaHosts = new Map();           // host -> ip: hosts whose LSA block harvested plaintext
    const plainEnd = [];                  // the end-of-run PLAINTEXT list, host decided after
    const flushGpp = () => { if (gpp && gpp.user && gpp.secret) secrets.push(Object.assign(who(gpp.user, gpp.host), {secret: gpp.secret, host: gpp.host, ip: gpp.ip, from: gpp.from, src})); gpp = null; };
    for (const raw of lines) {
      const line = strip(raw);
      if (/^\s*━{8,}/.test(line)) { prevBar = true; continue; }
      if (prevBar) {
        prevBar = false;
        if (/■\s*FIN\b/.test(line)) { flushGpp(); host = ip = sec = ''; continue; }
        const h = HOST_HEAD.exec(line);
        if (h) { flushGpp(); host = h[1]; ip = h[2]; sec = ''; inPlain = false; continue; }
      }
      const hd = /^\s*──\s+([A-Z][A-Z0-9 :/()-]*?[A-Z)])\s+(?:·\s+.*?)?─/.exec(line);
      if (hd) { flushGpp(); sec = hd[1].trim(); inPlain = false; continue; }
      /* the end-of-run loot block */
      if (/^\s*\[\+\]\s+PLAINTEXT\s*\(\d+\)/.test(line)) { inPlain = true; continue; }
      if (inPlain) {
        const m = /^\s{3,}\[\+\]\s+(.+?)\s*$/.exec(line);
        if (m) { plainEnd.push(m[1]); continue; }
        inPlain = false;
      }
      const pv = /^\s*\[!\]\s+(\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2})\s+via\s+(\d{1,3}(?:\.\d{1,3}){3})\s*$/.exec(line);
      if (pv) { pivots.push({host: '', ip: pv[2], subnet: pv[1], via: '', src}); continue; }
      /* a raw nxc line carries its own host in the column prefix */
      let content = line.trim(), h2 = host, ip2 = ip;
      const col = NXC_COL.exec(line);
      if (col && !/^\[[+*!-]\]/.test(col[4].trim())) { content = col[4].trim(); ip2 = col[2]; h2 = col[3]; }
      let m = SAM.exec(content);
      if (m && (col || /SAM/.test(sec))) {
        if (m[4].toLowerCase() !== EMPTY_NT) hashes.push({user: m[1], rid: Number(m[2]), secret: m[3].toLowerCase() + ':' + m[4].toLowerCase(), nt: m[4].toLowerCase(), scope: 'local', domain: '', host: h2, ip: ip2, from: 'SAM', src});
        continue;
      }
      if ((m = SESSION.exec(content)) && (col || sec === 'LOGGED-ON USERS')) {
        const hs = String(h2).toLowerCase().split('.')[0];
        sessions.push({host: h2, ip: ip2, domain: m[1], user: m[2], logonServer: m[3] || '', isMachine: /\$$/.test(m[2]),
          isDomain: m[1].toLowerCase() !== hs, src});
        continue;
      }
      if ((m = /DUAL-HOMED\s*→\s*pivot subnet\(s\):\s*(.+?)\s*(?:\(via\s+([^)]*)\))?\s*$/i.exec(content))) {
        const via = (m[2] || '').split(/,\s*/).filter(Boolean);
        m[1].split(/,\s*/).forEach((net, i) => pivots.push({host: h2, ip: ip2, subnet: net.trim(), via: via[i] || via[0] || '', src}));
        continue;
      }
      if (/^LOOT: LSA SECRETS/.test(sec) && h2) {
        if (/harvested:.*\bPLAINTEXT\b/i.test(content)) lsaHosts.set(h2, ip2);
        continue;
      }
      if (/^LOOT: GPP/.test(sec) && h2) {
        if ((m = /^Password:\s*(.*)$/i.exec(content))) { flushGpp(); gpp = {secret: m[1].trim(), user: '', host: h2, ip: ip2, from: 'GPP'}; continue; }
        if ((m = /^(?:userName|accountName|runAs|username):\s*(\S+)\s*$/.exec(content)) && gpp && !gpp.user) { gpp.user = m[1]; continue; }
        if ((m = GPP_LIST.exec(content))) {
          if (!gpp || gpp.from !== 'GPP autologin') { flushGpp(); gpp = {lists: {}, host: h2, ip: ip2, from: 'GPP autologin'}; }
          gpp.lists[m[1].toLowerCase()] = pyList(m[2]);
          const L = gpp.lists;
          if (L.usernames && L.passwords) {
            L.usernames.forEach((u, i) => { const d = (L.domains || [])[i] || '';
              if (u && L.passwords[i]) secrets.push({user: u, domain: d, scope: d ? 'domain' : 'local', secret: L.passwords[i], host: h2, ip: ip2, from: 'GPP autologin', src}); });
            gpp = null;
          }
        }
      }
    }
    flushGpp();
    /* the run-wide PLAINTEXT list: GPP lines were read per host above; the rest are LSA */
    const lsa = [...lsaHosts];
    for (const p of plainEnd) {
      if (/^(Password|Passwords|Usernames|Domains|cpassword|userName|newName)\s*:/i.test(p)) continue;
      const i = p.indexOf(':');
      if (i < 1 || /\s/.test(p.slice(0, i))) continue;
      const name = p.slice(0, i), secret = p.slice(i + 1);
      if (!secret || secrets.some(x => x.secret === secret && x.user.toLowerCase() === name.split('\\').pop().toLowerCase())) continue;
      const [h, hip] = lsa.length === 1 ? lsa[0] : ['', ''];
      secrets.push(Object.assign(who(name, h), {secret, host: h, ip: hip, from: 'LSA', src}));
    }
    /* the end-of-run pivot line names the box by IP: borrow its hostname */
    for (const x of pivots) if (!x.host) { const b = pivots.find(y => y.host && y.ip === x.ip) || hashes.find(y => y.ip === x.ip) || sessions.find(y => y.ip === x.ip); if (b) x.host = b.host; }
    const uniq = (xs, k) => { const seen = new Set(); return xs.filter(x => { const v = k(x); if (seen.has(v)) return false; seen.add(v); return true; }); };
    const box = x => (x.host || x.ip || '').toLowerCase();
    return {
      // dedupe on (user, hash or password, scope, box)
      hashes: uniq(hashes, x => [x.user.toLowerCase(), x.nt, x.scope, box(x)].join('|')),
      secrets: uniq(secrets, x => [x.user.toLowerCase(), x.secret, x.scope, box(x)].join('|')),
      sessions: uniq(sessions, x => [box(x), x.domain.toLowerCase(), x.user.toLowerCase()].join('|')),
      pivots: uniq(pivots.filter(x => x.subnet), x => [x.ip || box(x), x.subnet].join('|')).filter((x, _, a) => x.via || !a.some(y => y !== x && y.via && y.subnet === x.subnet && (y.ip === x.ip || y.host === x.host))),
    };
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
      try { const doc = JSON.parse(t); return {format: 'json', successes: dedupe(fromJson(doc, src)), failures: [], skipped: 0, loot: EMPTY_LOOT()}; } catch (e) { /* not JSON: fall through to lines */ }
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
    const loot = lootOf(lines, src);
    return {format, successes, failures: dedupe(fail).filter(f => !won.has(key(f))), skipped, loot};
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

  const EMPTY_LOOT = () => ({hashes: [], secrets: [], sessions: [], pivots: []});
  const lootCount = l => l.hashes.length + l.secrets.length + l.sessions.length + l.pivots.length;
  const api = {parse, fromLine, lootOf, lootCount};
  if (typeof module === 'object' && module.exports) module.exports = api;
  else (root.AtlasPaths = root.AtlasPaths || {}).probeImport = api;
})(typeof window !== 'undefined' ? window : globalThis);
