// nxc_plus results -> probes. node --test tests/paths/*.test.js
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const I = require('../../paths/probe-import.js');

// the shapes nxc_plus writes to its text log (invented hosts and secrets)
const LOG = [
  '2026-12-13 12:40:54 | smb.py:458 - INFO - SMB                      10.0.0.1   445    DC01             [+] corp.local\\svc_web:Spring2026 ',
  '2026-12-13 12:41:30 | ldap.py:534 - INFO - LDAP                     10.0.0.1   389    DC01             [+] corp.local\\svc_web:Spring2026 ',
  '2026-12-13 12:42:26 | ssh.py:123 - INFO - SSH                      10.0.0.11  22     10.0.0.11        [+] svc_web:Spring2026 (Pwn3d!) with UAC - Windows - Shell access!',
  '2026-12-13 12:46:20 | mssql.py:221 - INFO - MSSQL                    10.0.0.12  1433   MS02             [+] corp.local\\svc_web:Spring2026 ',
  '\x1b[1;33mSMB         10.0.0.12  445    MS02   [+] MS02\\Administrator:aad3b435b51404eeaad3b435b51404ee (Pwn3d!)\x1b[0m',
  'SMB         10.0.0.12  445    MS02   [+] corp.local\\guest: (Guest)',
  'SMB         10.0.0.12  445    MS02   [-] corp.local\\bob:wrong STATUS_LOGON_FAILURE',
  'WINRM       10.0.0.12  5985   MS02   [+] corp.local\\svc_web:Spring2026 (Pwn3d!)',
  'SMB                      10.0.0.1   445    DC01             [+] corp.local\\svc_web:Spring2026 ',   // a second run: same login
].join('\n');

test('text log: every [+] line, flags, local auth, hashes; guests and repeats skipped', () => {
  const r = I.parse(LOG, 'run.txt');
  assert.equal(r.format, 'log');
  assert.equal(r.skipped, 1, 'the guest line');
  assert.deepEqual(r.successes.map(s => [s.proto, s.ip, s.host, s.user, s.admin, s.local, s.hash]), [
    ['smb', '10.0.0.1', 'DC01', 'svc_web', false, false, false],
    ['ldap', '10.0.0.1', 'DC01', 'svc_web', false, false, false],
    ['ssh', '10.0.0.11', '10.0.0.11', 'svc_web', false, true, false],   // no other line names 10.0.0.11   // "Pwn3d! with UAC" on ssh is nxc's guess, not admin
    ['mssql', '10.0.0.12', 'MS02', 'svc_web', false, false, false],
    ['smb', '10.0.0.12', 'MS02', 'Administrator', true, true, true],
    ['winrm', '10.0.0.12', 'MS02', 'svc_web', true, false, false]]);
  assert.equal(r.successes[0].secret, 'Spring2026', 'trailing space and flags gone');
  assert.equal(r.successes[2].secret, 'Spring2026', '"with UAC - Windows - Shell access!" gone');
  assert.equal(r.successes[0].src, 'nxc_plus run.txt');
  assert.deepEqual(r.failures.map(f => [f.proto, f.ip, f.user, f.secret, f.local]), [['smb', '10.0.0.12', 'bob', 'wrong', false]], 'the [-] line is a refusal');
});

test('refusals: auth failures kept with their scope; null sessions, timeouts and the other scope of a success dropped', () => {
  const r = I.parse([
    '2026-12-15 03:31:30 | smb.py:474 - INFO - SMB    10.0.0.11  445   MS01  [-] MS01\\celia:Summer1 STATUS_LOGON_FAILURE ',
    '2026-12-15 03:31:30 | smb.py:474 - INFO - SMB    10.0.0.11  445   MS01  [-] corp.local\\celia:Summer1 STATUS_LOGON_FAILURE ',
    '2026-12-15 03:31:30 | wmi.py:302 - INFO - RPC    10.0.0.11  135   MS01  [-] corp.local\\celia:Summer1 (RPC_S_ACCESS_DENIED)',
    '2026-12-15 03:31:30 | winrm.py:186 - INFO - WINRM 10.0.0.11 5985  MS01  [-] corp.local\\celia:Summer1',
    '2026-12-15 03:31:30 | ssh.py:129 - INFO - SSH    10.0.0.11  22    10.0.0.11  [-] celia:Summer1',
    '2026-12-15 03:31:30 | mssql.py:1 - INFO - MSSQL  10.0.0.12  1433  SQL01 [-] SQL01\\celia:Summer1 (Login failed for user \'celia\'.)',
    '2026-12-15 03:31:30 | smb.py:474 - INFO - SMB    10.0.0.11  445   MS01  [-] corp.local\\: STATUS_ACCESS_DENIED ',
    "2026-12-15 03:32:00 | winrm.py:188 - INFO - WINRM 10.0.0.11 5985  MS01  [-] MS01\\celia:Summer1 HTTPConnectionPool(host='10.0.0.11', port=5985): Max retries exceeded (connect timeout=30)",
    '2026-12-15 03:33:00 | smb.py:474 - INFO - SMB    10.0.0.12  445   SQL01 [-] SQL01\\svc:Pw1 STATUS_LOGON_FAILURE ',
    '2026-12-15 03:33:00 | smb.py:458 - INFO - SMB    10.0.0.12  445   SQL01 [+] corp.local\\svc:Pw1 ',
  ].join('\n'), 'run.txt');
  assert.deepEqual(r.failures.map(f => [f.proto, f.host, f.domain, f.local]), [
    ['smb', 'MS01', 'MS01', true], ['smb', 'MS01', 'corp.local', false], ['wmi', 'MS01', 'corp.local', false],
    ['winrm', 'MS01', 'corp.local', false], ['ssh', 'MS01', '', true], ['mssql', 'SQL01', 'SQL01', true]], 'ssh borrows MS01 from the other lines on 10.0.0.11');
  assert.deepEqual(r.successes.map(s => [s.proto, s.user]), [['smb', 'svc']]);
});

/* what nxc_plus prints in the terminal (rendered by its own print_target_block, invented hosts and secrets) */
const CONSOLE = [
  '\x1b[1m\x1b[36m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\x1b[0m',
  ' \x1b[1mMS01\x1b[0m  10.0.0.11  Windows 10 / Server 2019 Build 19041',
  '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━',
  '',
  '── LOGINS ·  password Passw0rd! ────────────────────────────────────────────',
  '  \x1b[32m[+]\x1b[0m SMB     445  corp.local\\svc_web          valid user',
  '  [+] SSH      22  svc_web             Pwn3d!  SHELL · user, not admin (SMB and WMI agree; ignore',
  "                                              nxc's UAC guess)",
  '  [+] WMI     135  corp.local\\svc_web  Pwn3d!  LOCAL ADMIN · Pwn3d on smb/wmi is the real admin test',
  '  [-] bob — no auth on smb, wmi (RPC_S_ACCESS_DENIED / STATUS_LOGON_FAILURE)',
  '',
  '── NEXT: USE THE CREDS ·  what the logins above let you run ─────────────────',
  '  SMB',
  '    # spider shares for creds',
  "      nxc smb 10.0.0.11 -u svc_web -p 'Passw0rd!' -M spider_plus",
  '',
  '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━',
  ' SQL01  10.0.0.12',
  '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━',
  '── LOGINS ──────────────────────────────────────────────────────────────────',
  '  [+] SMB     445  Administrator (local):aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c  (hash)  Pwn3d!  LOCAL ADMIN · Pwn3d on smb/wmi',
  '                                                                        is the real admin test',
  '  [+] WINRM  5985  corp.local\\alice:Spring2026                   Pwn3d!  SHELL · user, via Remote',
  '  [+] MSSQL  1433  corp.local\\svc_web:Passw0rd!                          valid user',
].join('\n');

test('terminal paste: nxc_plus LOGINS blocks, host from the header, the shared secret from the section line', () => {
  const r = I.parse(CONSOLE, 'pasted text');
  assert.equal(r.format, 'summary');
  assert.deepEqual(r.successes.map(s => [s.proto, s.ip, s.host, s.domain, s.user, s.secret, s.admin, s.local, s.hash]), [
    ['smb', '10.0.0.11', 'MS01', 'corp.local', 'svc_web', 'Passw0rd!', false, false, false],
    ['ssh', '10.0.0.11', 'MS01', '', 'svc_web', 'Passw0rd!', false, true, false],
    ['wmi', '10.0.0.11', 'MS01', 'corp.local', 'svc_web', 'Passw0rd!', true, false, false],
    ['smb', '10.0.0.12', 'SQL01', '', 'Administrator', 'aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c', true, true, true],
    ['winrm', '10.0.0.12', 'SQL01', 'corp.local', 'alice', 'Spring2026', true, false, false],
    ['mssql', '10.0.0.12', 'SQL01', 'corp.local', 'svc_web', 'Passw0rd!', false, false, false]]);
  assert.deepEqual(r.failures.map(f => [f.proto, f.host, f.user, f.secret, f.anyScope]),
    [['smb', 'MS01', 'bob', 'Passw0rd!', true], ['wmi', 'MS01', 'bob', 'Passw0rd!', true]], '"no auth on" rows: the section\'s shared secret, either scope');
  assert.ok(!r.successes.some(s => /nxc smb/.test(s.user)), 'the NEXT commands are not logins');
});

test('a paste of raw nxc lines and the summary of the same run reads each login once', () => {
  const raw = 'SMB         10.0.0.11  445    MS01   [+] corp.local\\svc_web:Passw0rd! ';
  const r = I.parse(raw + '\n' + CONSOLE, 'pasted text');
  assert.equal(r.format, 'log + summary');
  assert.equal(r.successes.filter(s => s.proto === 'smb' && s.ip === '10.0.0.11').length, 1);
});

test('--json-output: targets[].successes with is_admin; guests and kerberos skipped', () => {
  const doc = {targets: [{target: 'ms02', real_ip: '10.0.0.12', hostname: 'MS02', successes: [
    {protocol: 'mssql', scope: 'domain', domain: 'corp.local', user: 'svc_web', secret: 'Spring2026', auth_type: 'password', is_admin: true, is_guest: false},
    {protocol: 'smb', scope: 'local', domain: 'MS02', user: 'Administrator', secret: 'aad3b435b51404eeaad3b435b51404ee', auth_type: 'hash', is_admin: true},
    {protocol: 'smb', scope: 'domain', user: 'x', secret: '', auth_type: 'kerberos'}]}]};
  const r = I.parse(JSON.stringify(doc), 'run.json');
  assert.equal(r.format, 'json');
  assert.deepEqual(r.successes.map(s => [s.proto, s.ip, s.host, s.user, s.admin, s.local, s.hash]),
    [['mssql', '10.0.0.12', 'MS02', 'svc_web', true, false, false], ['smb', '10.0.0.12', 'MS02', 'Administrator', true, true, true]]);
});

test('nothing usable: empty result, no throw', () => {
  assert.deepEqual(I.parse('', 'x').successes, []);
  assert.deepEqual(I.parse('just some text\n[*] Windows 10', 'x').successes, []);
  assert.equal(I.parse('{"targets": []}', 'x').format, 'json');
});

/* 2026-12-16: the loot nxc_plus dumps on an admin login. The fixture is printed
   by nxc_plus's own functions with invented values (tests/fixtures/make_nxcplus_fixture.py). */
const fs = require('fs');
const path = require('path');
const FIX = fs.readFileSync(path.join(__dirname, '..', 'fixtures', 'nxcplus-loot.txt'), 'utf8');

test('nxc_plus loot: 8 SAM hashes (empty-password ones skipped), 3 LSA + 2 GPP plaintexts, sessions, one pivot', () => {
  const r = I.parse(FIX, 'paste');
  assert.equal(r.successes.length, 4, 'the logins still read');
  const L = r.loot;
  assert.deepEqual(L.hashes.map(h => h.user), ['Administrator', 'WDAGUtilityAccount', 'Mary.Williams', 'support', 'svc_backup', 'web_svc', 'helpdesk', 'labadmin']);
  assert.ok(L.hashes.every(h => h.scope === 'local' && h.host === 'MS01' && h.ip === '192.168.50.141' && h.from === 'SAM' && !h.nt.startsWith('31d6')));
  assert.equal(L.hashes[0].secret, 'aad3b435b51404eeaad3b435b51404ee:' + '3c'.repeat(16), 'LM:NT kept, as the dump importer stores it');
  const lsa = L.secrets.filter(s => s.from === 'LSA').map(s => [s.user, s.scope, s.domain, s.host, s.secret]);
  assert.deepEqual(lsa, [['Mary.Williams', 'local', '', 'MS01', 'FakeMaryPw2024'], ['cloudbase-init', 'local', '', 'MS01', 'FakeCbiPw0123456789'],
    ['celia.almeda', 'domain', 'oscp.exam', 'MS01', 'FakeCeliaPw77']], 'DOMAIN\\user is domain, a bare name local; host = the one LSA block that harvested');
  const gpp = L.secrets.filter(s => s.from !== 'LSA').map(s => [s.user, s.scope, s.domain, s.host, s.secret, s.from]);
  assert.deepEqual(gpp, [['svc_gpp', 'local', '', 'DC01', 'FakeGppPw1', 'GPP'], ['autoadmin', 'domain', 'oscp.exam', 'DC01', 'FakeAutoPw2', 'GPP autologin']]);
  assert.ok(!L.secrets.some(s => /^(Password|Passwords)$/i.test(s.user)), 'the "Password: x" GPP echo in the end list is not a user');
  assert.deepEqual(L.sessions.map(s => [s.domain, s.user, s.logonServer, s.isDomain, s.isMachine, s.host]),
    [['OSCP', 'celia.almeda', 'DC01', true, false, 'MS01'], ['MS01', 'Mary.Williams', 'MS01', false, false, 'MS01'], ['OSCP', 'MS01$', '', true, true, 'MS01']]);
  assert.deepEqual(L.pivots.map(p => [p.host, p.ip, p.subnet, p.via]), [['MS01', '192.168.50.141', '10.10.50.0/24', '10.10.50.141']],
    'the interfaces line and the end-of-run PIVOT line are one pivot');
});

test('nxc_plus loot: the same output pasted twice reads the same, nothing doubled', () => {
  const once = I.parse(FIX, 'paste').loot, twice = I.parse(FIX + '\n' + FIX, 'paste').loot;
  for (const k of ['hashes', 'secrets', 'sessions', 'pivots']) assert.equal(twice[k].length, once[k].length, k);
});

test('nxc_plus loot: a truncated paste (SAM block, no LSA / sessions / end list) reads what is there', () => {
  const cut = FIX.slice(0, FIX.indexOf('── LOOT: LSA SECRETS'));
  const r = I.parse(cut, 'paste');
  assert.equal(r.loot.hashes.length, 8);
  assert.equal(r.loot.secrets.length, 0);
  assert.equal(r.loot.pivots.length, 1, 'the interfaces block came before SAM');
  // every section on its own, and every prefix of the output, parses without throwing
  const lines = FIX.split('\n');
  for (let n = 0; n <= lines.length; n += 7) I.parse(lines.slice(0, n).join('\n'), 'cut');
  assert.equal(I.lootCount(I.parse('nothing here', 'x').loot), 0);
});

test('nxc_plus loot: raw nxc lines carry their own host (SAM, logged-on users)', () => {
  const raw = ['SMB         10.0.0.12  445    MS02   Administrator:500:aad3b435b51404eeaad3b435b51404ee:' + 'ab'.repeat(16) + ':::',
    'SMB         10.0.0.12  445    MS02   Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::',
    'SMB         10.0.0.12  445    MS02   CORP\\joe.helpdesk          logon_server: DC01'].join('\n');
  const L = I.parse(raw, 'log').loot;
  assert.deepEqual(L.hashes.map(h => [h.user, h.host, h.ip]), [['Administrator', 'MS02', '10.0.0.12']]);
  assert.deepEqual(L.sessions.map(s => [s.domain, s.user, s.host, s.isDomain]), [['CORP', 'joe.helpdesk', 'MS02', true]]);
});
