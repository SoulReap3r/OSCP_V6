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

test('text log: every [+] line, flags, local auth, hashes; guests, failures and repeats skipped', () => {
  const r = I.parse(LOG, 'run.txt');
  assert.equal(r.format, 'log');
  assert.equal(r.skipped, 1, 'the guest line');
  assert.deepEqual(r.successes.map(s => [s.proto, s.ip, s.host, s.user, s.admin, s.local, s.hash]), [
    ['smb', '10.0.0.1', 'DC01', 'svc_web', false, false, false],
    ['ldap', '10.0.0.1', 'DC01', 'svc_web', false, false, false],
    ['ssh', '10.0.0.11', '10.0.0.11', 'svc_web', true, true, false],
    ['mssql', '10.0.0.12', 'MS02', 'svc_web', false, false, false],
    ['smb', '10.0.0.12', 'MS02', 'Administrator', true, true, true],
    ['winrm', '10.0.0.12', 'MS02', 'svc_web', true, false, false]]);
  assert.equal(r.successes[0].secret, 'Spring2026', 'trailing space and flags gone');
  assert.equal(r.successes[2].secret, 'Spring2026', '"with UAC - Windows - Shell access!" gone');
  assert.equal(r.successes[0].src, 'nxc_plus run.txt');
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
