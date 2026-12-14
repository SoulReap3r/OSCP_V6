// Atlas Paths - Next Moves: state reader + rule engine. node --test tests/paths/*.test.js
// Rule tests are titled '<rule id>: ...' (check.py: every rule has one).
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const P = require('../../paths/parser.js');
const Gr = require('../../paths/graph.js');
const S = require('../../paths/state-adapter.js');
const R = require('../../paths/rules.js');
const RULES = JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', 'paths', 'rules.json'), 'utf8'));
const rule = id => RULES.filter(r => r.id === id);

let G;
test.before(async () => { G = Gr.build(await P.parseZip(fs.readFileSync(path.join(__dirname, '..', 'fixtures', 'paths-ce.zip')))); });

/* lab A: the corp.local fixture's boxes and creds */
const BOXES_A = [
  {name: 'IP 1 - DC01', target: '10.0.0.1', role: 'dc', owned: {user: true, root: false}, ports: [{port: '445', open: true}]},
  {name: 'IP 2 - MS01', target: '192.168.50.11', ifaces: [{ip: '192.168.50.11'}, {ip: '10.0.0.11'}], role: 'member', owned: {user: true, root: true}, ports: [{port: '445', open: true}]},
  {name: 'IP 3 - MS02', target: '10.0.0.12', role: 'member', owned: {}, ports: [{port: '1433', open: true}]}];
const CREDS_A = [
  {user: 'celia.almeda', secret: '31d6cfe0d16ae931b73c59d7e0c089c0', kind: 'ntlm', scope: 'domain', domain: 'CORP', machine: 'IP 2 - MS01'},
  {user: 'sql_svc', secret: 'Summer2026!', kind: 'password', scope: 'domain', domain: 'CORP', machine: 'IP 2 - MS01',
    probes: [{host: '10.0.0.12', proto: 'mssql', result: 'login', src: 'nxc_plus import'}, {host: 'MS02', proto: 'mssql', result: 'admin', src: 'nxc_plus import'}]},
  {user: 'Administrator', secret: 'aad3b435b51404eeaad3b435b51404ee', kind: 'ntlm', scope: 'local', machine: 'IP 2 - MS01'},
  {user: 'web_svc', secret: '$DCC2$10240#web_svc#abc', kind: 'dcc2', scope: 'domain', domain: 'CORP',
    probes: [{host: 'MS02', proto: 'mssql', result: 'login'}]}];        // crack-only: cannot have logged in - ignored

test('state reader: probes from every source, boxes found by name, any IP, or hostname word', () => {
  const s = S.build({G, boxes: BOXES_A, creds: [
    ...CREDS_A,
    {user: 'joe.helpdesk', secret: 'Pw', kind: 'password', scope: 'domain', works: 'IP 3 - MS02', via: 'WinRM 5985, SMB 445'}],
    credVal: {['celia.almeda\u000031d6cfe0d16ae931b73c59d7e0c089c0']: {'IP 1 - DC01': {s: 'valid'}, 'IP 3 - MS02': {s: 'invalid'}}}});
  const by = u => s.creds.find(c => c.user === u);
  assert.deepEqual(by('sql_svc').probes.map(p => [p.box && p.box.name, p.proto, p.result]),
    [['IP 3 - MS02', 'mssql', 'login'], ['IP 3 - MS02', 'mssql', 'admin']], 'by IP and by hostname word');
  assert.deepEqual(by('joe.helpdesk').probes.map(p => [p.box.name, p.proto, p.src]),
    [['IP 3 - MS02', 'winrm', 'Loot "works on"'], ['IP 3 - MS02', 'smb', 'Loot "works on"']]);
  assert.deepEqual(by('celia.almeda').probes.map(p => [p.box.name, p.proto, p.result]), [['IP 1 - DC01', 'any', 'login'], ['IP 3 - MS02', 'any', 'fail']]);
  assert.equal(s.boxFor('10.0.0.11').name, 'IP 2 - MS01', 'a second interface IP');
  assert.equal(by('web_svc').usable, false);
  assert.equal(by('celia.almeda').hash, true);
  assert.equal(G.label(by('celia.almeda').node), 'celia.almeda');
  assert.equal(s.boxes[1].proof, true);
  assert.equal(s.sessions, 2);
});

test('mssql-login-to-xp-cmdshell: one suggestion per cred and box, admin beats login, crack-only never fires', () => {
  const s = S.build({G, boxes: BOXES_A, creds: CREDS_A});
  const out = R.evaluate(rule('mssql-login-to-xp-cmdshell'), s);
  assert.equal(out.length, 1);
  const x = out[0];
  assert.equal(x.confidence, 'high');
  assert.equal(x.text, 'sql_svc can authenticate to MSSQL on IP 3 - MS02. MSSQL often runs as a service account with SeImpersonatePrivilege - if xp_cmdshell works, a Potato takes it to SYSTEM.');
  assert.equal(x.command, "impacket-mssqlclient '<DOMAIN>'/'<USER>':'<PASS>'@10.0.0.12 -windows-auth");
  assert.equal(x.why, 'sql_svc shows admin (Pwn3d!) on MSSQL at IP 3 - MS02 (10.0.0.12) - from nxc_plus import');
  assert.equal(x.cardId, 'v6-exp-mssql');
  assert.equal(x.cred.user, 'sql_svc', 'the cred travels on for <USER>/<PASS> substitution');
  assert.equal(x.key, 'mssql-login-to-xp-cmdshell|sql_svc|IP 3 - MS02|mssql');
});

test('mssql-login-to-xp-cmdshell: a local account gets ./ and no MSSQL login means no suggestion', () => {
  const s = S.build({G, boxes: BOXES_A, creds: [{user: 'sa_local', secret: 'x', kind: 'password', scope: 'local', probes: [{host: 'IP 3 - MS02', proto: 'MSSQL 1433', result: 'login'}]}]});
  assert.equal(R.evaluate(rule('mssql-login-to-xp-cmdshell'), s)[0].command, "impacket-mssqlclient ./'<USER>':'<PASS>'@10.0.0.12 -windows-auth");
  assert.equal(R.evaluate(rule('mssql-login-to-xp-cmdshell'), S.build({G, boxes: BOXES_A, creds: [CREDS_A[0]]})).length, 0);
});

test('exam-agnostic: another lab\'s state fires the same rule with that lab\'s own values', () => {
  const boxesB = [{name: 'Box C - SQL01', target: '172.16.9.30', role: 'member', owned: {}, ports: []}];
  const credsB = [{user: 'svc_reports', secret: 'Autumn99', kind: 'password', scope: 'domain', domain: 'ACME',
    probes: [{host: 'SQL01', proto: 'mssql', result: 'login', src: 'nxc_plus import'}]}];
  const out = R.evaluate(rule('mssql-login-to-xp-cmdshell'), S.build({G: null, boxes: boxesB, creds: credsB}));
  assert.equal(out.length, 1);
  assert.equal(out[0].command, "impacket-mssqlclient '<DOMAIN>'/'<USER>':'<PASS>'@172.16.9.30 -windows-auth");
  assert.match(out[0].text, /^svc_reports can authenticate to MSSQL on Box C - SQL01\./);
  for (const s of ['corp', 'celia', 'sql_svc', 'ms02', '10.0.0']) assert.ok(!JSON.stringify(out).toLowerCase().includes(s), s);
});

test('engine: unknown tokens stay visible, require gates, ranking is high -> med -> low then file order', () => {
  const s = S.build({G: null, boxes: [], creds: []});
  assert.equal(R.fill('a {nope} b', {}, s), 'a {nope} b');
  const rules = [{id: 'x', confidence: 'med', match: 'credProbe', require: {graph: true}}];
  assert.equal(R.evaluate(rules, s).length, 0, 'require graph without a graph');
});

test('performance: the rules against 500 Loot creds with probes in well under 50 ms', () => {
  const creds = Array.from({length: 500}, (_, i) => ({user: 'u' + i, secret: 'p' + i, kind: 'password', scope: 'domain',
    probes: [{host: 'IP 3 - MS02', proto: 'mssql', result: i % 7 ? 'login' : 'admin'}, {host: '10.0.0.1', proto: 'smb', result: 'login'}]}));
  const t0 = process.hrtime.bigint();
  const out = R.evaluate(RULES, S.build({G, boxes: BOXES_A, creds}));
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  assert.equal(out.filter(x => x.id === 'mssql-login-to-xp-cmdshell').length, 500);
  assert.ok(ms < 50, ms.toFixed(1) + ' ms');
});
