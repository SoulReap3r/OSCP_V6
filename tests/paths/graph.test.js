// Atlas Paths graph tests - node --test tests/paths/*.test.js  (make test-paths)
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const P = require('../../paths/parser.js');
const Gr = require('../../paths/graph.js');

const FIX = path.join(__dirname, '..', 'fixtures');
let G;
test.before(async () => {
  G = Gr.build(await P.parseZip(fs.readFileSync(path.join(FIX, 'paths-ce.zip')), {now: 1}));
});
const I = q => { const i = G.find(q); assert.ok(i >= 0, 'not found: ' + q); return i; };
const names = set => [...set].map(G.label).sort();
const CELIA = [{user: 'celia.almeda', scope: 'domain', secret: 'x'}];

test('find: by sam, DOMAIN\\user, user@domain, SID; wrong domain misses', () => {
  const c = I('celia.almeda');
  assert.equal(G.find('CORP\\celia.almeda'), c);
  assert.equal(G.find('celia.almeda@corp.local'), c);
  assert.equal(G.find(G.nodes[c].id), c);
  assert.equal(G.find('OTHER\\celia.almeda'), -1);
  assert.equal(G.find('nobody'), -1);
});

test('nested membership resolves transitively (A in B, B in C -> A in C)', () => {
  assert.deepEqual(names(G.groupsOf(I('ops.lead'))),
    ['ACCOUNT OPERATORS@CORP.LOCAL', 'DOMAIN USERS@CORP.LOCAL', 'OPS LEADS@CORP.LOCAL', 'OPS TEAM@CORP.LOCAL',
      'PRINT OPERATORS@CORP.LOCAL', 'SERVER OPERATORS@CORP.LOCAL']);
  assert.ok(G.groupsOf(I('tom.admin')).has(I('DOMAIN ADMINS@CORP.LOCAL')), 'tom.admin -> TIER0 ADMINS -> DOMAIN ADMINS');
  assert.ok(G.groupsOf(I('tom.admin')).has(I('ADMINISTRATORS@CORP.LOCAL')), '... -> DOMAIN ADMINS -> ADMINISTRATORS');
  const da = [...G.membersOf(I('DOMAIN ADMINS@CORP.LOCAL'))].filter(i => G.nodes[i].type === 'User');
  assert.deepEqual(names(da), ['administrator', 'tom.admin']);
});

test('every protected group is high value, and so is everyone nested in it', () => {
  const hvg = names(G.hvGroups());
  for (const g of ['DOMAIN ADMINS', 'ENTERPRISE ADMINS', 'SCHEMA ADMINS', 'ADMINISTRATORS', 'ACCOUNT OPERATORS',
    'SERVER OPERATORS', 'BACKUP OPERATORS', 'PRINT OPERATORS', 'DOMAIN CONTROLLERS']) assert.ok(hvg.includes(g + '@CORP.LOCAL'), g);
  for (const u of ['administrator', 'tom.admin', 'backup_svc', 'ops.lead', 'dc01$']) assert.ok(G.isHighValue(I(u)), u);
  for (const u of ['celia.almeda', 'web_svc', 'joe.helpdesk', 'ms01$']) assert.ok(!G.isHighValue(I(u)), u);
  assert.ok(G.isHighValue(I('OPS TEAM@CORP.LOCAL')), 'a group nested in Account Operators is high value');
});

test('owned: domain and machine Loot creds only - a LOCAL Administrator owns nothing', () => {
  assert.deepEqual(names(G.owned({creds: CELIA}).set), ['celia.almeda']);
  const local = G.owned({creds: [{user: 'Administrator', scope: 'local', secret: 'x', machine: 'MS01'}]});
  assert.equal(local.set.size, 0, 'MS01\\Administrator is not CORP\\Administrator (a Domain Admin)');
  assert.equal(G.owned({creds: [{user: '.\\Administrator', scope: 'local'}]}).set.size, 0);
  assert.deepEqual(names(G.owned({creds: [{user: 'CORP\\Administrator', scope: 'domain'}]}).set), ['administrator']);
  assert.deepEqual(names(G.owned({creds: [{user: 'MS02$', scope: 'machine'}]}).set), ['ms02$']);
  assert.deepEqual(names(G.owned({creds: [{user: 'ms02', scope: 'machine'}]}).set), ['ms02$']);
  assert.equal(G.owned({creds: [{user: 'celia.almeda', scope: 'domain', domain: 'other.local'}]}).set.size, 0);
  assert.deepEqual(names(G.owned({creds: [{user: 'celia.almeda@corp.local', scope: 'domain'}]}).set), ['celia.almeda']);
});

test('owned: a crack-only hash (DCC2, NetNTLMv2, roast) owns nothing until cracked', () => {
  for (const kind of ['dcc2', 'net-ntlmv2', 'kerberoast', 'as-rep'])
    assert.equal(G.owned({creds: [{user: 'Administrator', scope: 'domain', domain: 'CORP', kind}]}).set.size, 0, kind);
  for (const kind of ['password', 'ntlm', 'ticket', undefined])
    assert.deepEqual(names(G.owned({creds: [{user: 'Administrator', scope: 'domain', domain: 'CORP', kind}]}).set), ['administrator'], String(kind));
});

test('accountOf: the domain account a Loot cred is for - kind ignored, local creds none', () => {
  assert.equal(G.label(G.accountOf({user: 'CORP\\web_svc', scope: 'domain', kind: 'dcc2'})), 'web_svc', 'a DCC2 row still names its account');
  assert.equal(G.label(G.accountOf({user: 'MS01', scope: 'machine'})), 'ms01$');
  assert.equal(G.accountOf({user: 'Administrator', scope: 'local'}), -1);
  assert.equal(G.accountOf({user: 'nobody', scope: 'domain'}), -1);
});

test('computerFor / owned boxes: a workspace with its proof captured owns its computer', () => {
  assert.equal(G.label(G.computerFor('IP 2 - MS01')), 'ms01$');
  assert.equal(G.label(G.computerFor('ms02')), 'ms02$');
  assert.equal(G.computerFor('Practice lab'), -1);
  const o = G.owned({creds: CELIA, boxes: [{name: 'IP 2 - MS01', root: true}, {name: 'IP 3 - MS02', root: false}]});
  assert.deepEqual(names(o.set), ['celia.almeda', 'ms01$'], 'MS02 only has local.txt (root false) - not owned');
  assert.equal(o.why.get(I('ms01$')), 'box');
  assert.equal(G.describe(G.shortest([I('ms01$')], G.daGroups())), 'ms01$ -HasSession-> administrator -MemberOf-> DOMAIN ADMINS@CORP.LOCAL');
});

test('owned: manual marks add, and false un-owns what a cred would own', () => {
  const web = G.nodes[I('web_svc')].id, celia = G.nodes[I('celia.almeda')].id;
  const o = G.owned({creds: CELIA, manual: {[web]: true, [celia]: false}});
  assert.deepEqual(names(o.set), ['web_svc']);
  assert.equal(o.why.get(I('web_svc')), 'manual');
});

test('shortest Owned -> Domain Admins matches the hand-worked path', () => {
  const p = G.shortest(G.owned({creds: CELIA}).set, new Set(G.daGroups()));
  assert.equal(G.describe(p),
    'celia.almeda -MemberOf-> IT SUPPORT@CORP.LOCAL -AdminTo-> ms01$ -HasSession-> administrator -MemberOf-> DOMAIN ADMINS@CORP.LOCAL');
  assert.equal(p.cost, 4);
});

test('takeover targets: DA, EA, the domain, the DC', () => {
  assert.deepEqual(names(G.takeover()), ['CORP.LOCAL', 'DOMAIN ADMINS@CORP.LOCAL', 'ENTERPRISE ADMINS@CORP.LOCAL', 'dc01$']);
  const p = G.shortest([I('sql_svc')], G.takeover());
  assert.equal(G.describe(p), 'sql_svc -AllowedToDelegate-> dc01$', 'constrained delegation to the DC is a takeover');
});

test('Who can DCSync: both rights, split rights, GenericAll / AllExtendedRights on the domain', () => {
  const dom = I('CORP.LOCAL');
  const direct = names(G.in(dom).filter(([, k]) => G.kinds[k] === 'DCSync').map(([s]) => s));
  assert.deepEqual(direct, ['DOMAIN ADMINS@CORP.LOCAL', 'DOMAIN CONTROLLERS@CORP.LOCAL', 'ENTERPRISE ADMINS@CORP.LOCAL',
    'IT OPS ADMINS@CORP.LOCAL', 'backup_svc', 'svc_adsync']);
  assert.ok(!direct.includes('HELPDESK@CORP.LOCAL'), 'GetChanges alone is not DCSync');
  const viaGroup = G.shortest([I('legacy_user')], [dom], {kinds: ['DCSync'], free: ['MemberOf']});
  assert.equal(G.describe(viaGroup), 'legacy_user -MemberOf-> IT OPS ADMINS@CORP.LOCAL -DCSync-> CORP.LOCAL');
});

test('split replication rights through two groups add up to DCSync', () => {
  const D = 'S-1-5-21-5-';
  const g = Gr.build(P.parseFiles({
    'u_users.json': {meta: {type: 'users', version: 6}, data: [{ObjectIdentifier: D + '1100', Properties: {name: 'EVE@LAB.LOCAL', enabled: true}}]},
    'g_groups.json': {meta: {type: 'groups', version: 6}, data: [
      {ObjectIdentifier: D + '1200', Properties: {name: 'REPL A@LAB.LOCAL'}, Members: [{ObjectIdentifier: D + '1100', ObjectType: 'User'}]},
      {ObjectIdentifier: D + '1201', Properties: {name: 'REPL B@LAB.LOCAL'}, Members: [{ObjectIdentifier: D + '1100', ObjectType: 'User'}]}]},
    'd_domains.json': {meta: {type: 'domains', version: 6}, data: [{ObjectIdentifier: 'S-1-5-21-5', Properties: {name: 'LAB.LOCAL'}, Aces: [
      {PrincipalSID: D + '1200', PrincipalType: 'Group', RightName: 'GetChanges'},
      {PrincipalSID: D + '1201', PrincipalType: 'Group', RightName: 'GetChangesAll'}]}]}}));
  assert.equal(g.describe(g.shortest([g.find('eve')], [g.find('LAB.LOCAL')])), 'eve -DCSync-> LAB.LOCAL');
  assert.match(g.notes.join(), /eve: DCSync through two groups/);
});

test('DCs are implicit Enterprise Domain Controllers members', () => {
  const D = 'S-1-5-21-6-';
  const g = Gr.build(P.parseFiles({
    'c_computers.json': {meta: {type: 'computers', version: 5}, data: [{ObjectIdentifier: D + '1000', PrimaryGroupSID: D + '516', Properties: {name: 'DC.LAB.LOCAL'}}]},
    'g_groups.json': {meta: {type: 'groups', version: 5}, data: [{ObjectIdentifier: D + '516', Properties: {name: 'DOMAIN CONTROLLERS@LAB.LOCAL'}},
      {ObjectIdentifier: 'LAB.LOCAL-S-1-5-9', Properties: {name: 'ENTERPRISE DOMAIN CONTROLLERS@LAB.LOCAL'}}]}}));
  assert.ok(g.nodes[g.find('dc$')].isdc);
  assert.ok(g.groupsOf(g.find('dc$')).has(g.find('LAB.LOCAL-S-1-5-9')));
});

test('ACL hops with MemberOf free: celia reaches DA in 2 ACL hops', () => {
  const acl = {kinds: Gr.ACL_KINDS, free: ['MemberOf']};
  const p = G.shortest([I('celia.almeda')], G.daGroups(), acl);
  assert.equal(G.describe(p),
    'celia.almeda -MemberOf-> IT SUPPORT@CORP.LOCAL -ForceChangePassword-> joe.helpdesk -MemberOf-> HELPDESK@CORP.LOCAL -WriteDacl-> TIER0 ADMINS@CORP.LOCAL -MemberOf-> DOMAIN ADMINS@CORP.LOCAL');
  assert.equal(p.cost, 2);
  assert.equal(G.shortest([I('celia.almeda')], G.daGroups(), {...acl, maxCost: 1}), null);
});

test('the domain object ends a path and is never a hop', () => {
  // ops.lead is only "reachable" as domain -Contains-> USERS -Contains-> ops.lead, i.e. after takeover
  assert.equal(G.shortest([I('legacy_user')], [I('ops.lead')]), null);
  assert.match(G.describe(G.shortest([I('legacy_user')], [I('CORP.LOCAL')])), /^legacy_user -MemberOf-> IT OPS ADMINS@CORP\.LOCAL -(GenericAll|DCSync)-> CORP\.LOCAL$/);
  assert.equal(G.reach([I('ops.lead')]).dist[I('legacy_user')], Infinity);
});

test('a disabled account is never stepped onto', () => {
  const D = 'S-1-5-21-7-';
  const g = Gr.build(P.parseFiles({
    'u_users.json': {meta: {type: 'users', version: 6}, data: [
      {ObjectIdentifier: D + '1100', Properties: {name: 'A@LAB.LOCAL', enabled: true}, Aces: []},
      {ObjectIdentifier: D + '1101', Properties: {name: 'OLD@LAB.LOCAL', enabled: false}, Aces: [{PrincipalSID: D + '1100', PrincipalType: 'User', RightName: 'ForceChangePassword'}]}]},
    'g_groups.json': {meta: {type: 'groups', version: 6}, data: [{ObjectIdentifier: D + '512', Properties: {name: 'DOMAIN ADMINS@LAB.LOCAL'},
      Members: [{ObjectIdentifier: D + '1101', ObjectType: 'User'}]}]}}));
  assert.equal(g.shortest([g.find('a')], g.daGroups()), null);
});

test('reach: one reverse pass gives every node its way to the target', () => {
  const r = G.reach(G.daGroups());
  assert.equal(G.describe(G.pathFrom(r, I('web_svc'))),
    'web_svc -MemberOf-> WEB ADMINS@CORP.LOCAL -AdminTo-> ms01$ -HasSession-> administrator -MemberOf-> DOMAIN ADMINS@CORP.LOCAL');
  assert.equal(r.dist[I('celia.almeda')], 4);
  assert.equal(G.pathFrom(r, I('mary.williams')), null, 'mary has no way to DA');
  const acl = G.reach(G.daGroups(), {kinds: Gr.ACL_KINDS, free: ['MemberOf']});
  assert.equal(acl.dist[I('celia.almeda')], 2);
});

test('performance: 500 users / 50 computers / ~10k edges - reach + 500 shortest under 1s', () => {
  const D = 'S-1-5-21-8-', users = [], groups = [], computers = [];
  for (let i = 0; i < 500; i++) users.push({ObjectIdentifier: D + (2000 + i), PrimaryGroupSID: D + '513', Properties: {name: `U${i}@BIG.LOCAL`, enabled: true},
    Aces: Array.from({length: 12}, (_, j) => ({PrincipalSID: D + (2000 + (i * 7 + j * 31) % 500), PrincipalType: 'User', RightName: ['GenericAll', 'GenericWrite', 'WriteDacl', 'Owns'][j % 4]}))});
  for (let i = 0; i < 60; i++) groups.push({ObjectIdentifier: D + (1000 + i), Properties: {name: `G${i}@BIG.LOCAL`},
    Members: Array.from({length: 40}, (_, j) => ({ObjectIdentifier: D + (2000 + (i * 13 + j) % 500), ObjectType: 'User'}))});
  groups.push({ObjectIdentifier: D + '512', Properties: {name: 'DOMAIN ADMINS@BIG.LOCAL'}, Members: [{ObjectIdentifier: D + '2499', ObjectType: 'User'}]});
  for (let i = 0; i < 50; i++) computers.push({ObjectIdentifier: D + (5000 + i), Properties: {name: `C${i}.BIG.LOCAL`},
    LocalGroups: [{ObjectIdentifier: `${D}${5000 + i}-544`, Results: Array.from({length: 10}, (_, j) => ({ObjectIdentifier: D + (1000 + (i + j) % 60), ObjectType: 'Group'}))}],
    Sessions: {Results: Array.from({length: 8}, (_, j) => ({UserSID: D + (2000 + (i * 3 + j) % 500)}))}});
  const parsed = P.parseFiles({'u_users.json': {meta: {type: 'users', version: 6}, data: users},
    'g_groups.json': {meta: {type: 'groups', version: 6}, data: groups},
    'c_computers.json': {meta: {type: 'computers', version: 6}, data: computers}});
  const t0 = process.hrtime.bigint();
  const g = Gr.build(parsed);
  const r = g.reach(g.daGroups());
  let found = 0;
  for (let i = 0; i < 500; i++) if (g.shortest([g.find(`u${i}`)], g.daGroups())) found++;
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  assert.ok(parsed.edges.length > 9000, String(parsed.edges.length));
  assert.ok(found > 400 && r.dist.filter(d => d < Infinity).length > 400);
  assert.ok(ms < 1000, `${ms.toFixed(0)} ms`);
});
