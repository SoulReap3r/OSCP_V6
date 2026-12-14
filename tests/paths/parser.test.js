// Atlas Paths parser tests - node --test tests/paths/  (make test-paths)
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const JSZip = require('../../vendor/jszip.min.js');
const P = require('../../paths/parser.js');

const FIX = path.join(__dirname, '..', 'fixtures');
const DSID = 'S-1-5-21-1111111111-2222222222-3333333333';
const load = f => P.parseZip(fs.readFileSync(path.join(FIX, f)), {name: f, now: 1});

async function unzip(f) {
  const z = await JSZip.loadAsync(fs.readFileSync(path.join(FIX, f)));
  const out = {};
  for (const n of Object.keys(z.files)) out[n] = await z.files[n].async('string');
  return out;
}
// "who -kind-> whom" by sam (users/computers) or name (groups, OUs, GPOs, domain)
function label(n) { return (n.type === 'User' || n.type === 'Computer') && n.sam ? n.sam : n.name; }
function edgeSet(g) {
  return new Set(g.edges.map(([s, d, k]) => `${label(g.nodes[s])} -${g.kinds[k]}-> ${label(g.nodes[d])}`));
}
const byLabel = (g, l) => g.nodes.find(n => label(n) === l);

test('both fixture formats parse: 13 users, 3 computers, 19 groups, 85 edges', async () => {
  for (const f of ['paths-ce.zip', 'paths-legacy.zip']) {
    const g = await load(f);
    assert.deepEqual(g.counts, {users: 13, computers: 3, groups: 19, domains: 1, edges: 85}, f);
    assert.equal(g.nodes.filter(n => n.stub).length, 0, f + ': no stub nodes on a full collection');
    assert.deepEqual(g.warnings, [], f);
  }
});

test('SharpHound CE and bloodhound-python legacy zips give the same graph', async () => {
  const ce = await load('paths-ce.zip'), lg = await load('paths-legacy.zip');
  assert.equal(ce.source.collector, 'ce');
  assert.equal(lg.source.collector, 'legacy');
  assert.deepEqual([...edgeSet(ce)].sort(), [...edgeSet(lg)].sort());
  const strip = g => g.nodes.map(({id, type, name, sam, domain, enabled, hasspn, asrep, pwnotreqd, unconstrained, isdc, admincount}) =>
    JSON.stringify({id, type, name, sam, domain, enabled, hasspn, asrep, pwnotreqd, unconstrained, isdc, admincount})).sort();
  assert.deepEqual(strip(ce), strip(lg));
});

test('the edges the hand-worked paths depend on are there', async () => {
  const e = edgeSet(await load('paths-ce.zip'));
  for (const want of [
    'celia.almeda -MemberOf-> IT SUPPORT@CORP.LOCAL',
    'IT SUPPORT@CORP.LOCAL -AdminTo-> ms01$',
    'ms01$ -HasSession-> administrator',
    'administrator -MemberOf-> DOMAIN ADMINS@CORP.LOCAL',
    'IT SUPPORT@CORP.LOCAL -ForceChangePassword-> joe.helpdesk',
    'HELPDESK@CORP.LOCAL -WriteDacl-> TIER0 ADMINS@CORP.LOCAL',
    'TIER0 ADMINS@CORP.LOCAL -MemberOf-> DOMAIN ADMINS@CORP.LOCAL',
    'celia.almeda -MemberOf-> DOMAIN USERS@CORP.LOCAL',          // PrimaryGroupSID
    'HELPDESK@CORP.LOCAL -CanRDP-> ms02$',
    'IT SUPPORT@CORP.LOCAL -CanPSRemote-> ms02$',
    'WEB ADMINS@CORP.LOCAL -ExecuteDCOM-> ms02$',
    'sql_svc -SQLAdmin-> ms02$',
    'sql_svc -AllowedToDelegate-> dc01$',
    'ms02$ -AllowedToAct-> ms01$',
    'SERVERS BASELINE@CORP.LOCAL -GpLink-> SERVERS@CORP.LOCAL',
    'SERVERS@CORP.LOCAL -Contains-> ms01$',
    'HELPDESK@CORP.LOCAL -GenericWrite-> SERVERS BASELINE@CORP.LOCAL',
    'IT SUPPORT@CORP.LOCAL -ReadLAPSPassword-> ms02$',
    'WEB ADMINS@CORP.LOCAL -ReadGMSAPassword-> gmsa_web$',
    'TIER0 ADMINS@CORP.LOCAL -Owns-> svc_adsync',
    'backup_svc -AllExtendedRights-> CORP.LOCAL',
  ]) assert.ok(e.has(want), want);
});

test('DCSync only for principals with BOTH GetChanges and GetChangesAll', async () => {
  const g = await load('paths-legacy.zip');
  const k = g.kinds.indexOf('DCSync');
  const who = g.edges.filter(x => x[2] === k).map(x => label(g.nodes[x[0]])).sort();
  assert.deepEqual(who, ['DOMAIN ADMINS@CORP.LOCAL', 'DOMAIN CONTROLLERS@CORP.LOCAL', 'ENTERPRISE ADMINS@CORP.LOCAL', 'svc_adsync']);
  assert.ok(!g.kinds.includes('GetChanges') && !g.kinds.includes('GetChangesAll'), 'the raw rights are not edges');
  // the raw rights are kept per domain (node indexes) for graph.js: Helpdesk holds only GetChanges
  const dom = g.nodes.findIndex(n => n.type === 'Domain');
  const names = r => g.repl[g.nodes[dom].id][r].map(i => label(g.nodes[i])).sort();
  assert.deepEqual(names('GetChanges'), ['DOMAIN ADMINS@CORP.LOCAL', 'DOMAIN CONTROLLERS@CORP.LOCAL', 'ENTERPRISE ADMINS@CORP.LOCAL', 'HELPDESK@CORP.LOCAL', 'svc_adsync']);
  assert.deepEqual(names('GetChangesAll'), ['DOMAIN ADMINS@CORP.LOCAL', 'DOMAIN CONTROLLERS@CORP.LOCAL', 'ENTERPRISE ADMINS@CORP.LOCAL', 'svc_adsync']);
});

test('node flags: kerberoastable, AS-REP, password-not-required, delegation, DC', async () => {
  const g = await load('paths-ce.zip');
  const sams = f => g.nodes.filter(n => n[f]).map(n => n.sam).sort();
  assert.deepEqual(sams('hasspn'), ['krbtgt', 'sql_svc', 'web_svc']);
  assert.equal(byLabel(g, 'krbtgt').enabled, false);
  assert.deepEqual(sams('asrep'), ['mary.williams']);
  assert.deepEqual(sams('pwnotreqd'), ['joe.helpdesk']);
  assert.deepEqual(sams('unconstrained'), ['dc01$', 'ms02$']);
  assert.deepEqual(sams('isdc'), ['dc01$']);
  assert.equal(byLabel(g, 'sql_svc').spns[0], 'MSSQLSvc/ms02.corp.local:1433');
});

test('a local account in a CE LocalGroup is not a domain principal', async () => {
  const g = await load('paths-ce.zip');
  assert.ok(!g.nodes.some(n => n.id.endsWith('-1101-500')), 'MS01 local Administrator (RID 500 under the computer SID) dropped');
});

test('partial collections: missing files, missing fields, junk - no crash', async () => {
  const files = await unzip('paths-ce.zip');
  // -c Default without computers.json: fewer edges, users and groups intact
  const noComp = Object.fromEntries(Object.entries(files).filter(([n]) => !n.endsWith('computers.json')));
  const g1 = P.parseFiles(noComp);
  assert.equal(g1.counts.users, 13);
  assert.equal(g1.counts.computers, 0);
  assert.ok(!g1.edges.some(x => g1.kinds[x[2]] === 'AdminTo'));
  // computers referenced from OUs / ACEs become stubs, not errors
  assert.ok(g1.nodes.some(n => n.stub && n.id === `${DSID}-1101`));
  // every object stripped to its id: still parses
  const bare = {};
  for (const [n, t] of Object.entries(files)) {
    const d = JSON.parse(t.replace(/^\uFEFF/, ''));
    bare[n] = {meta: d.meta, data: d.data.map(o => ({ObjectIdentifier: o.ObjectIdentifier}))};
  }
  const g2 = P.parseFiles(bare);
  assert.equal(g2.counts.users, 13);
  assert.equal(g2.edges.length, 0);
  // junk next to real files
  const g3 = P.parseFiles({...noComp, 'notes_users.json': '{not json', 'readme.txt': 'hi', 'x_users.json': '{}'});
  assert.equal(g3.counts.users, 13);
  assert.ok(g3.warnings.some(w => w.startsWith('notes_users.json: not JSON')));
  // nothing at all
  const g4 = P.parseFiles({});
  assert.equal(g4.edges.length, 0);
  assert.ok(g4.warnings[0].startsWith('no BloodHound JSON files'));
  // a zip with no JSON inside
  const empty = await new JSZip().file('a.txt', 'x').generateAsync({type: 'nodebuffer'});
  assert.equal((await P.parseZip(empty)).counts.users, 0);
});

test('older shapes: v4 bare-array LocalAdmins, MemberId keys, User-Force-Change-Password', () => {
  const g = P.parseFiles({
    'computers.json': {meta: {type: 'computers', version: 4}, data: [{ObjectIdentifier: 'S-1-5-21-9-1000', Properties: {name: 'WS01.LAB.LOCAL'},
      LocalAdmins: [{MemberId: 'S-1-5-21-9-1100', MemberType: 'User'}], Sessions: [{UserId: 'S-1-5-21-9-1101', ComputerId: 'S-1-5-21-9-1000'}]}]},
    'users.json': {meta: {type: 'users', version: 4}, data: [{ObjectIdentifier: 'S-1-5-21-9-1100', Properties: {name: 'BOB@LAB.LOCAL'},
      Aces: [{PrincipalSID: 'S-1-5-21-9-1101', PrincipalType: 'User', RightName: 'User-Force-Change-Password'}]}]},
  });
  const e = edgeSet(g);
  assert.ok(e.has('bob -AdminTo-> ws01$'), [...e].join(' | '));
  assert.ok(e.has('ws01$ -HasSession-> S-1-5-21-9-1101'));
  assert.ok(e.has('S-1-5-21-9-1101 -ForceChangePassword-> bob'));
  assert.equal(g.source.collector, 'legacy');
});

test('trusts raise a scope warning, nothing else', () => {
  const g = P.parseFiles({'domains.json': {meta: {type: 'domains', version: 5},
    data: [{ObjectIdentifier: 'S-1-5-21-9', Properties: {name: 'LAB.LOCAL'}, Trusts: [{TargetDomainSid: 'S-1-5-21-8'}]}]}});
  assert.match(g.warnings.join(), /1 domain trust\(s\) collected - cross-domain and cross-forest paths are out of scope/);
});

test('23 edge kinds, Contains included, no duplicate edges', async () => {
  assert.equal(P.EDGE_KINDS.length, 23);
  assert.ok(P.EDGE_KINDS.includes('Contains'));
  const g = await load('paths-ce.zip');
  assert.equal(new Set(g.edges.map(e => e.join(':'))).size, g.edges.length);
});

test('performance: 500 users / 50 computers / ~10k edges parse in well under 1s', () => {
  const D = 'S-1-5-21-7-', users = [], groups = [], computers = [];
  for (let i = 0; i < 500; i++) users.push({ObjectIdentifier: D + (2000 + i), PrimaryGroupSID: D + '513',
    Properties: {name: `U${i}@BIG.LOCAL`, enabled: true, hasspn: i % 50 === 0},
    Aces: Array.from({length: 12}, (_, j) => ({PrincipalSID: D + (2000 + (i * 7 + j) % 500), PrincipalType: 'User', RightName: ['GenericAll', 'GenericWrite', 'WriteDacl', 'Owns'][j % 4]}))});
  for (let i = 0; i < 60; i++) groups.push({ObjectIdentifier: D + (1000 + i), Properties: {name: `G${i}@BIG.LOCAL`},
    Members: Array.from({length: 40}, (_, j) => ({ObjectIdentifier: D + (2000 + (i * 13 + j) % 500), ObjectType: 'User'}))});
  for (let i = 0; i < 50; i++) computers.push({ObjectIdentifier: D + (5000 + i), Properties: {name: `C${i}.BIG.LOCAL`},
    LocalGroups: [{ObjectIdentifier: `${D}${5000 + i}-544`, Results: Array.from({length: 10}, (_, j) => ({ObjectIdentifier: D + (1000 + (i + j) % 60), ObjectType: 'Group'}))}],
    Sessions: {Results: Array.from({length: 8}, (_, j) => ({UserSID: D + (2000 + (i * 3 + j) % 500)}))}});
  const t0 = process.hrtime.bigint();
  const g = P.parseFiles({'u_users.json': {meta: {type: 'users', version: 6}, data: users},
    'g_groups.json': {meta: {type: 'groups', version: 6}, data: groups},
    'c_computers.json': {meta: {type: 'computers', version: 6}, data: computers}});
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  assert.ok(g.edges.length > 9000, String(g.edges.length));
  assert.ok(ms < 500, `${ms.toFixed(0)} ms for ${g.edges.length} edges`);
});

// ── merge: a second zip of the same domain adds to the first ────────────────
async function variant(f, edit) {
  const files = await unzip(f);
  for (const n of Object.keys(files)) {
    const d = JSON.parse(files[n].replace(/^\uFEFF/, ''));
    edit(d.meta.type, d);
    files[n] = d;
  }
  return P.parseFiles(files);
}
test('merge: same domain - edges are the union, a later collection adds its sessions', async () => {
  const lowpriv = await variant('paths-ce.zip', (t, d) => { if (t === 'computers') for (const c of d.data) { c.Sessions = {Collected: true, Results: []}; c.LocalGroups = []; } });
  const full = await load('paths-ce.zip');
  const m = P.mergeGraphs(lowpriv, full);
  assert.equal(m.mode, 'merged');
  assert.deepEqual([...edgeSet(m.graph)].sort(), [...edgeSet(full)].sort());
  assert.deepEqual(m.added, {users: 0, computers: 0, edges: full.edges.length - lowpriv.edges.length});
  assert.ok(m.added.edges > 0 && edgeSet(m.graph).has('ms01$ -HasSession-> administrator'));
  // the other way round loses nothing either: the first zip's sessions stay
  const back = P.mergeGraphs(full, lowpriv);
  assert.deepEqual([...edgeSet(back.graph)].sort(), [...edgeSet(full)].sort());
  assert.equal(back.added.edges, 0);
  assert.deepEqual(m.graph.source.merged, ['paths-ce.zip'], 'the merged-from list names each zip');
  assert.deepEqual(back.graph.source.merged, ['paths-ce.zip']);
});

test('merge: newer properties win, a stub never overwrites, collect results are kept', async () => {
  const full = await load('paths-ce.zip');
  const newer = await variant('paths-ce.zip', (t, d) => {
    if (t === 'users') for (const u of d.data) if (u.Properties.samaccountname === 'web_svc') u.Properties.description = 'rotated 2026-12-14';
    if (t === 'computers') d.data = [];                      // users-only second collection: computers become stubs
  });
  const m = P.mergeGraphs(full, newer);
  const n = m.graph.nodes.find(x => x.sam === 'web_svc');
  assert.equal(n.description, 'rotated 2026-12-14');
  const ms01 = m.graph.nodes.find(x => x.sam === 'ms01$');
  assert.ok(!ms01.stub && ms01.os, 'MS01 keeps its description from the first zip');
  assert.equal(ms01.collect.sessions, 'ok');
  assert.equal(m.graph.counts.computers, 3);
});

test('merge: another domain replaces instead of mixing', async () => {
  const full = await load('paths-ce.zip');
  const other = P.parseFiles({'d_domains.json': {meta: {type: 'domains', version: 5}, data: [{ObjectIdentifier: 'S-1-5-21-9', Properties: {name: 'OTHER.LOCAL'}}]},
    'u_users.json': {meta: {type: 'users', version: 5}, data: [{ObjectIdentifier: 'S-1-5-21-9-1100', Properties: {name: 'X@OTHER.LOCAL'}}]}});
  const m = P.mergeGraphs(full, other);
  assert.equal(m.mode, 'replaced');
  assert.equal(m.reason, 'domain changed');
  assert.equal(m.graph, other);
  assert.equal(P.mergeGraphs(null, full).mode, 'replaced');
});
