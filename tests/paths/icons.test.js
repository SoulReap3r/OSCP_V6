// Atlas Paths icons - node --test tests/paths/*.test.js
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const I = require('../../paths/icons.js');

test('every icon type renders a self-contained SVG - no network, no font', () => {
  assert.deepEqual(I.TYPES, ['user', 'group', 'computer', 'dc', 'domain', 'ou', 'gpo', 'container']);
  for (const type of I.TYPES) for (const st of [{}, {owned: 1}, {crown: 1}, {key: 1}, {control: 1}, {asrep: 1}, {membership: 1}, {disabled: 1}, {owned: 1, crown: 1, key: 1, disabled: 1}]) {
    const s = I.svg(Object.assign({type, color: '#333333'}, st));
    assert.match(s, /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg" viewBox="0 0 64 64"/);
    assert.ok(s.endsWith('</svg>'));
    assert.ok(!/href|url\(|@import|<text|font/i.test(s), type + ': no links, fonts or text');
  }
});

test('the full set is small and one image serves every node of a kind', () => {
  let bytes = 0;
  for (const type of I.TYPES) bytes += I.svg({type, color: '#333', owned: 1, crown: 1, key: 1, disabled: 1}).length;
  assert.ok(bytes < 15000, bytes + ' bytes');
  const a = I.uri({type: 'user', color: '#333', owned: true}), b = I.uri({type: 'user', color: '#333', owned: true});
  assert.equal(a, b);
  assert.ok(a.startsWith('data:image/svg+xml;utf8,'));
  assert.notEqual(I.uri({type: 'user', color: '#333'}), a, 'state changes the image');
  assert.notEqual(I.uri({type: 'user', color: '#333', control: true}), I.uri({type: 'user', color: '#333', asrep: true}));
});

test('typeOf: a DC gets its own icon, unknown types fall back to the box', () => {
  assert.equal(I.typeOf({type: 'Computer', isdc: true}), 'dc');
  assert.equal(I.typeOf({type: 'Computer'}), 'computer');
  assert.equal(I.typeOf({type: 'OU'}), 'ou');
  assert.equal(I.typeOf({type: 'Other'}), 'container');
});
