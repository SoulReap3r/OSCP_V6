/* Atlas Paths - the "⚡ Next Moves" section at the foot of the Paths page.

   ui.js calls AtlasPaths.nextUi.section(ctx) on every render, where
     ctx = {G, owned, rerender(), showPath(node, path, title)}
   and the host (app.js) supplies the rest: lootFull(), workspaces(),
   credVal(), subRule(text, cred), hidden() / setHidden(v), copy(),
   jumpToCard(), notify().

   Suggestions come from paths/rules.json through state-adapter.js and
   rules.js. HIGH is open, MEDIUM folded, LOW (name-pattern guesses) behind
   "Show heuristic suggestions"; 3 per tier until "Show all". Hide holds
   until a new import or a new Loot cred (the fingerprint changes). */
(function (root) {
  'use strict';
  const A = root.AtlasPaths;
  const PER_TIER = 3;
  const ui = {open: true, med: false, low: false, all: {}, showHidden: false};
  const host = () => root.AtlasPathsHost;

  function h(tag, attrs, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === undefined || v === null || v === false) continue;
      if (k === 'class') n.className = v;
      else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
      else if (k === 'text') n.textContent = v;
      else n.setAttribute(k, v === true ? '' : v);
    }
    for (const c of kids.flat()) if (c !== null && c !== undefined && c !== false) n.append(c.nodeType ? c : document.createTextNode(String(c)));
    return n;
  }

  /* a new import or a new Loot cred changes this, which brings hidden suggestions back */
  function fingerprint(G, creds) {
    const keys = creds.map(c => (c.user || '') + '\u0000' + (c.secret || '')).sort().join('\u0001');
    let x = 0;
    for (let i = 0; i < keys.length; i++) x = (x * 31 + keys.charCodeAt(i)) | 0;
    return `${G ? G.importedAt : 0}:${creds.length}:${x}`;
  }

  function suggestions(ctx) {
    const hs = host();
    const rules = A.rulesData || [];
    const creds = hs.lootFull();
    const state = A.nextState.build({G: ctx.G, owned: ctx.owned ? ctx.owned.set : null, creds, boxes: hs.workspaces(), credVal: hs.credVal()});
    const out = A.nextRules.evaluate(rules, state).map(s => Object.assign(s, {
      // pass 2: Atlas's own substitution with the rule's cred (no cred: the active one), never the spray-list rewrite
      final: s.command ? hs.subRule(s.command, s.cred || undefined) : ''}));
    return {out, state, fp: fingerprint(ctx.G, creds), creds};
  }

  /* The first HIGH suggestion not hidden, for the loose-ends strip on the card
     tabs (app.js): the same list, order and Hide as the section below. */
  function top(ctx) {
    const hs = host();
    if (!A.nextRules || !A.nextState) return null;
    const {out, fp} = suggestions(ctx);
    const hid = hs.hidden() || {};
    const hidden = new Set(hid.fp === fp ? hid.keys || [] : []);
    return out.find(s => s.confidence === 'high' && !hidden.has(s.key)) || null;
  }

  function section(ctx) {
    const hs = host();
    if (!A.nextRules || !A.nextState) return null;
    const {out, state, fp} = suggestions(ctx);
    let hid = hs.hidden() || {};
    if (hid.fp !== fp) hid = {fp, keys: []};
    const hidden = new Set(hid.keys || []);
    const visible = out.filter(s => ui.showHidden || !hidden.has(s.key));
    const nHidden = out.filter(s => hidden.has(s.key)).length;
    const proofBoxes = state.boxes.filter(b => b.proof).length;
    const probes = state.creds.reduce((n, c) => n + c.probes.filter(p => p.result !== 'fail').length, 0);

    const body = [];
    body.push(h('p', {class: 'next-based', text: `Based on: ${state.creds.length} Loot cred${state.creds.length === 1 ? '' : 's'} · `
      + `${ctx.G ? '1 BloodHound import' : 'no BloodHound import'} · ${proofBoxes} box${proofBoxes === 1 ? '' : 'es'} with proof · ${probes} known login${probes === 1 ? '' : 's'}`}));
    body.push(importControls(ctx));
    if (!out.length) {
      body.push(h('p', {class: 'paths-muted next-empty', text: 'No suggestions yet - import a BloodHound zip or add a cred to Loot.'}));
    } else {
      for (const [tier, label] of [['high', 'HIGH'], ['med', 'MEDIUM'], ['low', 'LOW']]) {
        const items = visible.filter(s => s.confidence === tier);
        const total = out.filter(s => s.confidence === tier).length;
        if (!total) continue;
        if (tier === 'low' && !ui.low) {
          body.push(h('button', {type: 'button', class: 'config-btn next-show-low', onclick: () => { ui.low = true; ctx.rerender(); }},
            `Show heuristic suggestions (${total})`));
          continue;
        }
        const shown = ui.all[tier] ? items : items.slice(0, PER_TIER);
        const open = tier === 'high' ? true : tier === 'med' ? ui.med : true;
        const d = h('details', {class: `next-tier next-${tier}`, open: open || undefined},
          h('summary', {class: 'next-tier-head'}, `${label} confidence (${items.length}${items.length < total ? ` of ${total}` : ''})`,
            tier === 'low' ? ' - name-pattern guesses, verify before you trust them' : ''),
          h('ol', {class: 'next-list'}, ...shown.map(s => row(s, hidden.has(s.key), ctx, hid))),
          items.length > PER_TIER ? h('button', {type: 'button', class: 'config-btn next-all', onclick: () => { ui.all[tier] = !ui.all[tier]; ctx.rerender(); }},
            ui.all[tier] ? 'Show fewer' : `Show all (${items.length})`) : null);
        if (tier === 'med') d.addEventListener('toggle', () => { ui.med = d.open; });
        body.push(d);
      }
      if (nHidden) body.push(h('button', {type: 'button', class: 'config-btn next-hidden', onclick: () => { ui.showHidden = !ui.showHidden; ctx.rerender(); }},
        ui.showHidden ? 'Dim hidden again' : `${nHidden} hidden - show`));
    }
    const sec = h('details', {class: 'next-moves', open: ui.open || undefined},
      h('summary', {class: 'next-head'}, '⚡ Next Moves — based on Loot, Paths and Workspace'), ...body);
    sec.addEventListener('toggle', () => { ui.open = sec.open; });
    return sec;
  }

  /* nxc_plus results -> Loot probes: the text log or the --json-output file */
  /* one path for a file and a paste: parse, apply to Loot, say what happened */
  function applyImport(ctx, text, name) {
    const hs = host();
    const r = A.probeImport.parse(text, name);
    if (!r.successes.length && !r.failures.length) {
      hs.notify(`nxc_plus import: nothing to read in ${name} - no nxc [+]/[-] login lines and no nxc_plus LOGINS block`);
      return false;
    }
    const a = hs.importProbes(r.successes, r.failures);
    const parts = [`${r.successes.length} login(s)`];
    if (r.failures.length) parts.push(`${r.failures.length} refusal(s)`);
    hs.notify(`nxc_plus import (${r.format}): ${parts.join(' and ')} read from ${name} - ${a.probes} new login(s)`
      + (r.failures.length ? `, ${a.fails} new refusal(s)` : '') + ` on ${a.creds} Loot cred(s)`
      + (a.newCreds ? `, ${a.newCreds} new cred(s) added to Loot` : '')
      + (a.unmatched ? `, ${a.unmatched} refusal(s) for creds not in Loot skipped` : '')
      + (r.skipped ? `, ${r.skipped} guest line(s) skipped` : ''));
    ctx.rerender();
    return true;
  }

  const paste = {open: false, text: ''};
  function importControls(ctx) {
    const file = h('input', {type: 'file', accept: '.txt,.log,.json,text/plain,application/json', hidden: true, onchange: async e => {
      const f = e.target.files[0];
      if (f) applyImport(ctx, await f.text(), f.name);
    }});
    const box = paste.open ? (() => {
      const ta = h('textarea', {class: 'next-paste-text', rows: 7, spellcheck: 'false',
        placeholder: 'Paste nxc_plus output from the terminal - the LOGINS blocks, or raw nxc lines with [+] / [-]. The JSON from --json-output works too.',
        oninput: e => { paste.text = e.target.value; }});
      ta.value = paste.text;
      setTimeout(() => ta.focus(), 0);
      return h('div', {class: 'next-paste'}, ta,
        h('div', {class: 'next-paste-actions'},
          h('button', {type: 'button', class: 'copy-btn next-paste-read', onclick: () => {
            if (applyImport(ctx, ta.value, 'pasted text')) { paste.open = false; paste.text = ''; ctx.rerender(); }
          }}, 'Read logins'),
          h('button', {type: 'button', class: 'config-btn next-paste-cancel', onclick: () => { paste.open = false; paste.text = ''; ctx.rerender(); }}, 'Cancel')));
    })() : null;
    return h('div', {class: 'next-import'},
      h('div', {class: 'next-import-row'},
        h('button', {type: 'button', class: 'config-btn next-import-btn', title: 'Read the logins from an nxc_plus run - its text log (~/YYYY-MM-DD_HH-MM-SS.txt) or its --json-output file',
          onclick: () => file.click()}, 'Import nxc_plus results'), file,
        h('button', {type: 'button', class: 'config-btn next-paste-btn', title: 'Paste what nxc_plus or nxc printed in the terminal',
          onclick: () => { paste.open = !paste.open; ctx.rerender(); }}, paste.open ? 'Close paste' : 'Paste output'),
        h('span', {class: 'paths-muted', text: ' log, --json-output or terminal paste; each login (and refusal) lands on its Loot cred'})),
      box);
  }

  function row(s, isHidden, ctx, hid) {
    const hs = host();
    const copy = s.final ? h('button', {type: 'button', class: 'copy-btn next-copy', onclick: () => hs.copy(s.final, copy)}, 'Copy') : null;
    const why = h('details', {class: 'next-why'}, h('summary', {text: 'Why?'}),
      h('p', {}, h('code', {text: s.id}), ` - fires because: ${s.why}.`));
    const actions = h('div', {class: 'next-actions'},
      copy,
      s.cardId ? h('button', {type: 'button', class: 'rl-btn paths-card next-card', 'data-card': s.cardId, onclick: () => hs.jumpToCard(s.cardId)}, 'Open card →') : null,
      s.path && s.path.steps && s.path.steps.length ? h('button', {type: 'button', class: 'config-btn next-graph', onclick: () => ctx.showPath(s.node, s.path, s.text)}, 'Show in graph') : null,
      h('button', {type: 'button', class: 'config-btn next-hide', onclick: () => {
        const keys = new Set(hid.keys || []);
        if (keys.has(s.key)) keys.delete(s.key); else keys.add(s.key);
        hs.setHidden({fp: hid.fp, keys: [...keys]});
        ctx.rerender();
      }}, isHidden ? 'Unhide' : 'Hide'));
    return h('li', {class: 'next-row' + (isHidden ? ' next-is-hidden' : ''), 'data-rule': s.id, 'data-key': s.key},
      h('div', {class: 'next-text', text: s.text}),
      s.final ? h('code', {class: 'next-cmd', text: s.final}) : null,
      actions, why);
  }

  const api = {section, fingerprint, suggestions, top};
  (root.AtlasPaths = root.AtlasPaths || {}).nextUi = api;
})(typeof window !== 'undefined' ? window : globalThis);
