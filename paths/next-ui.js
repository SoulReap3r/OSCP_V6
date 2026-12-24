/* Atlas Paths - evidence-led next action above the Paths graph.

   ui.js calls AtlasPaths.nextUi.section(ctx) on every render, where
     ctx = {G, owned, rerender(), showPath(node, path, title)}
   and the host (app.js) supplies the rest: lootFull(), workspaces(),
   credVal(), subRule(text, cred), hidden() / setHidden(v), copy(),
   jumpToCard(), notify().

   Suggestions come from paths/rules.json through state-adapter.js and
   rules.js. One verified action is shown first; the full ranked list is
   folded. LOW (name-pattern guesses) stays behind a separate button. Hide holds
   until a new import or a new Loot cred (the fingerprint changes). */
(function (root) {
  'use strict';
  const A = root.AtlasPaths;
  const PER_TIER = 3;
  const ui = {open: false, leads: false, med: false, low: false, all: {}, showHidden: false, addresses: {}};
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
      final: s.command ? hs.subRule(s.command, s.cred || undefined) : '',
      addressCommands: s.addressCommands.map(c => ({ip: c.ip, final: hs.subRule(c.command, s.cred || undefined)}))}));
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
    const withLogin = state.creds.filter(c => c.probes.some(p => p.result === 'login' || p.result === 'admin')).length;
    const refusedOnly = state.creds.filter(c => c.probes.length && c.probes.every(p => p.result === 'fail')).length;
    const noResult = state.creds.filter(c => !c.probes.length).length;
    const relationships = ctx.G?.counts?.edges;
    const matchedUsers = new Set(state.creds.filter(c => c.usable && c.scope === 'domain' && c.node >= 0
      && ctx.G?.nodes[c.node]?.type === 'User').map(c => c.node));

    const body = [];
    body.push(h('div', {class: 'next-based', 'aria-label': 'Evidence used for suggestions'},
      h('span', {text: `${state.creds.length} Loot credential${state.creds.length === 1 ? '' : 's'}`}),
      ctx.G ? h('span', {text: `${matchedUsers.size} saved domain user${matchedUsers.size === 1 ? '' : 's'} matched to graph`}) : null,
      h('span', {text: ctx.G ? 'BloodHound imported' : 'BloodHound not imported'}),
      Number.isInteger(relationships) ? h('span', {text: relationships + ' imported relationship' + (relationships === 1 ? '' : 's')}) : null,
      ctx.G ? h('span', {text: state.sessions + ' session link' + (state.sessions === 1 ? '' : 's') + ' in import'}) : null,
      h('span', {text: `${proofBoxes} host${proofBoxes === 1 ? '' : 's'} with proof`}),
      h('span', {text: `${withLogin} credential${withLogin === 1 ? '' : 's'} with a recorded login`}),
      refusedOnly ? h('span', {text: `${refusedOnly} with refusals only`}) : null,
      noResult ? h('span', {text: `${noResult} with no recorded result`}) : null));
    const primary = visible.find(s => s.confidence === 'high') || visible.find(s => s.confidence === 'med');
    if (primary) body.push(h('div', {class: 'next-primary'},
      h('div', {class: 'next-primary-head'},
        h('strong', {text: 'Do next'}),
        h('span', {class: `next-primary-confidence next-${primary.confidence}`, text: `${primary.confidence === 'high' ? 'High' : 'Medium'} confidence`})),
      h('ol', {class: 'next-list'}, row(primary, hidden.has(primary.key), ctx, hid)),
      h('p', {class: 'next-loop', text: 'Run the check, then import its output or update Loot. The next action will update from that evidence.'})));
    else body.push(h('p', {class: 'paths-muted next-empty', text: out.length ? 'No confirmed or medium confidence lead is visible. Open all leads to review or restore hidden items.' : 'Add a credential to Loot or import BloodHound data to get a next action.'}));
    // Graph signals are easy to miss in the folded ranked list when a verified
    // login takes the primary slot. Keep the actionable ones in sight.
    const signalIds = new Set(['kerberoast-available', 'asrep-roastable', 'pwdnotreqd-blank-spray']);
    const signals = visible.filter(s => signalIds.has(s.id) && s.key !== primary?.key);
    if (signals.length) body.push(h('section', {class: 'next-graph-signals', 'aria-label': 'Other BloodHound leads'},
      h('strong', {text: 'Also from BloodHound'}),
      ...signals.map(s => h('details', {class: 'next-graph-signal', 'data-rule': s.id},
        h('summary', {text: s.text}),
        h('ol', {class: 'next-list'}, row(s, hidden.has(s.key), ctx, hid))))));
    body.push(importControls(ctx));
    if (out.length) {
      const leads = [];
      for (const [tier, label] of [['high', 'High'], ['med', 'Medium'], ['low', 'Low']]) {
        const items = visible.filter(s => s.confidence === tier);
        const total = out.filter(s => s.confidence === tier).length;
        if (!total) continue;
        if (tier === 'low' && !ui.low) {
          leads.push(h('button', {type: 'button', class: 'config-btn next-show-low', onclick: () => { ui.low = true; ctx.rerender(); }},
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
        leads.push(d);
      }
      if (nHidden) leads.push(h('button', {type: 'button', class: 'config-btn next-hidden', onclick: () => { ui.showHidden = !ui.showHidden; ctx.rerender(); }},
        ui.showHidden ? 'Dim hidden again' : `${nHidden} hidden - show`));
      const more = h('details', {class: 'next-all-leads', open: ui.leads || undefined},
        h('summary', {text: `All leads (${visible.length})`}), ...leads);
      more.addEventListener('toggle', () => { ui.leads = more.open; });
      body.push(more);
    }
    const sec = h('details', {class: 'next-moves', open: ui.open || undefined},
      h('summary', {class: 'next-head'}, 'Next moves', h('span', {class: 'next-head-note', text: 'Suggestions from Loot, Paths and host evidence'})), ...body);
    sec.addEventListener('toggle', () => { ui.open = sec.open; });
    return sec;
  }

  /* nxc_plus results -> Loot probes: the text log, the --json-output file or a terminal paste.
     One path for all three: parse, apply to Loot, then say what happened twice - the
     notice at the top, and a result panel under the buttons that stays until closed. */
  let last = null;       // the result panel's content, kept across re-renders
  const tierCount = ctx => {
    try {
      const {out} = suggestions(ctx);
      return {high: out.filter(s => s.confidence === 'high').length, med: out.filter(s => s.confidence === 'med').length};
    } catch (e) { return null; }
  };
  /* "web_svc: MS02 mssql, smb · DC01 ldap ★" - grouped by cred, then box */
  function grouped(items, star) {
    const by = new Map();
    for (const x of items) {
      if (!by.has(x.user)) by.set(x.user, new Map());
      const b = by.get(x.user);
      if (!b.has(x.box)) b.set(x.box, []);
      b.get(x.box).push(x.proto + (star && x.admin ? ' ★' : ''));
    }
    return [...by].map(([u, b]) => `${u}: ${[...b].map(([box, ps]) => `${box} ${ps.join(', ')}`).join(' · ')}`);
  }
  function applyImport(ctx, text, name) {
    const hs = host();
    const r = A.probeImport.parse(text, name);
    const lootN = r.loot ? A.probeImport.lootCount(r.loot) : 0;
    if (!r.successes.length && !r.failures.length && !lootN) {
      const msg = `Nothing read from ${name}: no nxc login lines ([+] / [-]), no nxc_plus LOGINS block and no LOOT / LOGGED-ON USERS / NETWORK INTERFACES section in it.`;
      hs.notify('nxc_plus import: ' + msg);
      last = {ok: false, fresh: true, head: msg, lines: [String(text || '').trim()
        ? 'Paste the per-host blocks nxc_plus prints at the end of a run (the " MS01  10.x.x.x" header and its "── LOGINS" section), or the raw nxc lines, or the --json-output file.'
        : 'The box was empty.']};
      ctx.rerender();
      return false;
    }
    const before = tierCount(ctx);
    const a = hs.importProbes(r.successes, r.failures);
    /* 2026-12-16: the dumps nxc_plus ran on an admin login - SAM, LSA, GPP, sessions, pivots */
    const b = lootN && hs.importLoot ? hs.importLoot(r.loot) : null;
    const parts = [`${r.successes.length} login(s)`];
    if (r.failures.length) parts.push(`${r.failures.length} refusal(s)`);
    const lootParts = [];
    if (b) {
      const dumped = [];
      if (b.hashes.n) dumped.push(`${b.hashes.n} NT hash${b.hashes.n === 1 ? '' : 'es'} (${b.hashes.added} new)`);
      if (b.secrets.n) dumped.push(`${b.secrets.n} plaintext secret${b.secrets.n === 1 ? '' : 's'} (${b.secrets.added} new)`);
      if (dumped.length) lootParts.push('dumped ' + dumped.join(', '));
      if (b.sessions.n) lootParts.push(`captured ${b.sessions.n} user session${b.sessions.n === 1 ? '' : 's'} on ${b.sessions.boxes.join(', ')}`);
      const nets = new Map();
      for (const p of b.pivots) { if (!nets.has(p.subnet)) nets.set(p.subnet, p.box); }
      if (nets.size) lootParts.push('noted pivot subnet' + (nets.size > 1 ? 's ' : ' ') + [...nets].map(([n, bx]) => `${n} via ${bx}`).join(', '));
    }
    const readText = parts.join(' and ') + (lootParts.length ? '; ' + lootParts.join('; ') : '');
    hs.notify(`nxc_plus import (${r.format}): ${parts.join(' and ')} read from ${name} - ${a.probes} new login(s)`
      + (r.failures.length ? `, ${a.fails} new refusal(s)` : '') + ` on ${a.creds} Loot cred(s)`
      + (a.newCreds ? `, ${a.newCreds} new cred(s) added to Loot` : '')
      + (a.unmatched ? `, ${a.unmatched} refusal(s) for creds not in Loot skipped` : '')
      + (r.skipped ? `, ${r.skipped} guest line(s) skipped` : '') + (lootParts.length ? '; ' + lootParts.join('; ') : ''));
    const after = tierCount(ctx);
    const lines = [];
    if (a.added.length) lines.push(['New logins', grouped(a.added, true)]);
    if (a.refused.length) lines.push(['New refusals', grouped(a.refused, false)]);
    if (a.credsAdded.length) lines.push(['Added to Loot', [`${a.credsAdded.join(', ')} - not in Loot before, nxc found it`]]);
    const known = a.known.logins + a.known.refusals;
    if (known) lines.push(['Already known', [`${a.known.logins} login(s)` + (a.known.refusals ? `, ${a.known.refusals} refusal(s)` : '') + ' - nothing changed for them']]);
    if (a.unmatched) lines.push(['Skipped', [`${a.unmatched} refusal(s) for ${a.noCred.join(', ')}: the password tried is not the one Loot holds for them, so they say nothing about your creds`]]);
    if (a.otherScope.n) lines.push(['Skipped', [`${a.otherScope.n} refusal(s) for ${a.otherScope.users.join(', ')} as the other login type (local vs domain): `
      + `nxc_plus tries an account both ways, and the way Loot does not hold it failing is expected`]]);
    if (r.skipped) lines.push(['Skipped', [`${r.skipped} guest login(s)`]]);
    if (b) {
      if (b.addedUsers.length) lines.push(['Loot from the dumps', [`${b.addedUsers.length} new row(s): ${[...new Set(b.addedUsers)].join(', ')}`
        + (b.hashes.n + b.secrets.n - b.addedUsers.length ? ` - ${b.hashes.n + b.secrets.n - b.addedUsers.length} already in Loot, merged` : '')]]);
      else if (b.hashes.n + b.secrets.n) lines.push(['Loot from the dumps', [`${b.hashes.n + b.secrets.n} secret(s), all already in Loot - merged, nothing doubled`]]);
      if (b.sessions.n) lines.push(['Sessions', [`${b.sessions.n} user(s) logged on (${b.sessions.added} new) - stored on ${b.sessions.boxes.join(', ')}`]]);
      if (b.pivots.length) lines.push(['Pivots', b.pivots.map(p => `${p.subnet} via ${p.box}` + (p.added ? '' : ' (already noted)'))]);
      if (b.unplaced.length) lines.push(['No workspace', [`${b.unplaced.join(', ')}: no box in the workbook by that name or IP - the Loot rows keep the host name; add the box to place its sessions and pivots`]]);
    }
    if (before && after) {
      const d = (x, y) => (y === x ? `${y}` : `${x} → ${y}`);
      lines.push(['Next Moves', [`HIGH ${d(before.high, after.high)} · MEDIUM ${d(before.med, after.med)}`
        + (after.high > before.high ? ' - new HIGH suggestion below' : '')]]);
    }
    const changed = a.probes + a.fails + a.newCreds + (b ? b.hashes.added + b.secrets.added + b.sessions.added + b.pivots.filter(p => p.added).length : 0);
    last = {ok: true, fresh: true, changed: !!changed,
      head: `Read ${readText} from ${name} (${r.format})` + (changed ? '' : ' - all already in Loot, nothing new'), lines};
    ctx.rerender();
    return true;
  }
  function resultPanel(ctx) {
    if (!last) return null;
    const panel = h('div', {class: 'next-import-result' + (last.ok ? (last.changed ? ' is-ok' : ' is-same') : ' is-bad'), role: 'status'},
      h('div', {class: 'next-import-result-head'},
        h('strong', {text: (last.ok ? (last.changed ? '✓ ' : '= ') : '✗ ') + last.head}),
        h('button', {type: 'button', class: 'loot-via-x next-import-result-x', title: 'Close', onclick: () => { last = null; ctx.rerender(); }}, '×')),
      ...last.lines.map(l => Array.isArray(l)
        ? h('div', {class: 'next-import-result-line'}, h('span', {class: 'next-import-result-k', text: l[0]}),
          h('span', {}, ...l[1].map((t, i) => [i ? h('br') : null, t])))
        : h('p', {class: 'paths-muted', text: l})));
    if (last.fresh) { last.fresh = false; setTimeout(() => { if (panel.isConnected && panel.scrollIntoView) panel.scrollIntoView({block: 'nearest'}); }, 0); }
    return panel;
  }

  const paste = {open: false, text: ''};
  function importControls(ctx) {
    const file = h('input', {type: 'file', accept: '.txt,.log,.json,text/plain,application/json', hidden: true, onchange: async e => {
      const f = e.target.files[0];
      if (f) applyImport(ctx, await f.text(), f.name);
    }});
    const box = paste.open ? (() => {
      const ta = h('textarea', {class: 'next-paste-text', rows: 7, spellcheck: 'false',
        placeholder: 'Paste nxc_plus output from the terminal - the whole run: LOGINS, LOOT (SAM / LSA / GPP), LOGGED-ON USERS, NETWORK INTERFACES and the end-of-run loot list. Raw nxc lines and the --json-output file work too.',
        oninput: e => { paste.text = e.target.value; }});
      ta.value = paste.text;
      setTimeout(() => ta.focus(), 0);
      return h('div', {class: 'next-paste'}, ta,
        h('div', {class: 'next-paste-actions'},
          h('button', {type: 'button', class: 'copy-btn next-paste-read', onclick: () => {
            if (applyImport(ctx, ta.value, 'pasted text')) { paste.open = false; paste.text = ''; ctx.rerender(); }
          }}, 'Read output'),
          h('button', {type: 'button', class: 'config-btn next-paste-cancel', onclick: () => { paste.open = false; paste.text = ''; ctx.rerender(); }}, 'Cancel')));
    })() : null;
    return h('div', {class: 'next-import'},
      h('div', {class: 'next-import-row'},
        h('button', {type: 'button', class: 'config-btn next-import-btn', title: 'Read the logins from an nxc_plus run - its text log (~/YYYY-MM-DD_HH-MM-SS.txt) or its --json-output file',
          onclick: () => file.click()}, 'Import nxc_plus results'), file,
        h('button', {type: 'button', class: 'config-btn next-paste-btn', title: 'Paste what nxc_plus or nxc printed in the terminal',
          onclick: () => { paste.open = !paste.open; ctx.rerender(); }}, paste.open ? 'Close paste' : 'Paste output'),
        h('span', {class: 'next-import-help', text: 'Import a log, JSON file or terminal output to update the recorded logins and Loot.'})),
      box, resultPanel(ctx));
  }

  function row(s, isHidden, ctx, hid) {
    const hs = host();
    const addresses = s.addressCommands || [];
    const chosen = addresses.find(c => c.ip === ui.addresses[s.key]) || addresses[0];
    const command = commandFor(s);
    const copy = command ? h('button', {type: 'button', class: 'copy-btn next-copy', onclick: () => hs.copy(command, copy)}, 'Copy') : null;
    const addressPicker = addresses.length ? h('label', {class: 'next-address'}, 'Target address from Kali ',
      h('select', {'aria-label': 'Target address from Kali', onchange: e => { selectAddress(s, e.target.value); ui.open = true; ctx.rerender(); }},
        ...addresses.map((c, i) => h('option', {value: c.ip, selected: c.ip === chosen.ip,
          text: `${c.ip} · ${i ? 'additional interface' : 'workbook target'}`})))) : null;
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
      addressPicker,
      command ? h('code', {class: 'next-cmd', text: command}) : null,
      actions, why);
  }

  function commandFor(s) {
    const addresses = s.addressCommands || [];
    return (addresses.find(c => c.ip === ui.addresses[s.key]) || addresses[0])?.final || s.final;
  }
  function selectAddress(s, ip) { ui.addresses[s.key] = ip; }
  const api = {section, fingerprint, suggestions, top, commandFor, selectAddress};
  (root.AtlasPaths = root.AtlasPaths || {}).nextUi = api;
})(typeof window !== 'undefined' ? window : globalThis);
