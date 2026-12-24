/* Atlas Paths - the Paths tab: import, the 15 queries, the graph canvas, the
   node panel and the results with the card to open for each step.

   app.js loads this lazily (vendor/jszip, vendor/cytoscape, parser, graph,
   queries, ui) the first time the tab opens and hands over a small host
   object, so nothing here reaches into app.js internals:

     window.AtlasPathsHost = {creds(), boxes(), secrets(), dcIp(), copy(text, node),
       manual(), setManual(id, on|undefined),
       serverSync(), headers(), jumpToCard(id), notify(msg), sub(text)}

   Entry point: AtlasPaths.ui.render(container). */
(function (root) {
  'use strict';
  const A = root.AtlasPaths;
  const MAX_DRAW = 500;
  const SESSION_BANNER = 'No session relationships in this import. Logged-on-user routes have no evidence yet.';

  let parsed = null, G = null, fetched = false, fetching = null;
  const view = {query: 'owned-to-da', target: -1, selected: -1, result: null, adhoc: null, edge: null, hideDefault: false};
  const BANNER_KEY = 'oscp-atlas-paths-banner-closed';   // importedAt of the import whose banner was closed
  let cy = null;

  const host = () => root.AtlasPathsHost;

  /* ---- tiny DOM helper ---- */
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

  /* ---- storage: server /api/paths, else this browser only ---- */
  const LOCAL_KEY = 'oscp-atlas-paths';
  async function fetchGraph() {
    if (fetched) return;
    if (fetching) return fetching;
    fetching = (async () => {
      let p = null;
      if (host().serverSync()) {
        const r = await fetch('api/paths', {headers: host().headers(), cache: 'no-store'});
        if (r.ok) p = (await r.json()).paths;
      } else {
        try { p = JSON.parse(localStorage.getItem(LOCAL_KEY) || 'null'); } catch (e) { p = null; }
      }
      setGraph(p);
      fetched = true;
    })();
    try { await fetching; } finally { fetching = null; }
  }
  async function storeGraph(p) {
    if (host().serverSync()) {
      const r = await fetch('api/paths', {method: p ? 'PUT' : 'DELETE', headers: host().headers(), body: p ? JSON.stringify(p) : undefined});
      if (!r.ok) throw new Error('server refused the graph (HTTP ' + r.status + ')');
    } else {
      try { p ? localStorage.setItem(LOCAL_KEY, JSON.stringify(p)) : localStorage.removeItem(LOCAL_KEY); }
      catch (e) { host().notify('Paths: graph kept for this session only - too big for browser storage'); }
    }
  }
  let toDA = null;                 // reach(takeover), built once per graph for Loot's leaf icons
  let directoryOpen = false, directorySearch = '', directoryFilter = 'all';
  let queryGuideOpen = false;
  function setGraph(p) {
    queryGuideOpen = false;
    directoryOpen = false; directorySearch = ''; directoryFilter = 'all';
    parsed = p && p.format === 'atlas-paths' ? p : null;
    G = parsed ? A.graph.build(parsed) : null;
    toDA = null;
    Object.assign(view, {result: null, adhoc: null, selected: -1, target: -1, edge: null});
  }

  /* A second zip of the same domain merges by object id (a collection from
     inside a box adds its sessions to the first); fresh = replace. */
  async function importZip(file, container, fresh) {
    try {
      const p = await A.parser.parseZip(await file.arrayBuffer(), {name: file.name});
      if (!p.counts.users && !p.counts.computers) throw new Error('no BloodHound users or computers in ' + file.name);
      const m = fresh ? {graph: p, mode: 'replaced'} : A.parser.mergeGraphs(parsed, p);
      await storeGraph(m.graph);
      setGraph(m.graph);
      fetched = true;
      const c = m.graph.counts;
      host().notify(m.mode === 'merged'
        ? `Paths: merged ${file.name} with ${m.mergedWith || 'the earlier import'} (added ${m.added.users} users, ${m.added.computers} computers, ${m.added.edges} edges) - now ${c.users} users, ${c.computers} computers, ${c.edges} relationships`
        : `Paths: ${c.users} users, ${c.computers} computers, ${c.edges} relationships imported from ${file.name}` + (m.reason === 'domain changed' ? ' - replaced, domain changed' : ''));
    } catch (e) {
      host().notify('Paths import failed: ' + e.message);
    }
    render(container);
  }

  const owned = () => G.owned({creds: host().creds(), boxes: host().boxes ? host().boxes() : [], manual: host().manual()});
  const SIGNAL_QUERIES = [
    {id: 'outbound-control', label: 'Owned control', hint: 'Rights from owned principals'},
    {id: 'kerberoastable', label: 'SPN set', hint: 'TGS to crack offline'},
    {id: 'asrep', label: 'AS-REP', hint: 'No credential needed'},
    {id: 'non-default-groups', label: 'Group membership', hint: 'Outside stock groups'},
  ];
  const signalIds = new Set(SIGNAL_QUERIES.map(s => s.id));
  const displayQueries = () => [
    ...SIGNAL_QUERIES.map(s => A.queries.QUERIES.find(q => q.id === s.id)).filter(Boolean),
    ...A.queries.QUERIES.filter(q => !signalIds.has(q.id))];
  const queryGuides = {
    'outbound-control': 'Shows which directory objects have a permission assigned to a marked principal. Read the permission and its recipient together when reviewing delegated access.',
    'non-default-groups': 'Shows memberships outside the three baseline groups this viewer excludes. A group name alone cannot establish which permissions its members inherit.',
    'kerberoastable': 'Identifies accounts with a registered service name. This is useful for a service account inventory. The registration alone says nothing about password strength or recent activity.',
    'asrep': 'Identifies accounts with Kerberos pre-authentication disabled. Each match is an account policy exception to review with its owner.',
    'owned-to-da': 'Shows how the graph connects a marked principal to domain administration. Hop count measures the length of a modeled connection. The import records no success rate.',
    'owned-to-target': 'Shows which recorded relationships connect a marked principal to the object you select. An empty result can reflect missing relationships in the collection.',
    'da-ea': 'Includes nested memberships when listing domain and enterprise administrators. This helps explain why an account belongs in an administrative access review.',
    'local-admin': 'Maps local administrator assignments to computers. A computer with missing local-group data has unknown coverage, even when it appears in the list.',
    'pwnotreqd': 'Shows accounts with PASSWD_NOTREQD set. The directory allows these accounts to have a blank password. Their actual passwords are unknown from this flag.',
    'acl-to-da': 'Summarizes connections through directory permissions within the four-hop limit. Group membership does not count toward that limit, so a chain can contain more than four rows.',
    'forcechange-chains': 'Shows delegated password-reset rights. A permission records who may reset a password. Evidence of an actual reset would come from an event record.',
    'dcsync': 'Lists principals with directory replication rights. This helps audit which identities hold a sensitive permission and whether that assignment is expected.',
    'laps-gmsa': 'Shows assignments that allow reading managed passwords. These assignments support an access review. The collection does not record whether anyone read a password.',
    'unconstrained': 'Lists computers other than domain controllers with unconstrained delegation enabled. Each entry identifies a host configuration to compare with your delegation policy.',
    'high-value': 'Groups administrative accounts, protected groups and domain controllers for review. Expand a membership chain to see why an account appears here.'
  };

  function queryGuide(res) {
    if (!queryGuideOpen || view.selected >= 0 || view.adhoc) return null;
    const review = !res.empty && res.rows.length > 0 && ['pwnotreqd', 'asrep'].includes(res.id);
    return h('aside', {class: 'paths-query-guide', 'aria-label': 'Why this matters'},
      h('strong', {text: 'Why this matters'}),
      h('p', {text: queryGuides[res.id]}),
      review ? h('strong', {class: 'paths-tag', text: 'Account policy review'}) : null);
  }
  function selectQuery(container, id) {
    queryGuideOpen = true; view.selected = -1;
    view.query = id; view.adhoc = null; view.edge = null; render(container);
  }
  function signalOverview(container, o) {
    return h('div', {class: 'paths-signal-overview', 'aria-label': 'BloodHound signal counts'},
      ...SIGNAL_QUERIES.map(s => {
        const count = A.queries.run(s.id, G, {owned: o.set}).rows.length;
        return h('button', {type: 'button', class: 'paths-signal paths-signal-' + s.id + (view.query === s.id && !view.adhoc ? ' on' : ''),
          'aria-label': `${s.label}: ${count} findings`, 'aria-pressed': view.query === s.id && !view.adhoc,
          onclick: () => selectQuery(container, s.id)},
        h('span', {class: 'paths-signal-name', text: s.label}),
        h('strong', {class: 'paths-signal-count', text: String(count)}),
        h('small', {text: s.hint}));
      }));
  }

  /* A compact reference card beside the graph workflow. Keep the commands
     copyable as text; the operator fills in domain, principal and DC IP. */
  function readBySignals() {
    const code = s => h('code', {class: 'paths-cmd', text: s});
    const item = (title, ...body) => h('li', {}, h('strong', {text: title}), ...body);
    return h('details', {class: 'paths-read-card'},
      h('summary', {text: 'BloodHound — read by signals'}),
      h('div', {class: 'paths-read-body'},
        h('p', {text: 'BloodHound dumps thousands of edges; roughly 95% are noise for this workflow. Hunt four signals instead of reading the whole graph. They point to scripted takeover steps run from Kali.'}),
        h('ol', {},
          item('Outbound object control. ', 'Mark your principals Owned, then open “Shortest paths from Owned to Domain Admins” and “Owned outbound object control”. Look for GenericAll, GenericWrite, WriteDacl, WriteOwner, Owns, AllExtendedRights and ForceChangePassword.'),
          item('SPN set. ', 'Kerberoastable users have a servicePrincipalName. Request a TGS and crack it offline. After each new identity, re-check visible paths and whether a roastable account is privileged or controls another object.'),
          item('Do not require preauth. ', 'DONT_REQ_PREAUTH allows AS-REP roasting with no credential. Check this first on every domain; crack the reply offline.'),
          item('Non-default membership. ', 'Look beyond Domain Users, Users and Domain Computers. Backup Operators can use SeBackup to read ntds.dit and hives, often leading to Domain Admin-equivalent access. Server Operators, Account Operators and DnsAdmins have documented abuses. Remote Management Users and Remote Desktop Users indicate access, not privilege; check the credential matrix.')),
        h('h3', {text: 'Match the control right to its target'}),
        h('ul', {},
          item('User · GenericAll / ForceChangePassword: ', 'reset the password from Kali.'),
          h('li', {class: 'paths-read-code'}, code("net rpc password 'TARGET' 'NewPass123!' -U 'DOMAIN/OWNED%PASS' -S DC_IP")),
          item('User · GenericWrite only: ', 'write an SPN, request its targeted TGS, then crack offline.'),
          item('Group · GenericAll / GenericWrite: ', 'add your account as a member from Kali.'),
          h('li', {class: 'paths-read-code'}, code('net rpc group addmem "Domain Admins" "OWNED" -U \'DOMAIN/OWNED%PASS\' -S DC_IP')),
          item('Domain · WriteDacl: ', 'grant your account DCSync with impacket-dacledit, then dump with secretsdump.'),
          item('Computer · GenericAll: ', 'set RBCD, then gain SYSTEM on that host.')),
        h('p', {class: 'paths-read-gotcha'}, h('strong', {text: 'Run the RPC abuse from Kali. '}),
          'Use -S DC_IP over the pivot, or use RDP. Do not run net rpc or net group /domain inside WinRM: the double hop can make it silently fail.'),
        h('p', {}, h('strong', {text: 'Collect through Ligolo or Chisel: '}),
          'use -ns DC_IP and --dns-tcp so DNS survives the pivot.'),
        code('bloodhound-python -u USER -p PASS -d DOMAIN -ns DC_IP -c All --dns-tcp --zip')));
  }

  /* ---- the query to show ---- */
  function result() {
    if (view.adhoc) return view.adhoc;
    return A.queries.run(view.query, G, {owned: owned().set, target: view.target, hideDefault: view.hideDefault});
  }
  function fromHereToDA(i) {
    const p = G.shortest([i], G.takeover());
    if (p) for (const s of p.steps) s.next = A.queries.NEXT[s.kind] || null;
    const ctx = {owned: new Set([i])};
    return {id: 'here-to-da', title: `Paths from ${G.label(i)} to Domain Admins`, empty: !p,
      summary: p ? `${G.label(i)} reaches Domain Admin in ${p.cost} hop${p.cost === 1 ? '' : 's'}`
        : `No path from ${G.label(i)} to Domain Admin. ` + A.queries.DEFAULT_TEMPLATE.replace('%CAUSES%', A.queries.diagnose(G, ctx).join(' / ')),
      rows: [{node: i, label: G.label(i), path: p, detail: p ? `${p.cost} hops` : 'no path'}], paths: p ? [p] : [], highlight: p ? p.nodes : [i]};
  }

  function domainUserDirectory() {
    const users = G.nodes.filter(node => node.type === 'User' && !node.stub);
    const cred = host().activeCred?.();
    const active = cred?.scope === 'domain' ? G.nodes[G.accountOf(cred)] : null;
    const matched = active && users.includes(active);
    const summary = h('summary', {}, `Domain users (${users.length})`,
      matched ? h('span', {class: 'paths-dir-active', text: `Active domain user · ${active.sam}`}) : null);
    const panel = h('details', {class: 'paths-directory', open: directoryOpen}, summary);
    const body = h('div', {class: 'paths-dir-body'});
    panel.append(body);
    function fill() {
      if (body.childElementCount) return;
      users.sort((a, b) => Number(b === active) - Number(a === active)
        || String(a.sam || a.name || a.id).localeCompare(String(b.sam || b.name || b.id)));
      const input = h('input', {type: 'search', class: 'paths-dir-search', value: directorySearch,
        placeholder: 'Search users or domains', 'aria-label': 'Search domain users'});
      const saved = new Set();
      for (const record of host().lootFull()) {
        if (record.scope !== 'domain' || !String(record.secret || '').trim()) continue;
        const node = G.nodes[G.accountOf(record)];
        if (node?.type === 'User' && !node.stub) saved.add(node);
      }
      const filter = h('select', {'aria-label': 'Filter by saved credentials'},
        ...[['all', 'All users'], ['saved', 'With saved credentials'], ['missing', 'Without saved credentials']]
          .map(([value, label]) => h('option', {value, selected: value === directoryFilter, text: label})));
      const results = h('div', {class: 'paths-dir-scroll'});
      const more = h('button', {type: 'button', class: 'config-btn', text: 'Show more users'});
      let limit = 100;
      function list() {
        const term = input.value.trim().toLowerCase();
        const matches = users.filter(n => (directoryFilter === 'all' || saved.has(n) === (directoryFilter === 'saved'))
          && [n.sam, n.name, n.domain, n.id].some(v => v && v.toLowerCase().includes(term)));
        const rows = matches.slice(0, limit).map(n => h('tr', {},
          h('td', {}, n.sam || n.name || n.id, n === active ? h('span', {class: 'paths-dir-active', text: 'Active credential'}) : null),
          h('td', {text: n.domain || 'Unknown'}),
          h('td', {text: n.enabled === undefined ? 'Unknown' : n.enabled ? 'Enabled' : 'Disabled'}),
          h('td', {text: saved.has(n) ? 'Saved in Loot' : 'None saved'})));
        results.replaceChildren(rows.length ? h('table', {},
          h('thead', {}, h('tr', {}, ...['User', 'Domain', 'Account status', 'Credentials'].map(text => h('th', {scope: 'col', text})))),
          h('tbody', {}, ...rows)) : h('p', {text: term || directoryFilter !== 'all' ? 'No matching users.' : 'No user records in this import.'}));
        more.hidden = matches.length <= limit;
      }
      input.addEventListener('input', () => { directorySearch = input.value; limit = 100; list(); });
      more.addEventListener('click', () => { limit += 100; list(); });
      filter.addEventListener('change', () => { directoryFilter = filter.value; limit = 100; list(); });
      body.append(h('div', {class: 'paths-dir-filters'}, input, filter), results, more);
      list();
    }
    if (directoryOpen) fill();
    panel.addEventListener('toggle', () => {
      if (!panel.isConnected) return;
      directoryOpen = panel.open;
      if (panel.open) fill();
    });
    return panel;
  }

  /* ---- render ---- */
  function render(container) {
    if (!container) return;
    if (!fetched) {
      container.replaceChildren(h('p', {class: 'paths-muted', text: 'Loading the imported graph…'}));
      fetchGraph().then(() => render(container), e => container.replaceChildren(h('p', {class: 'paths-banner paths-warn', text: 'Could not load the graph: ' + e.message})));
      return;
    }
    let fresh = false;
    const file = h('input', {type: 'file', accept: '.zip,application/zip', hidden: true,
      onchange: e => { const f = e.target.files[0]; if (f) importZip(f, container, fresh); }});
    const importBtn = h('button', {class: 'config-btn paths-import', type: 'button', title: 'A zip of the same domain merges into this one',
      onclick: () => { fresh = false; file.click(); }}, 'Import BloodHound zip');
    const freshBtn = h('button', {class: 'config-btn paths-fresh', type: 'button', title: 'Forget the current graph and load only this zip',
      onclick: () => { fresh = true; file.click(); }}, 'Clear and import fresh');
    const kids = [];
    if (!G) {
      kids.push(h('div', {class: 'paths-empty'},
        h('div', {class: 'paths-empty-head'},
          h('div', {}, h('h2', {text: 'Import a BloodHound collection'}),
            h('p', {class: 'paths-muted', text: 'Collect from Kali or a Windows host, then import the zip to see paths.'})),
          importBtn, file),
        h('div', {class: 'paths-empty-command'},
          h('span', {class: 'paths-empty-label', text: 'From Kali · after the DC is reachable'}),
          h('code', {class: 'paths-cmd', text: host().sub("dctime $DC_IP bloodhound-python -u '<USER>' -p '<PASS>' -d '<DOMAIN>' -ns $DC_IP -c All --dns-tcp --zip")})),
        h('p', {class: 'paths-empty-note', text: 'SharpHound and bloodhound-python zips are accepted. Paths shows common OSCP relationships; use BloodHound CE for ADCS, Azure and trusts.'})));
      kids.push(readBySignals());
      kids.push(nextMoves(container, null));
      container.replaceChildren(...kids);
      return;
    }
    const o = owned();
    const when = new Date(parsed.importedAt || 0);
    const clear = h('button', {class: 'config-btn', type: 'button', title: 'Forget this import',
      onclick: async () => { if (!confirm('Forget the imported BloodHound graph?')) return; await storeGraph(null); setGraph(null); render(container); }}, 'Clear');
    kids.push(h('div', {class: 'paths-head'},
      h('span', {class: 'paths-meta'},
        h('b', {text: parsed.source && parsed.source.name || 'BloodHound import'}),
        (parsed.source && (parsed.source.merged || []).length > 1) ? ` (merged: ${parsed.source.merged.join(' + ')})` : '',
        ` · ${when.toLocaleString()} · ${parsed.counts.users} users, ${parsed.counts.computers} computers, ${parsed.counts.edges} relationships · `,
        h('span', {class: 'paths-owned-count', text: `${o.set.size} owned`})),
      importBtn, freshBtn, clear, file));
    kids.push(domainUserDirectory(), signalOverview(container, o), readBySignals());

    const sessions = G.edges.filter(e => e[2] === G.K.HasSession).length;
    if (!sessions) {
      const computers = G.nodes.filter(n => n.type === 'Computer');
      const incomplete = computers.filter(n => !['ok', 'empty'].includes((n.collect || {}).sessions));
      const missing = !computers.length || incomplete.length > 0;
      const detail = missing
        ? `${computers.length ? `Session collection is missing or failed on ${incomplete.length} of ${computers.length} computer(s).` : 'This import contains no computer records.'} From the reachable network, collect again with bloodhound-python -c Session using an account that can read sessions, then merge the zip.`
        : 'Session collection completed but found no logged-on users. No repeat is needed unless you expect sessions to be present.';
      let closed = '';
      try { closed = localStorage.getItem(BANNER_KEY) || ''; } catch (e) { /* private mode */ }
      if (closed !== String(parsed.importedAt)) {
        kids.push(h('div', {class: 'paths-banner ' + (missing ? 'paths-warn' : 'paths-note') + ' paths-session-banner', role: 'status'}, h('span', {text: SESSION_BANNER + ' ' + detail}),
          h('button', {type: 'button', class: 'paths-x', title: 'Hide until the next import', 'aria-label': 'Hide this banner',
            onclick: () => { try { localStorage.setItem(BANNER_KEY, String(parsed.importedAt)); } catch (e) { /* ignore */ } render(container); }}, '×')));
      }
      // and where the collector says why, name the hosts
      const failed = G.nodes.map((n, i) => i).filter(i => G.nodes[i].type === 'Computer' && /^failed/.test((G.nodes[i].collect || {}).sessions || ''));
      if (failed.length) kids.push(h('div', {class: 'paths-banner paths-note',
        text: 'Session collection failed on: ' + failed.slice(0, 8).map(c => `${G.label(c)} (${A.queries.collectWhy(G, c, 'sessions')})`).join(', ') + (failed.length > 8 ? ', ...' : '')}));
    }
    for (const w of parsed.warnings || []) kids.push(h('div', {class: 'paths-banner paths-note', text: w}));

    const res = view.result = result();
    kids.push(h('div', {class: 'paths-grid', 'data-node-selected': String(view.selected >= 0)}, querySide(container),
      h('div', {class: 'paths-canvas-wrap'}, queryDropdown(container), targetPicker(container), queryGuide(res), resultsPanel(container, res)),
      infoPanel(container, o),
      h('div', {class: 'paths-graph-row'},
        res.highlight.length > 18 ? h('p', {class: 'paths-graph-hint', text: `Graph starts near the first finding; drag or zoom to explore all ${res.highlight.length} nodes.`}) : null,
        graphPanel(res))));
    kids.push(nextMoves(container, o));
    container.replaceChildren(...kids);
    draw(res, o, container);
  }

  function graphPanel(res) {
    const canvas = h('div', {class: 'paths-canvas', id: 'paths-cy'});
    if (!res.highlight.length && view.selected < 0 && view.target < 0) {
      canvas.classList.add('paths-canvas-empty');
      canvas.dataset.emptyMessage = 'No nodes to draw for this result.';
      return canvas;
    }
    function zoom(factor) {
      if (cy) cy.zoom({level: cy.zoom() * factor, renderedPosition: {x: cy.width() / 2, y: cy.height() / 2}});
    }
    return h('section', {class: 'paths-graph-panel', 'aria-label': 'Graph'},
      h('div', {class: 'paths-graph-tools'},
        h('strong', {text: 'Graph'}),
        h('button', {type: 'button', class: 'config-btn', 'aria-label': 'Zoom out', onclick: () => zoom(0.8)}, '−'),
        h('button', {type: 'button', class: 'config-btn', 'aria-label': 'Zoom in', onclick: () => zoom(1.25)}, '+'),
        h('button', {type: 'button', class: 'config-btn', onclick: () => cy && cy.resize().fit(undefined, 34)}, 'Fit graph')),
      canvas);
  }

  /* below 1100px the list becomes a dropdown over the canvas (CSS decides) */
  function queryDropdown(container) {
    const sel = h('select', {class: 'paths-qselect', 'aria-label': 'Query', onchange: e => selectQuery(container, e.target.value)},
      view.adhoc ? h('option', {value: '', selected: true, text: view.adhoc.title}) : null,
      ...displayQueries().map(q => h('option', {value: q.id, selected: !view.adhoc && view.query === q.id, text: q.title})));
    return sel;
  }
  function querySide(container) {
    const button = q => h('button', {type: 'button', class: 'paths-q' + (!view.adhoc && view.query === q.id ? ' on' : ''), 'data-q': q.id,
      onclick: () => selectQuery(container, q.id)}, q.title);
    return h('nav', {class: 'paths-queries', 'aria-label': 'Queries'},
      h('div', {class: 'paths-label', text: 'Four signals'}),
      ...displayQueries().filter(q => signalIds.has(q.id)).map(button),
      h('div', {class: 'paths-label paths-qgroup', text: 'Routes and access'}),
      ...displayQueries().filter(q => !signalIds.has(q.id)).map(button));
  }

  function targetPicker(container) {
    const id = 'paths-targets';
    const opts = h('datalist', {id}, ...G.nodes.map((n, i) => i).filter(i => ['User', 'Computer', 'Group'].includes(G.nodes[i].type) && !G.nodes[i].stub)
      .slice(0, 3000).map(i => h('option', {value: G.label(i)})));
    const inp = h('input', {class: 'paths-search', list: id, placeholder: 'Target: user, computer or group…', value: view.target >= 0 ? G.label(view.target) : '',
      onchange: e => { const i = G.find(e.target.value); if (i < 0) { host().notify('Paths: no node called ' + e.target.value); return; }
        view.target = i; view.selected = i; view.query = 'owned-to-target'; view.adhoc = null; render(container); }});
    return h('div', {class: 'paths-target'}, inp, opts);
  }

  function infoPanel(container, o) {
    const i = view.selected;
    if (i < 0) return null;
    const n = G.nodes[i];
    const isOwned = o.set.has(i);
    const toggle = h('input', {type: 'checkbox', checked: isOwned, onchange: e => {
      // store the mark only where it differs from what Loot already says
      const fromLoot = G.owned({creds: host().creds(), boxes: host().boxes ? host().boxes() : []}).set.has(i);
      host().setManual(n.id, e.target.checked === fromLoot ? undefined : e.target.checked);
      render(container);
    }});
    const signalControl = isOwned && A.queries.outboundControl(G, i).length > 0;
    const signalGroups = A.queries.nonDefaultGroups(G, i);
    const flags = [['Owned outbound control', signalControl], ['Kerberoastable', n.hasspn && n.sam !== 'krbtgt'],
      ['SPN with privilege or outbound control', n.hasspn && (G.isHighValue(i) || A.queries.outboundControl(G, i).length > 0)],
      ['AS-REP roastable', n.asrep], ['Non-default group member', signalGroups.length > 0], ['Password not required', n.pwnotreqd],
      ['Unconstrained delegation', n.unconstrained], ['High value', G.isHighValue(i)], ['Domain controller', n.isdc], ['Disabled', n.enabled === false]]
      .filter(([, v]) => v).map(([k]) => h('span', {class: 'paths-tag', text: k}));
    const me = [i, ...G.groupsOf(i)];
    const adminOn = new Set(), rights = [];
    for (const x of me) for (const [d, k] of G.out(x)) {
      if (k === G.K.AdminTo) adminOn.add(d);
      else if (k !== G.K.MemberOf) rights.push(`${G.kinds[k]} → ${G.label(d)}` + (x !== i ? ` (via ${G.label(x)})` : ''));
    }
    const list = (title, items) => h('div', {class: 'paths-sec'}, h('div', {class: 'paths-label', text: title}),
      items.length ? h('ul', {}, ...items.slice(0, 40).map(t => h('li', {text: t})), items.length > 40 ? h('li', {class: 'paths-muted', text: `+${items.length - 40} more`}) : null)
        : h('p', {class: 'paths-muted', text: 'none'}));
    const why = o.why.get(i);
    return h('aside', {class: 'paths-info'},
      h('div', {class: 'paths-node-name'}, h('span', {class: 'paths-type', text: n.type}), h('b', {text: G.label(i)})),
      n.name !== G.label(i) ? h('div', {class: 'paths-muted', text: n.name}) : null,
      h('label', {class: 'paths-owned'}, toggle, ` Owned${why === 'loot' ? ' (from Loot)' : why === 'box' ? ' (proof captured on this box)' : why === 'manual' ? ' (marked)' : ''}`),
      flags.length ? h('div', {class: 'paths-flags'}, ...flags) : null,
      h('div', {class: 'paths-actions'},
        h('button', {type: 'button', class: 'config-btn', onclick: () => { view.target = i; view.query = 'owned-to-target'; view.adhoc = null; render(container); }}, 'Shortest path from Owned to here'),
        h('button', {type: 'button', class: 'config-btn paths-run-here', onclick: () => { view.target = i; view.adhoc = fromHereToDA(i); render(container); }}, 'Paths from this node to Domain Admins')),
      n.type !== 'Computer' ? list('Local admin on', [...adminOn].map(G.label)) : null,
      list('Member of', [...G.groupsOf(i)].map(G.label)),
      list('Rights over others', rights));
  }

  function stepChips(p) {
    const out = [h('span', {class: 'paths-hop', text: G.label(p.start)})];
    for (const s of p.steps) out.push(h('span', {class: 'paths-edge', text: `→ ${s.kind} →`}), h('span', {class: 'paths-hop', text: G.label(s.to)}));
    return h('div', {class: 'paths-chain'}, ...out);
  }
  /* the env the step commands are filled from: DC IP, a box's IP by name,
     the actor's secret from Loot (cleartext first, then an NT hash; a
     crack-only hash is useless here) */
  function cmdEnv() {
    const hs = host();
    const best = new Map();
    for (const c of hs.secrets ? hs.secrets() : []) {
      const k = String(c.kind || '').toLowerCase();
      if (A.graph.CRACK_ONLY.has(k) || !c.secret) continue;
      const i = G.accountOf(c);
      if (i < 0) continue;
      let v = String(c.secret).trim(), kind = k === 'password' ? 'password' : (k === 'ntlm' || k === 'hash') ? 'nt' : null;
      if (kind === 'nt') { const m = /([0-9a-f]{32})$/i.exec(v); if (!m) continue; v = m[1].toLowerCase(); }
      if (!kind) continue;
      if (!best.has(i) || (kind === 'password' && best.get(i).kind !== 'password')) best.set(i, {kind, value: v});
    }
    const boxes = hs.boxes ? hs.boxes() : [];
    const ac = hs.activeCred ? hs.activeCred() : null;
    return {dcIp: hs.dcIp ? hs.dcIp() : '', secretFor: i => best.get(i) || null, activeNode: ac ? G.accountOf(ac) : -1,
      ipFor: i => { const b = boxes.find(x => x.target && G.computerFor(x.name) === i); return b ? b.target : null; }};
  }
  /* the lines to copy under a path. A group never runs a command: where the
     path starts at one (DCSync / LAPS holders), each member gets its own
     line, labelled, with its Loot secret or '<PASS>'; the Active cred first;
     a member already listed in an earlier row of this result is not repeated.
     A machine account without its hash in Loot carries the warning. */
  function stepCommands(p, shown) {
    const sets = A.queries.stepCommandSets(G, p, cmdEnv());
    const out = [];
    p.steps.forEach((s, k) => {
      const lines = sets[k];
      if (!lines) return;
      const fresh = shown ? lines.filter(l => !shown.has(l.who)) : lines;
      const again = lines.filter(l => !fresh.includes(l));
      const grouped = !isAccountNode(p.start) && k === 0;
      const block = [h('div', {class: 'paths-steplabel', text: `${s.kind} → ${G.label(s.to)}` + (grouped ? ` - run as a member of ${G.label(p.start)}` : '')})];
      for (const l of fresh) {
        if (shown) shown.add(l.who);
        const copy = h('button', {type: 'button', class: 'copy-btn paths-copy', onclick: e => { e.stopPropagation(); host().copy(l.command, copy); }}, 'Copy');
        block.push(h('div', {class: 'paths-memberline' + (l.active ? ' is-active' : '')},
          grouped || l.warn ? h('div', {class: 'paths-who'}, h('b', {text: l.label}),
            l.active ? h('span', {class: 'paths-tag paths-tag-active', text: '★ Active cred'}) : null,
            grouped ? h('span', {class: 'paths-tag' + (l.inLoot ? ' paths-tag-loot' : ''), text: l.inLoot ? 'in Loot - filled' : 'not in Loot - fill <PASS>'}) : null) : null,
          l.warn ? h('div', {class: 'paths-warnline', text: '⚠ ' + l.warn}) : null,
          h('div', {class: 'paths-stepline'}, h('code', {class: 'paths-stepcode', text: l.command}), copy)));
      }
      if (again.length) block.push(h('div', {class: 'paths-muted paths-again', text: `${again.map(l => l.label).join(', ')} - listed above`}));
      out.push(h('div', {class: 'paths-stepcmd'}, ...block));
    });
    return out.length ? h('div', {class: 'paths-cmds'}, ...out) : null;
  }
  const isAccountNode = i => i >= 0 && (G.nodes[i].type === 'User' || G.nodes[i].type === 'Computer');

  function nextButtons(p) {
    const seen = new Set(), out = [];
    for (const s of p.steps) {
      const nx = s.next;
      if (!nx) continue;
      const key = nx.card || nx.hint;
      if (seen.has(key)) continue;
      seen.add(key);
      if (nx.card) out.push(h('button', {type: 'button', class: 'rl-btn paths-card', 'data-card': nx.card,
        onclick: () => host().jumpToCard(nx.card)}, `${nx.label} →`));
      else out.push(h('code', {class: 'paths-hint', text: host().sub(nx.hint)}));
    }
    return out.length ? h('div', {class: 'paths-next'}, ...out) : null;
  }

  /* ⚡ Next Moves at the foot of the page (next-ui.js); "Show in graph" puts a suggestion's path on the canvas */
  function nextMoves(container, o) {
    if (!A.nextUi) return null;
    try {
      return A.nextUi.section({G, owned: o, rerender: () => render(container),
        showPath: (node, p, title) => {
          for (const st of p.steps) st.next = A.queries.NEXT[st.kind] || null;
          view.selected = node; view.target = -1; view.edge = null;
          view.adhoc = {id: 'next-path', title: 'Next move: ' + title, empty: false, summary: `${p.cost} hop${p.cost === 1 ? '' : 's'}: ${G.describe(p)}`,
            rows: [{node, label: G.label(node), path: p, detail: `${p.cost} hops`}], paths: [p], highlight: p.nodes};
          render(container);
          const cv = container.querySelector('#paths-cy');
          if (cv && cv.scrollIntoView) cv.scrollIntoView({block: 'center'});
        }});
    } catch (e) {
      return h('p', {class: 'paths-banner paths-warn', text: 'Next Moves failed: ' + e.message});
    }
  }

  /* the result pane as markdown, for the report */
  function markdown(res) {
    res = res || view.result;
    if (!res) return '';
    const out = [`### ${res.title}`, '', res.summary, ''];
    for (const r of res.rows) {
      out.push(`- **${r.label}**` + (r.detail ? ` - ${r.detail}` : ''));
      if (r.path && r.path.steps.length) out.push('  - `' + G.describe(r.path) + '`');
    }
    return out.join('\n').replace(/\n+$/, '') + '\n';
  }
  function resultsPanel(container, res) {
    const shown = new Set();             // member lines already listed in this result
    const rows = res.rows.slice(0, 200).map(r => h('li', {class: 'paths-row' + (r.node === view.selected ? ' on' : ''),
      onclick: e => { if (e.target.closest('button,code')) return; if (r.node !== undefined) { view.selected = r.node; render(container); } }},
      h('div', {class: 'paths-row-head'}, h('b', {text: r.label}), r.detail ? h('span', {class: 'paths-detail', text: r.detail}) : null,
        ...(r.tags || []).filter(t => !(r.detail || '').toLowerCase().includes(t.toLowerCase())).map(t => h('span', {class: 'paths-tag', text: t}))),
      r.path && r.path.steps.length ? stepChips(r.path) : null,
      r.path && r.path.steps.length ? nextButtons(r.path) : null,
      r.path && r.path.steps.length ? stepCommands(r.path, shown) : null));
    const md = h('button', {type: 'button', class: 'copy-btn paths-md', title: 'Copy the title, summary and rows as markdown for the report',
      onclick: () => host().copy(markdown(res), md)}, 'Copy as markdown');
    const hide = res.hideable ? h('label', {class: 'paths-hide', title: 'Steer paths around Domain Users, Authenticated Users, Everyone and the built-in admin / operator groups, so only a non-default ACL shows'},
      h('input', {type: 'checkbox', checked: view.hideDefault, onchange: e => { view.hideDefault = e.target.checked; render(container); }}), ' Hide default routes') : null;
    return h('section', {class: 'paths-results'},
      h('div', {class: 'paths-res-head'}, h('div', {class: 'paths-label', text: res.title}),
        h('span', {class: 'paths-res-count', text: `${res.rows.length} finding${res.rows.length === 1 ? '' : 's'}`}), hide, md),
      h('p', {class: 'paths-summary' + (res.empty ? ' paths-empty-sum' : ''), role: 'status', text: res.summary}),
      rows.length ? h('ol', {class: 'paths-rows'}, ...rows) : null,
      res.rows.length > 200 ? h('p', {class: 'paths-muted', text: `+${res.rows.length - 200} more rows`}) : null);
  }

  /* ---- graph canvas ---- */
  function cssVar(name, fallback) {
    const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    return v || fallback;
  }
  /* edge colour by what the step is (EDGE_CAT) - the crown-jewel reads are purple */
  const EDGE_CAT = {GenericAll: 'acl', GenericWrite: 'acl', WriteDacl: 'acl', WriteOwner: 'acl', ForceChangePassword: 'acl',
    Owns: 'acl', AddMember: 'acl', AddSelf: 'acl', AllExtendedRights: 'acl',
    AdminTo: 'admin', HasSession: 'admin', CanRDP: 'admin', CanPSRemote: 'admin', ExecuteDCOM: 'admin', SQLAdmin: 'admin',
    AllowedToDelegate: 'admin', AllowedToAct: 'admin',
    MemberOf: 'struct', Contains: 'struct', GpLink: 'struct',
    DCSync: 'jewel', ReadLAPSPassword: 'jewel', ReadGMSAPassword: 'jewel'};
  /* size by role, not by how many edges a node has */
  function sizeOf(nd, role) {
    if (nd.type === 'Domain') return 56;
    if (nd.isdc) return 48;
    if (role) return 44;
    if (nd.type === 'Computer') return 40;
    if (nd.type === 'User' || nd.type === 'Group') return 36;
    return 32;
  }
  const HC_KEY = 'oscp-atlas-paths-hc';
  const highContrast = () => { try { return localStorage.getItem(HC_KEY) === '1'; } catch (e) { return false; } };
  function palette() {
    if (highContrast()) return {bg: '#000000', ink: '#ffffff', icon: '#ffffff', acl: '#ff5252', admin: '#ffab40', struct: '#d0d0d0', jewel: '#d58cff', target: '#40c4ff', textBg: '#000000'};
    return {bg: '', ink: cssVar('--tx-1', '#222'), icon: cssVar('--tx-1', '#333'), acl: cssVar('--stop', '#b03a30'), admin: '#d9822b',
      struct: cssVar('--line-strong', '#999'), jewel: '#8e44c9', target: '#2f80ed', textBg: cssVar('--s-1', '#fff')};
  }

  function draw(res, o, container) {
    const box = container.querySelector('#paths-cy');
    if (cy) { cy.destroy(); cy = null; }
    if (!box || typeof root.cytoscape !== 'function') return;
    const P = palette();
    box.classList.toggle('paths-hc', highContrast());
    const nodes = new Set(res.highlight);
    if (view.selected >= 0) nodes.add(view.selected);
    if (view.target >= 0) nodes.add(view.target);
    const keep = [...nodes].slice(0, MAX_DRAW), keepSet = new Set(keep);
    const dense = keep.length > 18;
    const hvAccounts = G.highValue();
    const col = new Map(), rowsAt = new Map();
    for (const p of res.paths) p.nodes.forEach((n, k) => { if (!col.has(n) || col.get(n) > k) col.set(n, k); });
    /* depth runs along the longer side: a long chain goes top to bottom
       (the canvas is taller than wide at 960px), a fan-in goes left to right */
    const depth = Math.max(0, ...col.values()) + 1;
    const breadth = Math.max(1, ...[...Array(depth).keys()].map(c => [...col.values()].filter(v => v === c).length));
    const vertical = depth > breadth;
    const pos = n => {
      const c = col.has(n) ? col.get(n) : 0;
      const r = rowsAt.get(c) || 0;
      rowsAt.set(c, r + 1);
      return vertical ? {x: r * 230, y: c * 88} : {x: c * 190, y: r * 85};
    };
    /* which result paths each node / edge belongs to - hovering an edge lights its whole path */
    const inPath = new Map();
    const mark = (key, pi) => { if (!inPath.has(key)) inPath.set(key, []); if (!inPath.get(key).includes(pi)) inPath.get(key).push(pi); };
    res.paths.forEach((p, pi) => { p.nodes.forEach(n => mark('n' + n, pi)); p.steps.forEach(s => mark(`e${s.from}-${s.to}-${s.kind}`, pi)); });

    const els = keep.map(n => {
      const nd = G.nodes[n], role = G.role(n), isOwned = o.set.has(n);
      const icon = A.icons.typeOf(nd);
      const crown = !!role || nd.type === 'Domain' || (nd.type !== 'Group' && hvAccounts.has(n) && !nd.isdc);
      const roast = nd.type === 'User' && nd.hasspn && nd.sam !== 'krbtgt' && nd.enabled !== false;
      const control = isOwned && A.queries.outboundControl(G, n).length > 0;
      const asrep = nd.type === 'User' && nd.asrep && nd.enabled !== false;
      const membership = ['User', 'Computer'].includes(nd.type) && A.queries.nonDefaultGroups(G, n).length > 0;
      const short = nd.type === 'Group' ? String(nd.name || '').split('@')[0] : G.label(n);
      const second = nd.isdc ? 'Domain Controller' : nd.type === 'Domain' ? 'Domain'
        : role && role.toLowerCase() !== short.toLowerCase() ? role : '';
      const label = short + (second ? '\n' + second : '');
      const cls = [res.paths.length && vertical ? 'lbl-right' : '', nd.type.toLowerCase(), icon, isOwned ? 'owned' : '', crown ? 'crown' : '', roast ? 'roast' : '',
        control ? 'signal-control' : '', asrep ? 'signal-asrep' : '', membership ? 'signal-membership' : '',
        nd.enabled === false ? 'disabled' : '', n === view.target ? 'target' : '', n === view.selected ? 'sel' : ''].filter(Boolean).join(' ');
      return {group: 'nodes', classes: cls, position: res.paths.length ? pos(n) : undefined,
        data: {id: 'n' + n, idx: n, label, short: label, full: nd.type === 'Group' || nd.type === 'Domain' ? (nd.name || label) + (second ? '\n' + second : '') : label,
          size: sizeOf(nd, role), paths: inPath.get('n' + n) || [],
          img: A.icons.uri({type: icon, color: P.icon, owned: isOwned, crown, key: roast, control, asrep, membership, disabled: nd.enabled === false})}};
    });
    const seen = new Set();
    for (const p of res.paths) for (const s of p.steps) {
      const id = `e${s.from}-${s.to}-${s.kind}`;
      if (seen.has(id) || !keepSet.has(s.from) || !keepSet.has(s.to)) continue;
      seen.add(id);
      els.push({group: 'edges', classes: EDGE_CAT[s.kind] || 'struct',
        data: {id, source: 'n' + s.from, target: 'n' + s.to, kind: s.kind, from: s.from, to: s.to, paths: inPath.get(id) || []}});
    }
    // Let the browser scroll the page when the pointer is over the graph.
    // Keep pinch zoom available to trackpads that send Ctrl+wheel events.
    box.addEventListener('wheel', event => {
      if (!event.ctrlKey) event.stopImmediatePropagation();
    }, {capture: true, passive: true});
    const edgeCol = c => ({selector: 'edge.' + c, style: {'line-color': P[c], 'target-arrow-color': P[c]}});
    cy = root.cytoscape({
      container: box, elements: els, wheelSensitivity: 0.3, minZoom: 0.2, maxZoom: 3,
      textureOnViewport: true, hideEdgesOnViewport: keep.length > 200,
      layout: res.paths.length ? {name: 'preset', fit: true, padding: 34} : {name: 'grid', fit: true, padding: 34, avoidOverlap: true},
      style: [
        {selector: 'node', style: {'label': 'data(label)', 'font-size': 12, 'color': P.ink, 'text-valign': 'bottom', 'text-margin-y': 5,
          'width': 'data(size)', 'height': 'data(size)', 'shape': 'ellipse', 'background-opacity': 0, 'background-image': 'data(img)',
          'background-fit': 'contain', 'background-clip': 'none', 'border-width': 0, 'text-wrap': 'wrap', 'text-max-width': 160,
          'text-justification': 'center', 'text-background-color': P.textBg, 'text-background-opacity': highContrast() ? 0.8 : 0, 'text-background-padding': 1}},
        {selector: 'node.crown, node.dc, node.domain', style: {'font-weight': 700}},
        /* a chain runs top to bottom: labels sit to the right, clear of the edges */
        {selector: 'node.lbl-right', style: {'text-valign': 'center', 'text-halign': 'right', 'text-margin-x': 8, 'text-margin-y': 0, 'text-justification': 'left'}},
        {selector: 'node.disabled', style: {'opacity': 0.6}},
        {selector: 'node.target', style: {'border-width': 3, 'border-color': P.target, 'border-opacity': 1}},
        {selector: 'node.sel', style: {'border-width': 2, 'border-style': 'dashed', 'border-color': cssVar('--brand-bright', '#c08c16')}},
        {selector: 'node.target.sel', style: {'border-width': 3, 'border-style': 'solid', 'border-color': P.target}},
        {selector: 'edge', style: {'width': 2.5, 'line-color': P.struct, 'target-arrow-color': P.struct, 'target-arrow-shape': 'triangle',
          'curve-style': 'bezier', 'arrow-scale': 1.2, 'label': 'data(kind)', 'font-size': 10, 'color': P.ink, 'text-opacity': 0,
          'text-background-color': P.textBg, 'text-background-opacity': 0, 'text-background-padding': 2, 'text-rotation': 'autorotate'}},
        edgeCol('acl'), edgeCol('admin'), edgeCol('struct'), edgeCol('jewel'),
        {selector: 'edge.hl, edge.on', style: {'text-opacity': 1, 'text-background-opacity': 0.9, 'width': 4}},
        {selector: '.dim', style: {'opacity': 0.18}},
      ]});
    if (dense) { cy.zoom(1); cy.center(cy.nodes()[0]); }
    /* hover an edge: its whole path lights up, the rest dims */
    cy.on('mouseover', 'edge', e => {
      const ps = e.target.data('paths');
      if (!ps.length) { e.target.addClass('hl'); return; }
      cy.elements().forEach(x => { const on = (x.data('paths') || []).some(pi => ps.includes(pi)); x.toggleClass('hl', on && x.isEdge()); x.toggleClass('dim', !on); });
    });
    cy.on('mouseout', 'edge', () => cy.elements().removeClass('hl dim'));
    /* groups and the domain: the short name on the canvas, the full one on hover */
    cy.on('mouseover', 'node', e => e.target.data('label', e.target.data('full')));
    cy.on('mouseout', 'node', e => e.target.data('label', e.target.data('short')));
    cy.on('tap', 'node', e => { view.selected = e.target.data('idx'); render(container); });
    cy.on('tap', 'edge', e => {
      const d = e.target.data(), nx = A.queries.NEXT[d.kind];
      host().notify(`${G.label(d.from)} → ${d.kind} → ${G.label(d.to)}` + (nx ? (nx.card ? ` · open: ${nx.label}` : ` · ${nx.hint}`) : ''));
      e.target.addClass('on');
    });
    if (nodes.size > MAX_DRAW) host().notify(`Paths: drawing ${MAX_DRAW} of ${nodes.size} nodes - the list below has them all`);
  }

  /* ---- Loot <-> Paths ----
     leafFor(cred): {node, cost, crown, via, crackFirst} when that cred's account
     has a path to Domain Admin, else null. crown names why the account already
     holds the domain ('' when it still has hops to walk). Loot draws 👑 / 🎯.
     openFor(cred): select its account and run "from here to Domain Admins";
     false when the account is not in the imported graph. */
  function leafFor(c) {
    if (!G) return null;
    const i = G.accountOf(c);
    if (i < 0) return null;
    if (!toDA) toDA = G.reach(G.takeover());
    const d = toDA.dist[i];
    if (d === Infinity) return null;
    /* crown: the account already holds the domain - its route is group
       membership only (into Domain / Enterprise Admins), or membership then one
       direct takeover edge (DCSync, or GenericAll / AllExtendedRights on the
       domain, or AdminTo a DC), or it is a DC's own machine account */
    const kinds = [];
    let x = i, guard = 0;
    while (toDA.dist[x] > 0 && toDA.next[x] >= 0 && guard++ < 64) { kinds.push(G.kinds[toDA.nextK[x]]); x = toDA.next[x]; }
    const last = kinds[kinds.length - 1], head = kinds.slice(0, -1);
    const tn = G.nodes[x] || {};
    let crown = '';
    if (!kinds.length) crown = tn.isdc ? 'a domain controller account (DCSync)' : 'a takeover principal';
    else if (kinds.every(k => k === 'MemberOf')) crown = 'member of ' + (G.role(x) || G.label(x));
    else if (head.every(k => k === 'MemberOf')) {
      if (last === 'DCSync') crown = 'can DCSync the domain';
      else if ((last === 'GenericAll' || last === 'AllExtendedRights') && tn.type === 'Domain') crown = `${last} on the domain (DCSync)`;
      else if (last === 'AdminTo' && tn.isdc) crown = 'local admin on DC ' + G.label(x);
    }
    return {node: i, cost: d, crown, via: kinds, crackFirst: A.graph.CRACK_ONLY.has(String(c.kind || c.type || '').toLowerCase())};
  }
  function openFor(c) {
    if (!G) return false;
    const i = G.accountOf(c);
    if (i < 0) return false;
    view.selected = i; view.target = -1; view.edge = null;
    view.adhoc = fromHereToDA(i);
    return true;
  }

  const api = {render, SESSION_BANNER, leafFor, openFor, markdown: () => markdown(),
    nodeClasses: () => (cy ? cy.nodes().map(n => ({label: n.data('label'), full: n.data('full'), size: n.data('size'), classes: n.classes()})) : []),
    edgeClasses: () => (cy ? cy.edges().map(e => ({kind: e.data('kind'), classes: e.classes(), color: e.style('line-color')})) : []),
    png: () => (cy ? cy.png({output: 'base64uri', bg: '#ffffff', full: true, scale: 1}) : null),
    cy: () => cy, HC_KEY, setHighContrast: on => { try { localStorage.setItem(HC_KEY, on ? '1' : '0'); } catch (e) { /* ignore */ } },
    ensure: () => fetchGraph(), ready: () => fetched, hasGraph: () => !!G,
    /* the top HIGH Next Move, for the card tabs' loose-ends strip (works with no graph too) */
    topNext: () => (A.nextUi ? A.nextUi.top({G, owned: G ? owned() : null}) : null),
    /* for tests and Loot: the current graph, owned set, and a direct import */
    graph: () => G, owned: () => (G ? owned() : null),
    drawn: () => (cy ? {nodes: cy.nodes().length, edges: cy.edges().length} : null), importParsed: async p => { await storeGraph(p); setGraph(p); fetched = true; },
    reset: () => { parsed = null; G = null; fetched = false; }};
  (root.AtlasPaths = root.AtlasPaths || {}).ui = api;
})(typeof window !== 'undefined' ? window : globalThis);
