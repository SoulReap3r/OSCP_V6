/* Atlas Paths - node icons. Original inline SVG, no icon font, no network:
   each node's picture is one SVG (base icon by type + state badges) turned
   into a data: URI and cached by its combination, so 500 nodes reuse a
   handful of images.

     AtlasPaths.icons.uri({type: 'user', owned: true, crown: false,
       key: true, disabled: false, color: '#e8e2d6'})

   Base icons, 64x64 viewBox, drawn in `color`: user (directory ID card), group (two
   people), computer (monitor), dc (server stack + crown on top), domain
   (globe), ou (folder), gpo (gear), container (box). Badges, so several fit:
   owned = green circle with a tick, bottom-right; crown = red crown, top-
   right (high value); key = orange key, bottom-left (kerberoastable);
   disabled = a grey line across the whole icon. Signal badges: control = red
   outbound arrow, asrep = purple A, membership = blue G. */
(function (root) {
  'use strict';

  const BASE = {
    user: c => `<rect x="5" y="12" width="54" height="40" rx="7" fill="#164868" stroke="#73caff" stroke-width="3"/>`
      + `<circle cx="22" cy="27" r="6" fill="#edf8ff"/><path d="M11 44a11 11 0 0 1 22 0" fill="#edf8ff"/>`
      + `<path d="M38 26h12m-12 9h8" stroke="#9ad9ff" stroke-width="4" stroke-linecap="round"/>`,
    group: c => `<g fill="${c}"><circle cx="43" cy="21" r="8" opacity=".65"/><path d="M34 34q20-7 24 14H40z" opacity=".65"/>`
      + `<circle cx="24" cy="24" r="10"/><path d="M6 54c0-10 7-18 18-18s18 8 18 18z"/></g>`,
    computer: c => `<rect x="7" y="10" width="50" height="34" rx="5" fill="#263c49" stroke="${c}" stroke-width="4"/>`
      + `<path d="M15 33h33" stroke="#79b5cc" stroke-width="3"/><path d="M32 44v9m-12 1h24" fill="none" stroke="${c}" stroke-width="5" stroke-linecap="round"/>`,
    dc: c => `<path d="M18 14l6 6 8-10 8 10 6-6v8H18z" fill="#d4a017"/>`
      + [24, 36, 48].map(y => `<rect x="12" y="${y}" width="40" height="10" rx="2" fill="none" stroke="${c}" stroke-width="3.5"/>`
        + `<circle cx="19" cy="${y + 5}" r="2" fill="${c}"/><rect x="26" y="${y + 4}" width="18" height="2.5" fill="${c}"/>`).join(''),
    domain: c => `<g fill="none" stroke="${c}" stroke-width="3.5"><circle cx="32" cy="32" r="23"/><ellipse cx="32" cy="32" rx="10" ry="23"/><path d="M9 32h46"/></g>`,
    ou: c => `<path d="M6 16a3 3 0 0 1 3-3h15l5 6h26a3 3 0 0 1 3 3v28a3 3 0 0 1-3 3H9a3 3 0 0 1-3-3z" fill="none" stroke="${c}" stroke-width="5" stroke-linejoin="round"/>`,
    gpo: c => `<g fill="${c}">` + [0, 45, 90, 135, 180, 225, 270, 315].map(a => `<rect x="28" y="5" width="8" height="12" rx="1.5" transform="rotate(${a} 32 32)"/>`).join('')
      + `<path fill-rule="evenodd" d="M32 15a17 17 0 1 0 .01 0zM32 25.5a6.5 6.5 0 1 1-.01 0z"/></g>`,
    container: c => `<path d="M32 6l24 12v28L32 58 8 46V18z" fill="none" stroke="${c}" stroke-width="4.5" stroke-linejoin="round"/>`
      + `<path d="M8 18l24 12 24-12M32 30v28" fill="none" stroke="${c}" stroke-width="4.5" stroke-linejoin="round"/>`,
  };
  const BADGE = {
    owned: `<circle cx="50" cy="50" r="12" fill="#1f9d62" stroke="#ffffff" stroke-width="2.5"/><path d="M44 50.5l4.2 4.2 7.8-8.4" fill="none" stroke="#ffffff" stroke-width="3.4" stroke-linecap="round" stroke-linejoin="round"/>`,
    crown: `<path d="M38 15l4.5 4 5.5-8 5.5 8 4.5-4v10H38z" fill="#d23b2f" stroke="#ffffff" stroke-width="1.8" stroke-linejoin="round"/>`,
    key: `<g transform="translate(2 38)"><circle cx="9" cy="12" r="7" fill="none" stroke="#ef8f00" stroke-width="3.5"/><path d="M15 12h12M23 12v5M27 12v4" stroke="#ef8f00" stroke-width="3.5" stroke-linecap="round"/></g>`,
    control: `<circle cx="12" cy="12" r="10" fill="#d23b2f" stroke="#ffffff" stroke-width="2"/><path d="M7 12h9m-4-4 4 4-4 4" fill="none" stroke="#ffffff" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/>`,
    asrep: `<circle cx="12" cy="31" r="9" fill="#8e44c9" stroke="#ffffff" stroke-width="2"/><path d="M8 36l4-10 4 10m-6.5-3h5" fill="none" stroke="#ffffff" stroke-width="1.8" stroke-linejoin="round"/>`,
    membership: `<circle cx="32" cy="8" r="8" fill="#2f80ed" stroke="#ffffff" stroke-width="2"/><path d="M35 5a4 4 0 1 0 1 5h-4" fill="none" stroke="#ffffff" stroke-width="1.8" stroke-linecap="round"/>`,
    disabled: `<path d="M8 8L56 56" stroke="#8a8a8a" stroke-width="5" stroke-linecap="round" opacity=".9"/>`,
  };
  const TYPE_OF = {User: 'user', Group: 'group', Computer: 'computer', Domain: 'domain', OU: 'ou', GPO: 'gpo', Container: 'container'};

  const cache = new Map();
  function svg(o) {
    const base = BASE[o.type] || BASE.container;
    return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64">'
      + base(o.color || '#444444')
      + (o.disabled ? BADGE.disabled : '') + (o.crown && o.type !== 'dc' ? BADGE.crown : '')
      + (o.key ? BADGE.key : '') + (o.control ? BADGE.control : '') + (o.asrep ? BADGE.asrep : '')
      + (o.membership ? BADGE.membership : '') + (o.owned ? BADGE.owned : '') + '</svg>';
  }
  function uri(o) {
    const key = [o.type, o.color, o.owned ? 1 : 0, o.crown ? 1 : 0, o.key ? 1 : 0,
      o.control ? 1 : 0, o.asrep ? 1 : 0, o.membership ? 1 : 0, o.disabled ? 1 : 0].join('|');
    let u = cache.get(key);
    if (!u) { u = 'data:image/svg+xml;utf8,' + encodeURIComponent(svg(o)); cache.set(key, u); }
    return u;
  }
  /* the icon type of a graph node: a DC is a computer with its own icon */
  const typeOf = n => (n.type === 'Computer' && n.isdc ? 'dc' : TYPE_OF[n.type] || 'container');

  const api = {uri, svg, typeOf, TYPES: Object.keys(BASE), cacheSize: () => cache.size};
  if (typeof module === 'object' && module.exports) module.exports = api;
  else (root.AtlasPaths = root.AtlasPaths || {}).icons = api;
})(typeof window !== 'undefined' ? window : globalThis);
