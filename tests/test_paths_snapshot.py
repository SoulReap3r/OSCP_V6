#!/usr/bin/env python3
"""Atlas Paths icons: a pixel snapshot of the fixture lab's Owned -> DA path
against a baseline PNG (catches an accidental icon / style regression), and
500 drawn nodes staying smooth.

    UPDATE_SNAPSHOT=1 ... tests/test_paths_snapshot.py   # after a deliberate visual change

The comparison runs in the page: both PNGs are decoded onto canvases and a
pixel counts as changed when a channel moves by more than 48; up to 0.5% of
pixels may change (anti-aliasing), more fails."""
import base64, io, json, os, sys, zipfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pw import atlas, Checks

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, 'fixtures', 'paths-ce.zip')
BASE = os.path.join(HERE, 'fixtures', 'paths-snapshot.png')
SCRATCH = os.environ.get('TMPDIR', '/tmp')


def big_zip():
    """500 users with PASSWD_NOTREQD: the password-not-required query draws all 500"""
    out = os.path.join(SCRATCH, 'paths-500.zip')
    d = 'S-1-5-21-77-'
    users = [{'ObjectIdentifier': d + str(2000 + i), 'PrimaryGroupSID': d + '513',
              'Properties': {'name': f'U{i}@BIG.LOCAL', 'samaccountname': f'u{i}', 'enabled': True, 'passwordnotreqd': True,
                             'hasspn': i % 25 == 0}} for i in range(500)]
    groups = [{'ObjectIdentifier': d + '513', 'Properties': {'name': 'DOMAIN USERS@BIG.LOCAL'}},
              {'ObjectIdentifier': 'S-1-5-21-77', 'Properties': {'name': 'BIG.LOCAL'}}]
    with zipfile.ZipFile(out, 'w') as z:
        z.writestr('1_users.json', json.dumps({'meta': {'type': 'users', 'version': 6}, 'data': users}))
        z.writestr('1_groups.json', json.dumps({'meta': {'type': 'groups', 'version': 6}, 'data': groups[:1]}))
        z.writestr('1_domains.json', json.dumps({'meta': {'type': 'domains', 'version': 6}, 'data': groups[1:]}))
    return out


chk = Checks()
with atlas(960, 1400) as (page, js, qsa, texts, attrs, errors):
    js("""state={version:2,active:0,workspaces:[{...fresh('MS01'),target:'10.0.0.5',domain:'corp.local',role:'member'}],
          loot:{creds:[{user:'celia.almeda',secret:'31d6cfe0d16ae931b73c59d7e0c089c0',kind:'ntlm',scope:'domain',domain:'CORP'}],flags:[]},
          domainChecks:{},credVal:{},paths:{enabled:true}};save();fields();applyTheme('light');
          localStorage.setItem('oscp-atlas-paths-hc','0');setPage('paths')""")
    page.wait_for_function("document.querySelector('#paths-body .paths-import')", timeout=10000)
    page.set_input_files('#paths-body .paths-fresh ~ input[type=file], #paths-body input[type=file]', FIX)
    page.wait_for_function("document.querySelector('.paths-results')", timeout=10000)
    js("document.querySelector('.paths-qselect').value='owned-to-da';document.querySelector('.paths-qselect').dispatchEvent(new Event('change'))")
    page.wait_for_timeout(800)
    png = js("return AtlasPaths.ui.png()")
    chk('the canvas exports a PNG', bool(png) and png.startswith('data:image/png;base64,'))
    if os.environ.get('UPDATE_SNAPSHOT') or not os.path.exists(BASE):
        open(BASE, 'wb').write(base64.b64decode(png.split(',', 1)[1]))
        print(f'  NOTE  baseline written to {os.path.relpath(BASE, HERE)} - look at it, then commit it')
    base = 'data:image/png;base64,' + base64.b64encode(open(BASE, 'rb').read()).decode()
    diff = js("""const [a,b]=arguments[0];
      const load=u=>new Promise(r=>{const i=new Image();i.onload=()=>r(i);i.src=u});
      return Promise.all([load(a),load(b)]).then(([x,y])=>{
        if(x.width!==y.width||x.height!==y.height)return {size:[x.width,x.height,y.width,y.height]};
        const px=im=>{const c=document.createElement('canvas');c.width=im.width;c.height=im.height;const g=c.getContext('2d');g.drawImage(im,0,0);return g.getImageData(0,0,im.width,im.height).data};
        const p=px(x),q=px(y);let n=0;
        for(let i=0;i<p.length;i+=4)if(Math.max(Math.abs(p[i]-q[i]),Math.abs(p[i+1]-q[i+1]),Math.abs(p[i+2]-q[i+2]))>48)n++;
        return {changed:n,total:p.length/4};
      })""", [png, base])
    ok = 'changed' in diff and diff['changed'] <= 0.005 * diff['total']
    chk('the Owned -> DA canvas matches the baseline snapshot (<= 0.5% of pixels moved)', ok, str(diff))

    graph = page.locator('#paths-cy')
    graph.scroll_into_view_if_needed()
    bounds = graph.bounding_box()
    chk('graph fills the laptop width and most of the viewport height',
        bounds['width'] > 850 and bounds['height'] >= 840, str(bounds))
    page.mouse.move(bounds['x'] + bounds['width']/2, bounds['y'] + bounds['height']/2)
    initial_zoom = js('return AtlasPaths.ui.cy().zoom()')
    initial_scroll = js('return window.scrollY')
    page.mouse.wheel(0, -250)
    page.wait_for_function('window.scrollY < ' + str(initial_scroll))
    chk('wheel scrolls past the canvas without changing its scale', js('return AtlasPaths.ui.cy().zoom()') == initial_zoom)
    page.get_by_role('button', name='Zoom out', exact=True).click()
    chk('Zoom out changes graph scale', js('return AtlasPaths.ui.cy().zoom()') < initial_zoom)
    page.get_by_role('button', name='Fit graph', exact=True).click()
    page.set_viewport_size({'width': 1700, 'height': 1124})
    desktop_width = graph.bounding_box()['width']
    chk('desktop canvas spans both sidebar columns', desktop_width >= 0.94 * 1700, f'{desktop_width}px')
    page.get_by_role('button', name='Fit graph', exact=True).click()
    if os.environ.get('ATLAS_GRAPH_SCREENSHOT'):
        page.locator('.paths-graph-panel').screenshot(path=os.environ['ATLAS_GRAPH_SCREENSHOT'])

    page.set_viewport_size({'width': 960, 'height': 1400})

    # ── 500 nodes ──────────────────────────────────────────────────────────────
    js("document.querySelector('.paths-fresh').click()")
    page.set_input_files('#paths-body input[type=file]', big_zip())
    page.wait_for_function("document.querySelector('.paths-head') && document.querySelector('.paths-head').textContent.includes('500 users')", timeout=15000)
    t = js("""const t0=performance.now();const s=document.querySelector('.paths-qselect');s.value='pwnotreqd';s.dispatchEvent(new Event('change'));
             return new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(()=>r(performance.now()-t0))))""")
    drawn = js("return AtlasPaths.ui.drawn()")
    chk('500 nodes drawn (icons cached per kind, not per node)', drawn and drawn['nodes'] == 500 and js("return AtlasPaths.icons.cacheSize()") < 40,
        f'{drawn} cache {js("return AtlasPaths.icons.cacheSize()")}')
    frames = js("""const cy=AtlasPaths.ui.cy();const times=[];let last=performance.now();
      return new Promise(r=>{let k=0;const step=()=>{const now=performance.now();times.push(now-last);last=now;cy.panBy({x:3,y:2});
        if(++k<60)requestAnimationFrame(step);else{times.shift();times.sort((a,b)=>a-b);r({avg:times.reduce((a,b)=>a+b,0)/times.length,p90:times[Math.floor(times.length*.9)]})}};
        requestAnimationFrame(step)})""")
    print(f'  INFO  500 nodes: first draw {t:.0f} ms, panning avg {frames["avg"]:.1f} ms/frame, p90 {frames["p90"]:.1f} ms')
    chk('panning 500 nodes keeps up with the screen (avg frame under 25 ms in headless)', frames['avg'] < 25, str(frames))
    js("fetch('api/paths',{method:'DELETE',headers:apiHeaders()});state.paths={};save()")
    page.wait_for_timeout(300)
    real = [e for e in errors if 'fonts.g' not in e]
    chk('no JS errors', not real, str(real[:3]))
chk.finish()
