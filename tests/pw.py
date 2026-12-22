"""Shared Playwright harness for the Atlas browser suites.

Why a venv and a system browser: Kali's python3-playwright ships a 1.55 Python
package against a 1.38 Node driver, which dies with KeyError: 'deviceDescriptors'
before a browser is ever launched. /home/mark/.venvs/atlas-pw holds a matched
pair. We point it at /usr/bin/chromium with executable_path rather than running
`playwright install`, so no second browser is downloaded to sit beside the one
already on the box.

Each suite gets a live page, a js() that takes an optional argument, DOM
helpers, a chk() that tallies, and a console-error list that excludes /api/state
409s - those are the server's own conflict merge answering a test that
overwrote state wholesale, not a fault on the page.
"""
import os, sys, contextlib
from playwright.sync_api import sync_playwright

URL = os.environ.get('ATLAS_URL', 'http://127.0.0.1:8897/')
CHROME = os.environ.get('ATLAS_CHROME', '/usr/bin/chromium')


class Checks:
    def __init__(self):
        self.ok = self.fail = 0

    def __call__(self, name, cond, extra=''):
        if cond:
            self.ok += 1
            print(f'  PASS  {name}' + (f' :: {extra}' if extra else ''))
        else:
            self.fail += 1
            print(f'  FAIL  {name}' + (f' :: {extra}' if extra else ''))

    def finish(self):
        print(f'\n{self.ok} passed, {self.fail} failed')
        sys.exit(1 if self.fail else 0)


_PRE = """async()=>{
  try{if(typeof pendingWrite!=='undefined'&&pendingWrite)await pendingWrite}catch(e){}
  window.__atlasPrev=typeof state==='undefined'?null:state}"""
_POST = """()=>{
  try{
    if(typeof state!=='object'||!state||state===window.__atlasPrev||state.revision!==undefined)return;
    const x=new XMLHttpRequest();x.open('GET','api/state',false);x.send();
    const s=(JSON.parse(x.responseText)||{}).state;
    state.revision=(s&&s.revision)||0;
  }catch(e){}}"""


@contextlib.contextmanager
def atlas(width=1400, height=1500, settle=2500):
    errors = []
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=CHROME, args=['--no-sandbox'])
        page = browser.new_page(viewport={'width': width, 'height': height})
        def _console(m):
            if m.type != 'error':
                return
            # A console error for a network response carries the URL in
            # m.location, not in the text, so both have to be looked at.
            where = (m.location or {}).get('url', '')
            if '/api/state' in where or '/api/state' in m.text or '409' in m.text:
                return
            errors.append(f'{m.text[:160]} @ {where[:80]}')
        page.on('console', _console)
        page.on('pageerror', lambda e: errors.append(str(e)[:200]))
        page.goto(URL)
        page.wait_for_timeout(settle)

        def js(script, arg=None):
            # NOTE: the script is interpolated into an f-string below, so a
            # backslash escape that Python recognises (\b, \n, \t) is consumed
            # before the browser ever sees it. Write browser-side regexes
            # without them, or double the backslash twice over.
            # Suites are written against `arguments[0]`, the way the selenium
            # ones were, so wrap rather than rewrite every call site.
            # A suite that assigns a whole new `state` drops the server revision
            # the page was holding. The server then answers the save with 409 and
            # the page merges the old workspaces back in, which is right for two
            # tabs and wrong for a test that means "start from exactly this".
            # So: let any write in flight finish, run the script, and if it
            # swapped the state object, hand the new one the current revision.
            page.evaluate(_PRE)
            try:
                return page.evaluate(f'(arguments_0)=>{{const arguments=[arguments_0];'
                                     f'return (()=>{{{script}}})()}}', arg)
            finally:
                try:
                    page.evaluate(_POST)
                except Exception:
                    pass          # the script navigated away: nothing to adopt

        def qsa(sel):
            return page.query_selector_all(sel)

        def texts(sel):
            return [e.inner_text() for e in page.query_selector_all(sel)]

        def attrs(sel, name):
            return [e.get_attribute(name) for e in page.query_selector_all(sel)]

        try:
            yield page, js, qsa, texts, attrs, errors
        finally:
            browser.close()
