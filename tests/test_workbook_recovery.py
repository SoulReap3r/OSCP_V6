"""Run directly with the Atlas Playwright environment. Uses an isolated notebook."""
import sys
import tempfile
import threading
from pathlib import Path

from playwright.sync_api import sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import server


def check(browser, origin):
    def open_tab():
        page = browser.new_page()
        page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(origin)
                   else r.abort())
        page.goto(origin)
        page.wait_for_function("serverSync && syncState === 'saved'")
        return page

    first = open_tab()
    assert first.evaluate("""async () => {
      const a=fresh('A'), b=fresh('B');
      a.target='192.0.2.1'; b.entries.push({type:'Observed',text:'B observation',time:'test'});
      state.workspaces=[a,b];state.active=0;
      const card=data.find(i=>i.scope!=='domain'&&i.commands?.length);
      a.checks[card.id]={status:'working',note:'initial',out:{0:'example output'},
        recordedCommands:{0:'example 192.0.2.1'}};
      save();return await pushServer();
    }""")
    second = open_tab()
    # Two independent browsers start at the same server revision.
    assert second.evaluate("""async () => {
      state.workspaces.reverse();state.active=0;
      Object.values(state.workspaces[1].checks)[0].note='long older text';
      save();return await pushServer()
    }""")
    assert first.evaluate("""async () => {
      Object.values(current().checks)[0].note='corrected';save();
      return await pushServer()
    }""")
    assert first.evaluate("current().name") == "A"
    saved = server.STORE.read()
    a = next(w for w in saved["workspaces"] if w["name"] == "A")
    check = next(iter(a["checks"].values()))
    assert check["note"] == "corrected" and "long older text" in check["noteAlternatives"]
    assert first.evaluate("""() => {
      const reports=state.workspaces.map((_,i)=>{state.active=i;return buildReportDraft().split('## Machines')[1]});
      return reports[0]===reports[1] && reports[0].includes('B observation')
        && reports[0].includes('$ example 192.0.2.1')
        && evidenceCommand({}, {title:'Example',commands:[{cmd:'example $IP'}]},0,state.workspaces.find(w=>w.name==='A'))
           ==='[reconstructed command] $ example 192.0.2.1'
    }""")
    for tab in ("findings", "paths"):
        first.evaluate("""async tab => {
          state.paths={enabled:true};setPage(tab);save();await pushServer()
        }""", tab)
        first.reload()
        first.wait_for_function("p=>page===p && serverSync", arg=tab)
    first.route("**/api/state", lambda r: r.fulfill(status=503,body="offline"))
    assert first.evaluate("async()=>{save();return await pushServer()}") is False
    assert first.evaluate("syncState") == "error"


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory, sync_playwright() as pw:
        server.STORE = server.Store(directory)
        server.TOKEN = ""
        with server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler) as http:
            threading.Thread(target=http.serve_forever, daemon=True).start()
            browser = pw.chromium.launch(executable_path="/usr/bin/chromium")
            try:
                check(browser, "http://127.0.0.1:%s/" % http.server_port)
            finally:
                browser.close()
                http.shutdown()
    print("Passed two-box report, revision conflict, note recovery, tab restore and failed save.")
