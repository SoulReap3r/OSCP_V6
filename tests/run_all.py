#!/usr/bin/env python3
"""Run every Atlas test in parallel and end on ONE verdict line.

    python3 tests/run_all.py                 # check.py, paths unit tests, every browser suite, phase2
    python3 tests/run_all.py --affected      # only the suites the branch's changes can break
    python3 tests/run_all.py -k loot smb     # suites whose name contains loot or smb
    python3 tests/run_all.py --list          # print what would run, run nothing

Why: `make test-browser` ran ~25 Playwright suites one after another against
one shared server (8+ minutes), so sessions skipped it or backgrounded it, and
a backgrounded run was once reported finished while it was still going. Here
every suite gets its OWN throwaway server and data dir, so suites run side by
side without sharing state.json, and the run ends with a line that is either
`VERIFY PASS` or `VERIFY FAIL` - nothing in between to misread.

A suite that fails in the parallel run is rerun once on its own. Passing the
second time marks it FLAKY (reported, not fatal); failing again is a FAIL.
Full logs: /tmp/atlas-verify-<worktree>/<suite>.log. Suite timings are kept in
~/.cache/atlas-verify/times.json so the slowest suites start first.

Never touches :8444 or :8443. test_v4_acceptance.py (hardcoded to the deployed
:8444 and the user's live state) is not run here on purpose.
"""
import argparse, concurrent.futures as cf, json, os, re, shutil, signal, socket
import subprocess, sys, tempfile, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PW = os.environ.get('ATLAS_PW', '/home/mark/.venvs/atlas-pw/bin/python')
TIMES = os.path.expanduser('~/.cache/atlas-verify/times.json')
LOGDIR = f'/tmp/atlas-verify-{os.path.basename(ROOT)}'
BASE = os.environ.get('ATLAS_BASE', 'v10')
SUITE_TIMEOUT = 600
# A heavy suite renders every card (~94k DOM nodes): its renderer reached 2.1 GB
# RSS and the kernel OOM-killed it when three ran beside another session's
# tests, and again with just two of them (phase2 + postex) on an idle 6-core /
# 11 GB box, load 24 (2026-12-16). So: one heavy at a time, a memory check per launch.
HEAVY_SECS = 100                                  # a suite this slow (recorded) counts as heavy
HEAVY_MAX = int(os.environ.get('ATLAS_HEAVY_MAX', 1))
MEM_NEED = {True: 3_000_000, False: 1_200_000}    # kB of MemAvailable to launch a heavy / light suite
SLOT_DIR = '/tmp/atlas-test-slots'


class BoxSlots:
    """Box-wide cap on test browsers, shared by every session's run_all.py via
    flock'd slot files. A slot is freed by the kernel if the run dies."""
    def __init__(self):
        self.n = int(os.environ.get('ATLAS_TEST_SLOTS', 4))
        os.makedirs(SLOT_DIR, exist_ok=True)

    def take(self):
        import fcntl
        while True:
            for i in range(self.n):
                f = open(os.path.join(SLOT_DIR, f'slot-{i}.lock'), 'w')
                try:
                    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    return f
                except OSError:
                    f.close()
            time.sleep(1)

    def give(self, f):
        f.close()


def mem_available():
    try:
        for line in open('/proc/meminfo'):
            if line.startswith('MemAvailable:'):
                return int(line.split()[1])
    except OSError:
        pass
    return 1 << 40

# A change to any of these can break any suite: run them all.
EVERYTHING = {'app.js', 'style.css', 'index.html', 'server.py', 'tests/pw.py',
              'custom-methodology.js', 'build-curriculum.py', 'tests/run_all.py'}
# Suites that read the whole curriculum (counts, gating, tokens, tab order):
# any curriculum.json change runs them, plus the suites that name a changed card.
CONTENT_CORE = {'test_instances_and_gating.py', 'test_decision_paths.py',
                'test_substitution_tokens.py', 'test_exam_rules.py',
                'test_tab_sections.py', 'test_postex_workflow.py'}


def pw_suites():
    """The browser suites, from the Makefile's PW_TESTS - one list, kept there."""
    mk = open(os.path.join(ROOT, 'Makefile')).read()
    m = re.search(r'^PW_TESTS\s*:=(.*?)(?=^\S)', mk, re.S | re.M)
    return re.findall(r'tests/(test_\w+\.py)', m.group(1)) if m else []


def sh(cmd, **kw):
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, **kw)


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def changed_files():
    base = sh(['git', 'merge-base', 'HEAD', BASE]).stdout.strip() or BASE
    files = set(sh(['git', 'diff', '--name-only', base]).stdout.split())
    files |= set(sh(['git', 'ls-files', '--others', '--exclude-standard']).stdout.split())
    return base, files


def changed_card_ids(base):
    """Card ids whose JSON differs between the merge base and the working tree."""
    old = sh(['git', 'show', f'{base}:curriculum.json'])
    if old.returncode:
        return None
    try:
        a = {c['id']: c for c in json.loads(old.stdout)}
        b = {c['id']: c for c in json.load(open(os.path.join(ROOT, 'curriculum.json')))}
    except (ValueError, KeyError):
        return None
    return {i for i in a.keys() | b.keys() if a.get(i) != b.get(i)}


def affected(suites):
    """(suites to run, run paths unit tests?, run phase2?, why) for the branch's changes."""
    base, files = changed_files()
    why, pick = [], set()
    if files & EVERYTHING:
        return suites, True, True, [f'{", ".join(sorted(files & EVERYTHING))} changed: everything']
    src = {s: open(os.path.join(HERE, s)).read() for s in suites}
    for f in files:
        name = os.path.basename(f)
        if f.startswith('tests/') and name in src:
            pick.add(name); why.append(f'{name} itself changed')
    paths = any(f.startswith('paths/') or f.startswith('tests/paths/') or
                f.startswith('tests/fixtures/') or f.startswith('vendor/') for f in files)
    if paths:
        hit = {s for s, t in src.items() if 'paths' in t.lower() or 'Paths' in t}
        pick |= hit; why.append(f'paths/ changed: {len(hit)} suites that open the Paths tab')
    if 'curriculum.json' in files:
        ids = changed_card_ids(base)
        if ids is None:
            pick |= set(suites); why.append('curriculum.json unreadable vs base: everything')
        else:
            hit = {s for s, t in src.items() if any(i in t for i in ids)}
            pick |= hit | (CONTENT_CORE & set(suites))
            why.append(f'{len(ids)} cards changed ({", ".join(sorted(ids)[:6])}{"..." if len(ids) > 6 else ""}): '
                       f'{len(hit)} suites name them + {len(CONTENT_CORE)} content-core suites')
    if not why:
        why.append('no app/content/test change vs ' + BASE + ': check.py only')
    # phase2 (selenium, ~5 min) covers app behaviour, not card content: only an
    # app/server change (the EVERYTHING branch above) runs it
    return [s for s in suites if s in pick], paths, False, why


def wait_up(url, proc, secs=15):
    end = time.time() + secs
    while time.time() < end:
        if proc.poll() is not None:
            return False
        try:
            urllib.request.urlopen(url, timeout=1).read(64)
            return True
        except OSError:
            time.sleep(0.15)
    return False


def run_browser(suite):
    """One suite on its own server + data dir + TMPDIR. Returns a result dict."""
    t0 = time.time()
    data = tempfile.mkdtemp(prefix='atlas-v-')
    port = free_port()
    url = f'http://127.0.0.1:{port}/'
    srv = subprocess.Popen([sys.executable, '-I', 'server.py', '--bind', '127.0.0.1',
                            '--port', str(port), '--data', data], cwd=ROOT,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        if not wait_up(url, srv):
            return dict(name=suite, rc=99, out='test server did not start', secs=time.time() - t0)
        env = dict(os.environ, ATLAS_URL=url, TMPDIR=data, ATLAS_SHOTS=os.path.join(data, 'shots'))
        py = PW if suite != 'test_v4_phase2.py' else sys.executable
        try:
            p = subprocess.run([py, os.path.join('tests', suite)], cwd=ROOT, env=env,
                               capture_output=True, text=True, timeout=SUITE_TIMEOUT)
            rc, out = p.returncode, p.stdout + p.stderr
        except subprocess.TimeoutExpired as e:
            so = e.stdout.decode(errors='replace') if isinstance(e.stdout, bytes) else (e.stdout or '')
            rc, out = 98, f'{so}\nTIMEOUT after {SUITE_TIMEOUT}s'
        return dict(name=suite, rc=rc, out=out, secs=time.time() - t0)
    finally:
        try:
            os.killpg(srv.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        srv.wait(timeout=5)
        shutil.rmtree(data, ignore_errors=True)


def run_cmd(name, cmd):
    t0 = time.time()
    p = sh(cmd, timeout=SUITE_TIMEOUT)
    return dict(name=name, rc=p.returncode, out=p.stdout + p.stderr, secs=time.time() - t0)


def counts(out):
    """'N passed, M failed' from pw.py / phase2, or node --test's # pass / # fail."""
    m = re.findall(r'(\d+) passed, (\d+) failed', out)
    if m:
        return int(m[-1][0]), int(m[-1][1])
    p, f = re.search(r'^(?:#|ℹ) pass (\d+)', out, re.M), re.search(r'^(?:#|ℹ) fail (\d+)', out, re.M)
    if p:
        return int(p.group(1)), int(f.group(1)) if f else 0
    return len(re.findall(r'^\s*PASS\b', out, re.M)), len(re.findall(r'^\s*FAIL\b', out, re.M))


def failure_lines(out, n=8):
    lines = [l.rstrip() for l in out.splitlines()
             if re.match(r'\s*(FAIL|not ok|✖|TIMEOUT|\S+Error:)', l) or 'FAIL ' in l[:12]
             or re.match(r'\s*File ".*/tests/test_\w+\.py", line', l)]
    if not lines:
        lines = out.strip().splitlines()[-n:]
    return lines[:n]


def env_skip(r):
    """phase2 needs chromedriver, which cannot start inside some sandboxes - that is the box, not the change."""
    return r['name'] == 'test_v4_phase2.py' and r['rc'] and re.search(
        r'SessionNotCreated|chromedriver.*(unexpectedly|exited)|DevToolsActivePort', r['out'])


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('-j', '--jobs', type=int, default=max(2, min(6, (os.cpu_count() or 4) - 2)))
    ap.add_argument('--affected', action='store_true', help='only what the branch changes can break')
    ap.add_argument('-k', nargs='+', metavar='TEXT', help='only suites whose file name contains TEXT')
    ap.add_argument('--no-phase2', action='store_true', help='skip the selenium phase2 suite')
    ap.add_argument('--list', action='store_true')
    a = ap.parse_args()

    suites, paths_unit, phase2 = pw_suites(), True, not a.no_phase2
    why = ['full run']
    if a.affected:
        suites, paths_unit, p2, why = affected(suites)
        phase2 = phase2 and p2
    if a.k:
        suites = [s for s in suites if any(k in s for k in a.k)]
        paths_unit = paths_unit and any(k in 'paths' for k in a.k)
        phase2 = phase2 and any(k in 'test_v4_phase2.py' for k in a.k)
        why = [f'-k {" ".join(a.k)}']
    jobs = list(suites) + (['test_v4_phase2.py'] if phase2 else [])
    for w in why:
        print(f'scope  {w}')
    print(f'plan   check.py' + (' + paths unit tests' if paths_unit else '') +
          f' + {len(jobs)} browser suites, {a.jobs} at a time')
    if a.list:
        print('\n'.join('       ' + j for j in jobs))
        return 0

    os.makedirs(LOGDIR, exist_ok=True)
    for f in os.listdir(LOGDIR):
        os.remove(os.path.join(LOGDIR, f))
    t0 = time.time()

    # Static gate first: a broken curriculum.js or schema makes every browser suite noise.
    for name, cmd in [('node --check', ['node', '--check', 'app.js']),
                      ('build', [sys.executable, '-I', 'build-curriculum.py']),
                      ('check.py', [sys.executable, '-I', 'check.py'])] + (
                     # before the browsers: rules.test.js times itself (<50 ms) and fails under load
                     [('paths unit (node --test)', ['bash', '-c', 'node --test tests/paths/*.test.js'])]
                     if paths_unit else []):
        r = run_cmd(name, cmd)
        if r['rc'] and name.startswith('paths'):   # its timing test is load-sensitive: one retry
            time.sleep(3); r = run_cmd(name, cmd)
        if r['rc']:
            print(f'FAIL   {name}\n' + '\n'.join('         ' + l for l in failure_lines(r['out'], 20)))
            print(f'\nVERIFY FAIL  static gate ({name}) - browser suites not run')
            return 1
    print(f'ok     static gate: node --check, build, check.py' + (', paths unit' if paths_unit else '') +
          f' ({time.time() - t0:.0f}s)')

    try:
        times = json.load(open(TIMES))
    except (OSError, ValueError):
        times = {}
    jobs.sort(key=lambda s: -times.get(s, 60))

    results = []
    def report(r, tag=None):
        p, f = counts(r['out'])
        tag = tag or ('PASS' if r['rc'] == 0 else 'SKIP' if env_skip(r) else 'FAIL')
        r['tag'] = tag
        print(f'{tag:6} {r["name"]:34} {p:4} ok {f:3} fail  {r["secs"]:5.0f}s', flush=True)
        if tag == 'FAIL':
            print('\n'.join('         ' + l for l in failure_lines(r['out'])), flush=True)
            if re.search(r'Target crashed|tab crashed', r['out']):
                print('         (the browser tab died - usually the OOM killer: journalctl -k | grep -i oom)', flush=True)
        open(os.path.join(LOGDIR, r['name'] + '.log'), 'w').write(r['out'])

    # Dispatch: at most a.jobs suites from this run, at most HEAVY_MAX heavy
    # ones, a launch only while MemAvailable covers MEM_NEED, and a box-wide
    # slot from BoxSlots so two sessions' runs together never put more than
    # ATLAS_TEST_SLOTS browsers on the box.
    heavy = lambda s: s == 'test_v4_phase2.py' or times.get(s, 0) >= HEAVY_SECS
    queue, running = list(jobs), {}
    slots = BoxSlots()
    ex = cf.ThreadPoolExecutor(a.jobs + 1)
    def launch(s):
        slot = slots.take()
        try:
            return run_browser(s)
        finally:
            slots.give(slot)
    try:
        while queue or running:
            nheavy = sum(1 for s in running.values() if s and heavy(s))
            nbrow = sum(1 for s in running.values() if s)
            # the memory check never stops the FIRST browser: a run always moves
            while queue and nbrow < a.jobs:
                free = mem_available() if nbrow else 1 << 40
                pick = next((s for s in queue if (not heavy(s) or nheavy < HEAVY_MAX)
                             and free > MEM_NEED[heavy(s)]), None)
                if pick is None:
                    break
                queue.remove(pick); running[ex.submit(launch, pick)] = pick
                nbrow += 1; nheavy += heavy(pick)
                time.sleep(1.5)   # let it allocate before the next memory reading
            if not running:
                continue
            done, _ = cf.wait(list(running), timeout=2, return_when=cf.FIRST_COMPLETED)
            for fu in done:
                running.pop(fu)
                r = fu.result(); report(r); results.append(r)
    except KeyboardInterrupt:
        for fu in running:
            fu.cancel()
        ex.shutdown(wait=False, cancel_futures=True)
        print('\nVERIFY FAIL  interrupted'); return 130
    ex.shutdown()

    # A suite that failed alongside others gets one solo rerun: passing alone = FLAKY.
    for r in [r for r in results if r['tag'] == 'FAIL' and r['name'].startswith('test_')]:
        print(f'rerun  {r["name"]} alone ...', flush=True)
        r2 = run_browser(r['name'])
        if r2['rc'] == 0:
            r['tag'] = 'FLAKY'; print(f'FLAKY  {r["name"]} passed alone - failed only under parallel load')
        else:
            report(r2)

    for r in results:
        if r['tag'] in ('PASS', 'FLAKY') and r['name'].startswith('test_'):
            # smoothed, so one run on a loaded box does not reclassify a suite as heavy
            old = times.get(r['name'])
            times[r['name']] = round(r['secs'] if old is None else (old + r['secs']) / 2, 1)
    os.makedirs(os.path.dirname(TIMES), exist_ok=True)
    json.dump(times, open(TIMES, 'w'), indent=1)

    fails = [r['name'] for r in results if r['tag'] == 'FAIL']
    flaky = [r['name'] for r in results if r['tag'] == 'FLAKY']
    skips = [r['name'] for r in results if r['tag'] == 'SKIP']
    checks = sum(counts(r['out'])[0] for r in results)
    head = (f'{len(results)} jobs, {checks} checks passed, {time.time() - t0:.0f}s, '
            f'logs {LOGDIR}')
    extra = ''.join([f'; flaky: {", ".join(flaky)}' if flaky else '',
                     f'; skipped (chromedriver cannot start here - the environment): {", ".join(skips)}' if skips else ''])
    if fails:
        print(f'\nVERIFY FAIL  {len(fails)} failed: {", ".join(fails)}  ({head}{extra})')
        return 1
    print(f'\nVERIFY PASS  {head}{extra}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
