#!/usr/bin/env python3
"""OSCP Atlas server — static files plus a durable state store.

Stdlib only, so a plain Debian LXC needs nothing installed beyond python3.

    python3 server.py                 # 0.0.0.0:8899, data in ./data
    python3 server.py --port 9000 --bind 127.0.0.1 --data /var/lib/oscp-atlas

State lives in ONE json file, written atomically (temp file + os.replace) so
a crash mid-write cannot truncate it. Every write also drops a timestamped
snapshot, keeping the most recent SNAPSHOT_KEEP, which is the corruption
protection a database would otherwise give us.

Set ATLAS_TOKEN to require an X-Atlas-Token header on the API.
"""
import argparse, json, os, shutil, sys, tempfile, threading, time
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

SNAPSHOT_KEEP = 50
SNAPSHOT_MIN_GAP = 120          # seconds between snapshots
MAX_BODY = 32 * 1024 * 1024     # refuse absurd payloads

HERE = os.path.dirname(os.path.abspath(__file__))
TOKEN = os.environ.get('ATLAS_TOKEN', '').strip()

_lock = threading.Lock()
_last_snapshot = 0.0


class Store:
    def __init__(self, data_dir):
        self.dir = data_dir
        self.snap_dir = os.path.join(data_dir, 'snapshots')
        os.makedirs(self.snap_dir, exist_ok=True)
        self.path = os.path.join(data_dir, 'state.json')

    def read(self):
        try:
            with open(self.path, encoding='utf-8') as fh:
                return json.load(fh)
        except FileNotFoundError:
            return None
        except (ValueError, OSError) as exc:
            sys.stderr.write('state.json unreadable (%s); trying newest snapshot\n' % exc)
            return self._newest_snapshot()

    def _newest_snapshot(self):
        try:
            snaps = sorted(os.listdir(self.snap_dir), reverse=True)
        except OSError:
            return None
        for name in snaps:
            try:
                with open(os.path.join(self.snap_dir, name), encoding='utf-8') as fh:
                    return json.load(fh)
            except (ValueError, OSError):
                continue
        return None

    def write(self, obj):
        global _last_snapshot
        blob = json.dumps(obj, ensure_ascii=False, indent=1)
        fd, tmp = tempfile.mkstemp(dir=self.dir, prefix='.state-', suffix='.tmp')
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as fh:
                fh.write(blob)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)       # atomic on POSIX and NTFS
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

        now = time.time()
        if now - _last_snapshot >= SNAPSHOT_MIN_GAP:
            _last_snapshot = now
            stamp = time.strftime('%Y%m%d-%H%M%S', time.localtime(now))
            try:
                shutil.copy2(self.path, os.path.join(self.snap_dir, 'state-%s.json' % stamp))
                self._prune()
            except OSError as exc:
                sys.stderr.write('snapshot failed: %s\n' % exc)

    def _prune(self):
        snaps = sorted(n for n in os.listdir(self.snap_dir) if n.startswith('state-'))
        for name in snaps[:-SNAPSHOT_KEEP]:
            try:
                os.unlink(os.path.join(self.snap_dir, name))
            except OSError:
                pass


STORE = None


def atomic_write(path, text):
    """temp file + fsync + os.replace: a crash never leaves half a file"""
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=d, prefix='.tmp-', suffix='.tmp')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try: os.unlink(tmp)
        except OSError: pass
        raise


# Atlas Paths: the parsed BloodHound graph lives beside state.json, not in it -
# 1-3 MB would ride along on every state save. A named save keeps its own
# copy as saves/<slug>.paths (not .json, so the save list ignores it).
def paths_file():
    return os.path.join(STORE.dir, 'paths.json')


class Handler(SimpleHTTPRequestHandler):
    server_version = 'OSCPAtlas/1.0'

    def __init__(self, *a, **kw):
        super().__init__(*a, directory=HERE, **kw)

    def log_message(self, fmt, *args):
        if self.path.startswith('/api/'):
            sys.stderr.write('%s - %s\n' % (self.address_string(), fmt % args))

    def _json(self, code, payload):
        body = json.dumps(payload).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(body)

    # ---- named notebooks ("challenges") ----
    @staticmethod
    def _slug(name):
        keep = ''.join(ch if (ch.isalnum() or ch in ' -_') else '-' for ch in name).strip()
        return (keep.replace(' ', '_')[:64] or 'unnamed')

    def _saves_dir(self):
        d = os.path.join(STORE.dir, 'saves')
        os.makedirs(d, exist_ok=True)
        return d

    def _list_saves(self):
        out = []
        d = self._saves_dir()
        for fn in sorted(os.listdir(d)):
            if not fn.endswith('.json'):
                continue
            try:
                with open(os.path.join(d, fn), encoding='utf-8') as fh:
                    blob = json.load(fh)
                st = blob.get('state') or {}
                out.append({
                    'slug': fn[:-5],
                    'name': blob.get('name') or fn[:-5],
                    'savedAt': blob.get('savedAt'),
                    'machines': len(st.get('workspaces') or []),
                })
            except (ValueError, OSError):
                continue
        return out

    def _authed(self):
        if not TOKEN:
            return True
        if self.headers.get('X-Atlas-Token', '') == TOKEN:
            return True
        self._json(401, {'error': 'token required'})
        return False

    def end_headers(self):
        # App files change whenever we deploy. Letting browsers cache them means
        # stale JS after an update, so make them revalidate every time; they are
        # a few hundred KB over a LAN.
        path = self.path.split('?')[0]
        if path.endswith(('.html', '.js', '.css', '.json')) or path in ('/', ''):
            self.send_header('Cache-Control', 'no-cache, must-revalidate')
        super().end_headers()

    def _read_body(self, max_len=MAX_BODY):
        try:
            length = int(self.headers.get('Content-Length') or 0)
        except ValueError:
            return None, 'bad length'
        if length <= 0 or length > max_len:
            return None, 'bad length'
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode('utf-8')), None
        except (ValueError, UnicodeDecodeError) as exc:
            return None, 'bad json: %s' % exc

    def do_GET(self):
        path = self.path.split('?')[0]
        if path == '/api/state':
            if not self._authed():
                return
            with _lock:
                state = STORE.read()
            return self._json(200, {'state': state})
        if path == '/api/paths':
            if not self._authed():
                return
            try:
                with open(paths_file(), encoding='utf-8') as fh:
                    return self._json(200, {'paths': json.load(fh)})
            except FileNotFoundError:
                return self._json(200, {'paths': None})
            except (ValueError, OSError) as exc:
                return self._json(500, {'error': 'paths.json unreadable: %s' % exc})
        if path == '/api/health':
            return self._json(200, {'ok': True, 'snapshots': len(os.listdir(STORE.snap_dir))})
        if path == '/api/saves':
            if not self._authed():
                return
            return self._json(200, {'saves': self._list_saves()})
        return super().do_GET()

    def do_PUT(self):
        path = self.path.split('?')[0]

        # ---- Named saves ("challenges") ----
        if path == '/api/saves':
            if not self._authed():
                return
            body, err = self._read_body()
            if err:
                return self._json(400, {'error': err})
            name = (body.get('name') or '').strip()
            if not name:
                return self._json(400, {'error': 'name is required'})
            slug = self._slug(name)
            # Save current live state under this name
            with _lock:
                live = STORE.read() or {}
            blob = {'name': name, 'savedAt': int(time.time() * 1000), 'state': live}
            fp = os.path.join(self._saves_dir(), slug + '.json')
            fd, tmp = tempfile.mkstemp(dir=self._saves_dir(), prefix='.save-', suffix='.tmp')
            try:
                with os.fdopen(fd, 'w', encoding='utf-8') as fh:
                    fh.write(json.dumps(blob, ensure_ascii=False, indent=1))
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp, fp)
            except BaseException:
                try: os.unlink(tmp)
                except OSError: pass
                raise
            # the Paths graph belongs to the lab this save is of
            pf, sp = paths_file(), os.path.join(self._saves_dir(), slug + '.paths')
            with _lock:
                if os.path.exists(pf):
                    shutil.copy2(pf, sp)
                elif os.path.exists(sp):
                    os.unlink(sp)
            return self._json(200, {'ok': True, 'slug': slug, 'name': name})

        if path == '/api/saves/load':
            if not self._authed():
                return
            body, err = self._read_body()
            if err:
                return self._json(400, {'error': err})
            slug = (body.get('slug') or '').strip()
            if not slug:
                return self._json(400, {'error': 'slug is required'})
            fp = os.path.join(self._saves_dir(), slug + '.json')
            try:
                with open(fp, encoding='utf-8') as fh:
                    blob = json.load(fh)
            except FileNotFoundError:
                return self._json(404, {'error': 'save not found'})
            except (ValueError, OSError) as exc:
                return self._json(500, {'error': str(exc)})
            st = blob.get('state')
            if not st or not isinstance(st.get('workspaces'), list):
                return self._json(400, {'error': 'save is corrupt'})
            # Write loaded state as the new live state, with its Paths graph -
            # or none, so another lab's graph never shows up on this one
            with _lock:
                st['revision'] = ((STORE.read() or {}).get('revision') or 0) + 1
                STORE.write(st)
                sp, pf = os.path.join(self._saves_dir(), slug + '.paths'), paths_file()
                if os.path.exists(sp):
                    shutil.copy2(sp, pf)
                elif os.path.exists(pf):
                    os.unlink(pf)
            return self._json(200, {'ok': True, 'state': st, 'name': blob.get('name', slug)})

        if path == '/api/paths':
            if not self._authed():
                return
            body, err = self._read_body()
            if err:
                return self._json(400, {'error': err})
            if not isinstance(body, dict) or body.get('format') != 'atlas-paths' or not isinstance(body.get('nodes'), list):
                return self._json(400, {'error': 'not an Atlas Paths graph'})
            with _lock:
                atomic_write(paths_file(), json.dumps(body, ensure_ascii=False, separators=(',', ':')))
            return self._json(200, {'ok': True, 'nodes': len(body['nodes']), 'edges': len(body.get('edges') or [])})

        if path != '/api/state':
            return self._json(404, {'error': 'not found'})
        if not self._authed():
            return
        incoming, err = self._read_body()
        if err:
            return self._json(400, {'error': err})
        if not isinstance(incoming, dict) or not isinstance(incoming.get('workspaces'), list):
            return self._json(400, {'error': 'not an atlas state'})

        with _lock:
            current = STORE.read()
            cur_at = (current or {}).get('savedAt') or 0
            new_at = incoming.get('savedAt') or 0
            # Someone else saved more recently — hand it back rather than clobber
            revision = (current or {}).get('revision', 0)
            expected = self.headers.get('X-Atlas-Revision')
            if ((expected is not None and expected != str(revision)) or
                    (expected is None and current is not None and cur_at > new_at) or
                    (revision == 0 and cur_at > new_at)):
                return self._json(409, {'error': 'stale', 'state': current})
            incoming['revision'] = revision + 1
            STORE.write(incoming)
        return self._json(200, {'ok': True, 'savedAt': new_at, 'revision': revision + 1})


    def do_DELETE(self):
        path = self.path.split('?')[0]
        if path == '/api/saves':
            if not self._authed():
                return
            body, err = self._read_body()
            if err:
                return self._json(400, {'error': err})
            slug = (body.get('slug') or '').strip()
            if not slug:
                return self._json(400, {'error': 'slug is required'})
            fp = os.path.join(self._saves_dir(), slug + '.json')
            try:
                os.unlink(fp)
            except FileNotFoundError:
                return self._json(404, {'error': 'save not found'})
            except OSError as exc:
                return self._json(500, {'error': str(exc)})
            try: os.unlink(os.path.join(self._saves_dir(), slug + '.paths'))
            except OSError: pass
            return self._json(200, {'ok': True})
        if path == '/api/paths':
            if not self._authed():
                return
            with _lock:
                try: os.unlink(paths_file())
                except FileNotFoundError: pass
            return self._json(200, {'ok': True})
        return self._json(404, {'error': 'not found'})


def main():
    global STORE
    ap = argparse.ArgumentParser()
    ap.add_argument('--port', type=int, default=int(os.environ.get('ATLAS_PORT', 8899)))
    ap.add_argument('--bind', default=os.environ.get('ATLAS_BIND', '0.0.0.0'))
    ap.add_argument('--data', default=os.environ.get('ATLAS_DATA', os.path.join(HERE, 'data')))
    # Browsers only expose the clipboard API and the file picker in a secure
    # context, which plain http on a LAN address is not. Supplying a cert makes
    # those work.
    ap.add_argument('--cert', default=os.environ.get('ATLAS_CERT', ''))
    ap.add_argument('--key', default=os.environ.get('ATLAS_KEY', ''))
    args = ap.parse_args()

    os.makedirs(args.data, exist_ok=True)
    STORE = Store(args.data)

    httpd = ThreadingHTTPServer((args.bind, args.port), Handler)

    scheme = 'http'
    if args.cert:
        import ssl
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(args.cert, args.key or args.cert)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        scheme = 'https'

    sys.stderr.write('OSCP Atlas on %s://%s:%d  data=%s  auth=%s\n'
                     % (scheme, args.bind, args.port, args.data, 'token' if TOKEN else 'none'))
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        sys.stderr.write('\nstopped\n')


if __name__ == '__main__':
    main()
