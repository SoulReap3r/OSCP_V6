# Deploying OSCP Atlas

## Live deployment — dedicated LXC

| | |
|---|---|
| **URL** | **https://10.10.10.187:8443** |
| Proxmox CT | `102` / hostname `oscp-atlas`, Debian 13, 2 cores, 2 GB RAM, 8 GB disk |
| Network | `vmbr1` VLAN 10, `10.10.10.187/24`, gw `10.10.10.1` |
| App | `/opt/oscp-atlas` (root-owned, read-only to the service) |
| State | `/var/lib/oscp-atlas/state.json` + `snapshots/` (owned by `atlas`) |
| Cert | `/etc/oscp-atlas/certs/` — self-signed, SAN `IP:10.10.10.187` |
| Service | `oscp-atlas.service`, enabled, `Restart=always`, starts on boot |

It runs `server.py` directly under systemd. No Docker: inside a container of its
own, another container layer buys nothing. `server.py` is stdlib-only, so the
Debian image needs nothing installed.

The browser warns once about the self-signed cert. Accept it and it is
remembered. **HTTPS matters** — browsers only expose `navigator.clipboard` and
the file picker in a secure context, so the Copy buttons are unreliable over
plain `http://`.

### Why a dedicated LXC

This previously ran in Docker on DevBox. DevBox is a development machine with
other services on it and gets rebuilt; exam-critical data should not share that
lifecycle. A dedicated CT gets its own Proxmox snapshots and backups, and can be
restored without touching anything else.

## Operating it

```bash
# from the Proxmox host
pct exec 102 -- systemctl status oscp-atlas
pct exec 102 -- journalctl -u oscp-atlas -n 50 --no-pager
pct exec 102 -- systemctl restart oscp-atlas

# container lifecycle
pct stop 102 ; pct start 102 ; pct reboot 102
```

## Updating the app

```bash
# on your workstation, from the repo
tar czf /tmp/atlas.tgz index.html app.js style.css curriculum.js \
        curriculum.json favicon.svg server.py custom-methodology.js
scp /tmp/atlas.tgz proxmox:/tmp/

# on the Proxmox host
pct push 102 /tmp/atlas.tgz /tmp/atlas.tgz
pct exec 102 -- bash -c '
  tar xzf /tmp/atlas.tgz -C /opt/oscp-atlas --no-same-owner --no-same-permissions
  chmod -R a+rX /opt/oscp-atlas && rm -f /tmp/atlas.tgz
  systemctl restart oscp-atlas'
```

Bump `?v=` in `index.html` whenever JS or CSS changes, or browsers serve stale
files. After editing `curriculum.json`, regenerate the inlined copy first with
`python build-curriculum.py`.

## Backups

Everything worth keeping is `/var/lib/oscp-atlas`:

```bash
pct exec 102 -- tar czf /tmp/atlas-data.tgz -C /var/lib oscp-atlas
pct pull 102 /tmp/atlas-data.tgz ./atlas-data-$(date +%F).tgz
```

Better: snapshot CT 102 from Proxmox — it captures app and data together.

`state.json` is written atomically (temp file + `os.replace`), so a crash
mid-write cannot truncate it, and the last 50 timestamped snapshots are kept in
`snapshots/`, at most one every two minutes. To roll back, copy a snapshot over
`state.json` and restart the service.

`↓ Export` in the UI produces a portable JSON backup; `↑ Import` restores one.

## Your own checklists

`custom-methodology.js` merges your own phases and items into the checklist —
searched, filtered, counted and status-tracked like the built-ins, shown in the
green **MY METHODOLOGY** tab group. A phase whose title exactly matches a
built-in one is appended into it instead. Edit the file, copy it to
`/opt/oscp-atlas/`, reload.

## Auth

The API is open, which is fine on a trusted lab LAN. To require a token, add
`Environment=ATLAS_TOKEN=yourtoken` to the service unit and tell the browser
once:

```js
localStorage.setItem('oscp-atlas-token', 'yourtoken')
```

## Retired: the DevBox deployment

`10.10.20.123:8088` / `:8443` served this before. Both containers are **stopped
and set to not restart**, kept rather than deleted so they can be revived. The
superseded `oscp-atlas.service` unit on DevBox has been removed. Backups remain
at `~/atlas-devbox-final-*.tar.gz` and `~/atlas-web-PRE-UPGRADE-*.tar.gz`.

Run only one instance at a time — two servers with separate state files would
quietly diverge.

## Standalone use

`index.html` also works by double-click with no server at all; the curriculum is
inlined into `curriculum.js`. State then lives in the browser, and the 💾 button
offers to mirror it to a file you pick.
