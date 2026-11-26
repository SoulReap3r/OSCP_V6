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

---

# V4 — the development deployment

V4 is developed on the `v4-methodology` branch of the repo that now exists at
`~/oscp-atlas` on the Kali box. Until V4 the source lived **only** on CT 102 and
there was no repo anywhere; `main` holds the v3 baseline captured from the live
container.

| | Live (v3) | V4 (dev) |
|---|---|---|
| URL | https://10.10.10.187:8443 | **https://10.10.10.187:8444** |
| App | `/opt/oscp-atlas` | `/opt/oscp-atlas-v4` |
| State | `/var/lib/oscp-atlas` | `/var/lib/oscp-atlas-v4` |
| Service | `oscp-atlas.service` | `oscp-atlas-v4.service` |

Both run in CT 102 under the same self-signed cert. They are fully independent:
separate app directories, separate state files, separate systemd units. The V4
state was seeded from a **copy** of the live `state.json`, so your real targets,
credentials and progress are there to test against without the live instance
being touched.

The DEPLOY.md warning about running one instance at a time still applies in
spirit: these two have separate state, so **progress does not flow between
them**. Work the exam in one of them, not both.

## Deploying to V4

```bash
cd ~/oscp-atlas && git checkout v4-methodology
python build-curriculum.py                       # after editing curriculum.json
for f in index.html app.js style.css curriculum.js curriculum.json \
         favicon.svg server.py custom-methodology.js; do
  scp $f root@atlas:/opt/oscp-atlas-v4/$f
done
ssh root@atlas 'chmod -R a+rX /opt/oscp-atlas-v4 && systemctl restart oscp-atlas-v4'
```

Bump `?v=` in `index.html` when JS or CSS changes, then hard-refresh
(Ctrl+Shift+R). **Edit `curriculum.json` and regenerate** — never hand-edit
`curriculum.js`. That drift is what left the json three days and 17 tasks behind
before V4 reconciled it.

## Rollback

V4 cannot affect the live instance, so rolling V4 back is local:

```bash
# discard V4 entirely, keep the live v3 deployment running untouched
cd ~/oscp-atlas && git checkout main

# remove the V4 instance from the container
ssh root@atlas 'systemctl disable --now oscp-atlas-v4
  rm -f /etc/systemd/system/oscp-atlas-v4.service && systemctl daemon-reload
  rm -rf /opt/oscp-atlas-v4'
# /var/lib/oscp-atlas-v4 is left in place; delete it only when you want the
# V4 progress gone for good.
```

To restore the **live** instance from the pre-V4 backup:

```bash
BK=~/atlas-backups/20261125-204411
scp $BK/atlas-app.tgz root@atlas:/tmp/
ssh root@atlas 'tar xzf /tmp/atlas-app.tgz -C /opt --strip-components=0 \
  --no-same-owner --no-same-permissions && systemctl restart oscp-atlas'
# data, if ever needed:  $BK/atlas-data.tgz  ->  tar xzf ... -C /var/lib
```

## Promoting V4 to live

Only once you are happy with it, and ideally not mid-exam-prep:

```bash
cd ~/oscp-atlas && git checkout v4-methodology
for f in index.html app.js style.css curriculum.js curriculum.json \
         favicon.svg server.py custom-methodology.js build-curriculum.py; do
  scp $f root@atlas:/opt/oscp-atlas/$f
done
ssh root@atlas 'chmod -R a+rX /opt/oscp-atlas && systemctl restart oscp-atlas'
```

The live `state.json` needs no migration: V4 keeps the v3 storage shape and the
original four status values, and adds to them.

---

# Backing up the repo, and what must never leave this machine

## Two different things, backed up two different ways

| | What | Where it lives | Safe on a remote? |
|---|---|---|---|
| **Code** | app.js, style.css, index.html, curriculum.json/js, build scripts, docs | the git repo at `~/oscp-atlas` | **Yes** — it contains no lab data |
| **Progress** | targets, credentials, loot, evidence, notes | `state.json` on CT 102, plus `↓ Export` backups | **No. Never.** |

`state.json` holds assigned target IPs, validated credentials and evidence. It
is not in the repo and must not be. `.gitignore` blocks `state.json`,
`snapshots/`, `saves/`, data tarballs and ticket files so an accidental `git
add -A` cannot pick them up.

**Screenshots count as lab data.** A rendered command fills in the active
credential in clear text, so a screenshot of a real workspace leaks a password
even though the Loot table masks it. Generate documentation screenshots from a
throwaway demo workspace with fake values. A screenshot taken from the real
lab state was committed during V4 development and had to be purged from
history with `git filter-branch`.

## Verifying the repo is clean before adding any remote

```bash
cd ~/oscp-atlas
# any state-like file ever committed?
git log --all --pretty=format: --name-only --diff-filter=A | sort -u \
  | grep -Ei 'state\.json|snapshot|\.tgz$|saves/|\.ccache|\.kirbi'
# any real credential or lab address in committed content?
git grep -IEn 'YOUR_REAL_PASSWORD|YOUR\.DOMAIN|192\.168\.119\.' $(git rev-list --all)
```

Both should print nothing. Run them again after any commit that adds images.

## Private remote options

The repo is local-only by default. Any of these keeps it private:

```bash
# 1. A bare repo on another box you control (simplest, no third party)
ssh user@backup-host 'git init --bare ~/oscp-atlas.git'
git remote add origin user@backup-host:~/oscp-atlas.git
git push -u origin --all

# 2. A bare repo on removable media
git clone --bare ~/oscp-atlas /media/usb/oscp-atlas.git
#    refresh it later with:
git --git-dir=/media/usb/oscp-atlas.git fetch origin '+refs/heads/*:refs/heads/*'

# 3. Self-hosted Forgejo/Gitea in another Proxmox CT, or a GitHub PRIVATE repo
git remote add origin git@github.com:<you>/oscp-atlas.git   # must be private
git push -u origin --all
```

Whichever you pick, run the verification above first. A private repo is still
a copy on someone else's disk — for a third-party host, prefer pushing only
`main` and `v4-methodology` and keep lab data out entirely, which the
`.gitignore` already enforces.

## Backing up progress (separately, and encrypted)

```bash
# the header Export/Import buttons were removed; from the browser console:
#   atlasExport()   -> downloads oscp-atlas-backup-<timestamp>.json
#   atlasImport()   -> file picker, restores a backup
# or pull the server state and encrypt it before it goes anywhere
ssh root@atlas 'tar czf - -C /var/lib oscp-atlas-v4' \
  | gpg -c --cipher-algo AES256 -o ~/atlas-state-$(date +%F).tgz.gpg
```

Restore with `atlasImport()` in the browser console, or by copying
`state.json` back and restarting the service. The server also keeps the last 50 timestamped
snapshots in `snapshots/` automatically.

---

# Branches, and reverting fast

| Branch | What it is |
|---|---|
| `main` | the pre-V4 v3 baseline, captured from the live container |
| `v4-methodology` | V4 complete: all 261 tasks converted, the nine improvements |
| `v5-methodology` | V4 plus the later content fixes and UI work — the active line |

**The live instance on :8443 is not affected by any of this.** It still runs the
v3 files and nothing in this repo has ever been deployed to it. The only thing
a bad change can break is the dev instance on :8444.

## Revert the dev instance

```bash
cd ~/oscp-atlas
git checkout v5-methodology   # or v4-methodology, or a tag below
make deploy                   # re-runs every check, then ships to :8444
```
Then hard-refresh (Ctrl+Shift+R) — the browser caches by the `?v=` in
`index.html`, so a revert that lowers it still needs the refresh.

## Tags worth knowing

```bash
git tag -n9            # list them with their notes
git checkout v4.0      # detached at a known-good point
```

`v4.0` is the last commit before the v5 line started. Be aware of what going
back there costs, because it is not nothing:

- 23 commands across 8 AD tasks revert to using `admin` as the account
  placeholder, which the substitution engine does not know — they render a
  literal `admin` that never fills in.
- Pass-the-hash goes back to hardcoding `-H '<NTLM_HASH>'` instead of letting
  the engine convert the active credential.
- Task numbers go back to running 1..306 across the whole curriculum.
- The services panel and workflow map stop being collapsible.

If you only want to undo the most recent change, prefer reverting that one
commit over going back a whole version:

```bash
git log --oneline -10          # find it
git revert <sha>               # undo just that, keeping everything after
make deploy
```

## Restoring the LIVE instance

Only relevant if :8443 is ever touched, which it has not been:

```bash
BK=~/atlas-backups/20261125-204411
scp $BK/atlas-app.tgz root@atlas:/tmp/
ssh root@atlas 'tar xzf /tmp/atlas-app.tgz -C /opt --no-same-owner \
  --no-same-permissions && systemctl restart oscp-atlas'
```
