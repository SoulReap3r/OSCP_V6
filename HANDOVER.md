# OSCP Atlas — handover, 2026-11-27

Archived snapshot from November 27, 2026. Branches, deployments, and test results below refer to that date. For *how to work on this repo* — rules, schema, writing
conventions, verified facts about this Kali — read **`HANDOFF.md`**. This file
says where things stand, what the backups are, and what is still open.

---

## Where things stood on November 27

| | |
|---|---|
| Branch | `v6-methodology`, commit `e584d53`, tree clean |
| Tags | `v4.0` `v5.0` `v5.1` `v6.0` `v6.1` — `v6.1` is the current restore point |
| Curriculum | **263 tasks, all 263 carrying decision cards** (201 `check`, 62 `reference`) |
| Checks | `make check` passing — 1050 commands parse in bash and zsh |
| Tests | 53/53 phase-1, 120/120 phase-2 |
| Dev `:8444` | **byte-identical to the local repo** (md5 verified both files) |
| Live `:8443` | **still the pre-V4 build — 256 tasks, 0 decision cards** |

Both instances run in Proxmox CT 102 as separate systemd units with separate
state dirs. Live and dev each hold 3 workspaces at state version 2.

---

## The one open decision

**V6 has never been promoted.** Everything built over the last sessions —
decision cards, the 13-phase AD workflow, findings dashboard, nmap import,
exam mode, service-aware nav, the conflict merge — is on `:8444` only.
`:8443`, the instance opened out of habit, is still the old linear checklist.

Promotion is `make promote` (requires typing `PROMOTE`) and has deliberately
never been run without an explicit say-so. Nothing is wrong with the dev
build; the question is only whether to make it the default. Worth settling
before exam prep gets serious, because the two instances show different
methodologies.

---

## Backups — taken before handing the repo to a local model

`~/atlas-backups/`, and copied to **two off-box locations**, checksums
verified at each destination:

- `proxmox:/root/atlas-backups/` (hypervisor, mode 700/600)
- `soulreaper@10.10.99.3:~/atlas-backups/` → host **area-51**, a separate
  physical machine

| File | What |
|---|---|
| `oscp-atlas-2026-11-27-0833.bundle` | 9.2 MB, complete git history, all branches and tags |
| `oscp-atlas-worktree-2026-11-27-0833.tgz` | 3.1 MB, working tree **including gitignored** `tests/real-markers.local` |
| `atlas-data-2026-11-27-0833.tgz` | 53 KB, **lab progress** from CT 102 — both state.json, saves, snapshots |
| `checksums-2026-11-27-0833.txt` | sha256 of all three |
| `RESTORE.md` | every restore path, command by command |

Restore was **tested, not assumed**: the bundle was cloned, `check.py` run
against the clone (passed), and the result diffed against the working tree —
identical apart from the gitignored markers file, which the worktree tarball
carries. Both halves are needed for a full rebuild.

Fastest reverts: `git reset --hard v6.1`, or `git checkout -- curriculum.json`
for a single file. `~/atlas-backups/RESTORE.md` has the rest, including the
`chown atlas:atlas` that a state restore needs or the service silently stops
being able to save.

**`atlas-data-*.tgz` contains lab credentials and target IPs.** Never into
git, never anywhere public. That is why it is mode 600 at both destinations.

---

## What changed in this session

1. **Dropped the Rubeus command** from `v3-adx-0`. It called
   `Rubeus.exe asktgt` with no install note and no binary anywhere on the box,
   and GhostPack publishes no compiled binaries — it was a Visual Studio build
   task disguised as a command. Also removed its line from `expected` and its
   tool link. The Kali path (`impacket-getTGT` → `KRB5CCNAME` → `-k -no-pass`)
   already covers overpass-the-hash. Verified absent from `:8444`.

2. **Merged `v3-sa-36e` into `v3-lpe-6`** (Python library hijacking). Same
   technique; lpe-6 was the superset. Kept sa-36e's `find / -writable -name
   '*.py'` sweep. 264 → 263 tasks. Added to the `RETIRED` set in
   `merge-v4-slices.py` so a slice re-merge cannot resurrect it.

3. **Cross-referenced `v3-sa-36a` and `v3-lpe-5` instead of merging them.**
   The audit majority said merge; the payloads differ in a way that matters.
   If `/tmp` is `nosuid`, lpe-5's `chmod +s /tmp/rootbash` sets the bit and
   the kernel ignores it — `ls` still shows `-rwsr-xr-x`, so its own `watch`
   verification reads as success while `/tmp/rootbash -p` gives nothing. Both
   cards now point at each other, the nosuid trap is documented on the payload
   and on the verification step, and sa-36a keeps its mount-independent
   reverse shell, the rsync `-e` form and the `/var/backups/*` precondition.

4. **Toolkit audit** (read-only). `certipy-ad` 5.1.0 is correct and all 11
   certipy commands use the right name. `Certify.exe` and `Rubeus.exe` absent
   everywhere. SharpHound.exe byte-identical in `/usr/share/sharphound/` and
   `~/evil/`. PowerView.ps1 was missing from `~/evil` despite `v3-ad-2a`
   assuming it — now staged.

5. **`HANDOFF.md` rewritten** for a small local model: don't read the 1.3 MB
   curriculum.json, the load-mutate-dump edit pattern with the exact
   `json.dumps` settings, and an explicit instruction not to rewrite card
   prose.

---

## Still open

- **Promotion of V6 to `:8443`** — see above. Needs a decision, not work.
- **SharpHound 2.17.1 ↔ BloodHound CE 9.8.0 pairing is unverified.** Both came
  from the same Kali repo so they are probably matched, but CE and legacy
  collectors are not interchangeable and the GitHub page does not state it.
  Needs one real collection run before exam day. Do not assert either way.
- **54 audit findings were rejected by adversarial verification.** The judge
  was deliberately sceptical — three refuters per finding, majority kills —
  so some rejections may be false negatives. A re-run with a neutral judge was
  offered and not taken up.
- `make screenshots` has not been re-run since the exam-mode changes, so
  `docs/screenshots/` is slightly stale. Cosmetic.

## If a local model is driving

It has `HANDOFF.md`, which is written for it. The guardrails that matter:
`make check` after every edit, `git reset --hard v6.1` to undo, never deploy
to `:8443`, never commit lab data. Curriculum edits via scripts are well
within reach of a 20b model; `app.js` is 4036 lines and probably is not.

Local LLM host for that work: Ollama 0.40.18 on **area-51**, reachable at
`http://10.10.99.3:11434` over WireGuard. It serves a genuine
Anthropic-compatible `/v1/messages`, so Claude Code can point straight at it
with no proxy — `CLAUDE_CODE_MAX_CONTEXT_TOKENS` must be set too or it assumes
a 1m window for an unknown model id. The Cline extension is installed in
VS Code as the option that leaves Claude Code on Anthropic models.
