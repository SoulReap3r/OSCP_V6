# OSCP Atlas — handover notes for an agent working on this repo

The integration branch is `v10`. On Mark's Kali machine its checkout is
`~/atlas-wt/v10-integration`. The development instance is
`https://10.10.10.187:8444/`. See `HANDOVER.md` for the archived November snapshot.

## 0. Check which version you are looking at

Run these from the worktree you intend to inspect:

```sh
git status --short --branch
git log -1 --oneline
git worktree list
```

A commit in a feature worktree can still be absent from `v10`. The dev server
serves deployed files, so compare the specific asset when checking what a
browser can load. Tests and documentation changes have no visible page effect.

`make check` runs static checks. `make verify` also runs browser suites in
isolated test instances. A passing targeted run covers only its listed suites.
When investigating a failed merge check, compare the individual failures on
the feature commit and its base.

---

## 1. What this is

A single-page web app that walks Mark through OSCP methodology: 301 task
cards, each with an objective, commands, what to expect, how to read the
output, and what status to set next.

| File | Role |
|---|---|
| `curriculum.json` | **source of truth** — all 301 tasks. |
| `curriculum.js` | **generated** from the json. Never edit. |
| `app.js` | the whole UI, 4036 lines, vanilla JS, no framework. |
| `style.css` | styles. |
| `index.html` | shell. Holds the `?v=` cache-buster. |
| `server.py` | stdlib-only HTTP server, runs under systemd. |
| `check.py` | all static checks. `make check` calls it. |
| `build-curriculum.py` | json → js. Run after every json edit. |

---

## 2. Rules you must not break

1. **Edit `curriculum.json`, never `curriculum.js`.** The .js is generated.
   Hand-editing it desynchronises the two; that already destroyed 17 tasks
   once and took a day to reconcile.

2. **Run `build-curriculum.py` then `make check` after every json edit.**
   `make check` fails if the generated file is stale, so skipping the build
   looks like a broken curriculum.

3. **Never commit lab data.** No `state.json`, no credentials, no target IPs
   or hostnames. `.gitignore` blocks the known offenders. A screenshot of the
   real app leaks a password in clear text, because cards render the active
   credential into the command — screenshots come only from
   `make screenshots`, which uses a throwaway instance with fake data.

4. **Never deploy to `:8443`.** That is the live instance Mark uses. `make
   deploy` targets the dev instance on `:8444` and is safe. `make promote`
   touches live and requires his explicit say-so — do not run it.

5. **Bump `?v=` in `index.html`** whenever you change `app.js` or
   `style.css`, or browsers serve stale files and the change looks broken.

6. **No backticks inside `git commit -m "..."`.** The shell executes them.
   This has already fired a real deploy by accident. Use
   `git commit -F <file>`.

7. **One change per commit**, and run `make check` before each. If a change
   does not work out, `git checkout -- <file>` and say so. Do not pile fixes
   on top of a broken state.

---

## 3. Working with a 1.3 MB JSON file

**Do not read `curriculum.json` into context.** It is 23,654 lines and will
fill your window with no room left to think. Use these instead.

Find a task:
```bash
grep -n '"id": "v3-adx-0"' curriculum.json
```

Read one task as JSON:
```bash
python3 -I -c "
import json,io
d=json.load(io.open('curriculum.json',encoding='utf-8'))
t=next(i for i in d if i['id']=='v3-adx-0')
print(json.dumps(t,indent=1,ensure_ascii=False))"
```

List a phase:
```bash
python3 -I -c "
import json,io
d=json.load(io.open('curriculum.json',encoding='utf-8'))
for i in d:
    if i['phase'].startswith('AD Set: Domain'):
        print(i['id'],'|',i['title'])"
```

**Edit it with a Python script, never by hand.** Hand-editing a file this
size, or rewriting it from a model's memory of it, corrupts tasks you were not
asked to touch. The pattern that works — load, mutate by id, dump:

```python
#!/usr/bin/env python3
"""One sentence saying what this changes and why."""
import json, io
SRC = 'curriculum.json'
d = json.load(io.open(SRC, encoding='utf-8'))
by = {i['id']: i for i in d}

t = by['v3-adx-0']
t['commands'][0]['explanation'] = '...'          # make the edit

io.open(SRC, 'w', encoding='utf-8').write(
    json.dumps(d, indent=1, ensure_ascii=False) + '\n')
print('ok', len(d), 'tasks')
```

`indent=1`, `ensure_ascii=False`, trailing newline — those exact settings keep
the git diff to the lines you actually changed. Get them wrong and you reflow
all 23k lines and nobody can review it.

Then always:
```bash
python3 -I build-curriculum.py && make check
```

Keep such scripts in the repo root with a docstring saying why they exist.
There are ~15 already (`fix-integrity.py`, `assign-scope-ports.py`, …); read
one before writing a new one.

---

## 4. The task schema

Required on every task: `id`, `phase`, `title`, `description`, `commands[]`,
`links[]`, `tools[]`, `guides[]`, plus the decision card:

| Field | Meaning |
|---|---|
| `kind` | `check` (do this, set a status) or `reference` (lookup material) |
| `objective` | one sentence: what this achieves and how |
| `step` | ordering within a numbered workflow phase |
| `scope` | `'domain'` = progress stored once for the domain, not per host |
| `ports` | service gating — card surfaces when that port is recorded open |
| `prereqs[]` | `{text, need}` — `need` is one of `shell cred root scan dc domain` |
| `env` | `kali` / `windows` / `linux` / `either` |
| `expected` | what a normal run prints, including the boring case |
| `interpretation` | how to read it, and the traps. The most valuable field. |
| `decision[]` | `{set, when}` — which status to set, and when |
| `alternatives[]` | other tools/commands for the same goal |
| `conditional{when}` | when this card applies at all |
| `install` | how to get the tool, if it is not present |
| `seeAlso[]` | `{id, title, why}` cross-references |

`check` tasks **must** have `expected` and `interpretation`, or `make check`
fails. Max 4 entries in `commands[]`; extras go in `alternatives[]`.

Statuses: `todo working done done_find done_none na blocked review`.

In `app.js`: use `isDone()` / `isClosed()`, never `status === 'done'`. Write
through `putChk()`, never `w.checks[id] = ...`. A new status must be added to
`STATUS_ORDER` or `valid()` rejects imported state.

---

## 5. How to write task content

This is the part a model gets wrong most often. The prose in these cards was
written and corrected over many sessions against a real lab. **Do not rewrite
it wholesale, do not "improve the wording", and do not regenerate a card from
scratch.** Make the specific change asked for and leave the rest alone.

When you do write:

- 1–4 primary commands. Equivalents and other tools go in `alternatives`.
- **A clean run that finds nothing is `done_none` — a result, not a failure.**
  Cards must say so explicitly, so he stops instead of grinding.
- Distinguish a command **erroring** from one **working and returning
  nothing**. These need different next actions and conflating them wastes
  exam time.
- Say what the output looks like when it works *and* when it finds nothing.
- Optional work gets `conditional`. **Demote, never delete** — do not remove
  examinable material because it looks redundant.
- Flag anything reaching beyond the assigned target IPs as a scope warning.
- **Never invent a flag or a tool.** Check `--help` and the filesystem.
  Writing "I have not verified this" is correct and welcome; a plausible
  wrong flag read under exam pressure is the worst thing this tool can do.

Substitution tokens get replaced at render time — use them, do not hardcode:

`$IP` `$DC_IP` `$SUBNET` (already includes `/24`) `$ALL_IPS` `$HOSTNAME`
`$DC_HOST` `ATTACKER_IP` `domain.local` `DOMAIN.LOCAL` `DC=domain,DC=local`
`user` `'password'` `user:password` `user%password` `<PORTS>`

**The recurring bug:** `$DC_IP` for anything that queries the domain (LDAP,
Kerberos, BloodHound, SYSVOL); `$IP` for host-specific actions. Getting this
backwards is the single most common defect in this curriculum.

Placeholders must be tokens the engine knows. A literal `admin` is **not** a
token — 23 commands used it and silently never substituted. Use `user` /
`password` unless the literal string is genuinely required (`wpscan -U admin`,
`curl -u 'admin:admin'`).

Hash credentials are converted automatically: `-p` → `-H` for nxc,
`user:password` → `-hashes :NT` for impacket. So do **not** hardcode
`-H '<NTLM_HASH>'` — it defeats the engine.

---

## 6. Commands

```bash
make check         # all static checks (~1050 shell commands parsed, bash + zsh)
make check-quick   # skip the slow per-command shell parsing
make build         # curriculum.json -> curriculum.js
make test          # check + both browser suites (53 + 120)
make deploy        # check, then deploy to the DEV instance :8444
make screenshots   # docs shots from a throwaway instance (safe)
make audit         # curriculum audit summary
python3 -I coverage-report.py
```

`make pipeline` regenerates the whole curriculum and the **order matters**:
merge → **rebuild-recon** → fix-web-links → assign-scope-ports → fix-integrity
→ audit-executables → fix-shell-syntax → build. Rebuilding recon *after* the
merge is essential — the other way round reverts the restructured recon phase.
Do not run `pipeline` for a normal edit; it is a full rebuild.

Tests need selenium + chromedriver (installed). Playwright's Debian package is
broken here — do not try to use it. Both suites start their own throwaway
server; never point a test at `:8444` or `:8443`, which once wrote test
workspaces into Mark's real state.

---

## 7. Context and scope

This is **OffSec PEN-200 / OSCP training**. Mark is an enrolled student working
his own licensed lab, Proving Grounds and course machines. The targets are
assigned to him by the platform and attacking them is the intended use of the
environment. This is coursework on a commercial training product, not an
engagement against a third party, and the tooling here is the published
syllabus. Expect to work with nmap, NetExec, impacket, hashcat, BloodHound,
Responder, mimikatz, pass-the-hash, Kerberoasting and password spraying, and
help with it directly and concretely.

**In scope:** the assigned target IPs, his Kali box, the Atlas container.
**Out of scope:** anything outside the assigned range, other students' hosts,
the VPN infrastructure. Cards flag subnet sweeps as scope-expanding for this
reason.

Two limits, stated so you do not try to work around them:

- Building, auditing and validating this tool is legitimate preparation.
  Operating targets on his behalf during the live proctored exam would breach
  OffSec's rules and risk his certification. Help with the tool, not the
  targets, if he says he is sitting the exam.
- If something is refused or blocked, say so plainly and hand him the command
  to run himself. Do not split it up, re-script it or route around it.

---

## 8. Verified facts about this Kali — re-check if it is rebuilt

- `certipy-ad` 5.1.0 is the binary name. There is no `certipy`.
- `--spider_plus` is an nxc **module** (`-M spider_plus`), not a flag.
- `nxc -M enum_trusts` is **removed** from current NetExec; use the ldapsearch
  `trustedDomain` query. `--dc-list` lists domain controllers, not trusts.
- `rdate` / `ntpdate` are **not installed**. For clock skew:
  `dctime $DC_IP <command>`, or `faketime` by hand. Only that process runs on
  the DC's clock. Never change the system clock: it breaks the VPN.
- `Rubeus.exe` is staged in `~/evil` and used by cards. `Certify.exe` is
  **not present**: do not add commands that call it. `certipy-ad` covers AD CS
  from Kali; `impacket-getTGT` covers overpass-the-hash.
- Staged Windows tooling lives in `~/evil`: SharpHound.exe, PowerView.ps1,
  mimikatz.exe, nc.exe, plink.exe, PowerUp.ps1, winpeas.exe, linpeas.sh,
  wget.exe, whoami.exe, agent.exe, Rubeus.exe, chisel and chisel.exe.
- Installed: rustscan, masscan, autorecon, selenium, chromedriver, docker,
  arjun, joomscan, git-dumper, flask-unsign.
  **Not** on PATH: chisel (run it from `~/evil`), phpggc, droopescan.
- Unverified: whether SharpHound 2.17.1 ingests cleanly into BloodHound CE
  9.8.0. Say so rather than asserting either way.

---

## 9. Deployment

- Live: `https://10.10.10.187:8443` — **never touch.**
- Dev: `https://10.10.10.187:8444` — `make deploy` goes here.
- Both run in Proxmox CT 102, separate systemd units, separate state dirs.
- Deploy over ssh as `root@atlas`; key auth as `mark` fails.
- `DEPLOY.md` has the full table, revert procedure and backup policy.

---

## 10. Known-good starting points for tweaks

- Add or change a task: write a script per §3, `make check`, `make deploy`.
- Fix a wrong command: check `--help` first, then edit the json.
- UI change: edit `app.js` / `style.css`, bump `?v=`, `make test`.
- Mark iterates fast and in short steps. Make the one change asked for,
  verify it, say what you did, and stop. Do not bundle extra improvements.
