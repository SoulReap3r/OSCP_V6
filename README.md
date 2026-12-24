# OSCP Atlas

A self-hosted OSCP methodology app: the card curriculum, per-box workbook, Loot vault and evidence notes. Deployment is covered in [DEPLOY.md](DEPLOY.md).

## Paths

Paths is a small BloodHound viewer built into Atlas. Import a SharpHound or bloodhound-python zip, and it shows OSCP-relevant attack paths from the accounts you own to Domain Admin. It needs no Docker or Neo4j, takes no port (so no 8080 clash with Ligolo), and works offline.

**Scope.** Paths covers OSCP-common edges (23 incl. Contains). ADCS ESC1-15, Azure/AzureAD and cross-forest trust paths are intentionally not supported. Use BloodHound CE if you need those.

A path that Certipy or BloodHound CE shows and Paths does not is out of scope, not a bug. The 23 edges are MemberOf, AdminTo, HasSession, CanRDP, CanPSRemote, ExecuteDCOM, SQLAdmin, Owns, GenericAll, GenericWrite, WriteDacl, WriteOwner, ForceChangePassword, AddMember, AddSelf, AllowedToDelegate, AllowedToAct, GpLink, AllExtendedRights, DCSync, ReadLAPSPassword, ReadGMSAPassword and Contains.

### Import workflow

1. **Switch it on.** Tick **Paths** in the ⚙ config bar and the **⌖ Paths** tab appears. The code (about 600 KB) loads only the first time you open the tab.

2. **Collect** from Kali with any working domain credential:

   ```
   bloodhound-python -u '<USER>' -p '<PASS>' -d '<DOMAIN>' -ns $DC_IP -c All --dns-tcp --zip
   ```

   Running SharpHound on a box works too. Legacy and CE output formats are both read, and so are partial collections (`-c Default`). A missing file means fewer paths, not an error.

3. **Import.** On the Paths tab, press **Import BloodHound zip** and pick the zip. Atlas shows a summary such as "13 users, 3 computers, 90 relationships", with the file name and time.
   - Importing a newer zip replaces the older one. **Clear** forgets it.
   - The server stores the graph as `paths.json`, next to your state file but not inside it.
   - A named save keeps a copy of its graph, and loading that save brings the graph back.

4. **Owned is automatic.** An account counts as Owned when a usable domain or machine credential for it is in Loot. Matching ignores case and any `DOMAIN\` or `@domain` part.
   - **Local creds own nothing.** MS01's local Administrator is not `CORP\Administrator`.
   - **Crack-only hashes own nothing until cracked:** DCC2, NetNTLMv2, Kerberoast and AS-REP hashes.
   - **A box with its proof captured owns its computer.** If the workbook has the proof/root flag for a box, that box's computer counts as Owned, matched by name (for example "IP 2 - MS01" is `ms01$`).
   - You can also tick **Owned** on any node by hand.
   - A cred added to Loot is Owned the next time the screen redraws. No re-import is needed.

5. **Read the queries.** The four signal counts appear above the results. Choose one to see its findings before the graph; the query list separates signals from routes. Empty results use a short canvas. The BloodHound collection and relationship analysis checklist card explains the four signals under “If you see this, do this next”. The left column holds 15 fixed questions.
   - Owned outbound object control and non-default group memberships
   - Owned → Domain Admins, and Owned → a target you pick
   - Domain Admin / Enterprise Admin members
   - Local admin: who is admin where
   - Kerberoastable accounts, AS-REP roastable accounts, password-not-required accounts
   - ACL path to DA within 4 hops
   - ForceChangePassword chains to a high-value target
   - Who can DCSync
   - Who can read LAPS or gMSA passwords
   - Unconstrained delegation computers
   - High-value targets

   Each query ends in one line saying what it found or, when it finds nothing, the likely cause (for example "0 sessions in collection", or which hosts had no local-admin data and why). Each step of a path has a button for the Atlas card that does that step, and, where a one-liner exists, a copy-ready command.
   - The command uses the real names and the acting account's secret from Loot: the cleartext password, otherwise the NT hash, otherwise a visible `'<PASS>'` to fill in.
   - The box's IP comes from the workbook.
   - A password reset earlier in the path carries forward to the steps after it.

   "Domain Admin" includes Domain Admins and Enterprise Admins membership, DCSync, and admin on a DC.

6. **From Loot.** Every domain cred row has a **⛓** (Paths) button that opens that account's path to Domain Admin. A 👑 marks an account that already holds the domain: a Domain or Enterprise Admins member, a DCSync holder, or local admin on a DC. A 🎯 marks one with a path to Domain Admin (the hover says how many hops). On a crack-only hash either one means "crack this one first".

### ⚡ Next Moves

A section at the foot of the Paths page that suggests what to try next, using what Atlas already knows: the creds in Loot and where they log in, the BloodHound import, and the workbook (boxes, proofs, open ports). It works without a BloodHound import too; rules that need the graph stay quiet. Nothing runs by itself: each suggestion is a command to copy.

**What it reads.** A line under the header lists the inputs, for example "Based on: 7 Loot creds · 1 BloodHound import · 2 boxes with proof · 6 known logins". A *known login* is a cred that worked on a box over a protocol. Atlas gets them from three places:

- **Import nxc_plus results** or **Paste output.** Pick an nxc_plus text log or its `--json-output` file, or paste what nxc_plus printed in the terminal (its LOGINS blocks, or raw nxc lines). Every `[+]` login lands on the matching Loot cred (`(Pwn3d!)` marks it admin; SSH's "Pwn3d! with UAC" is not taken as admin, because nxc only guesses it there). A login for a cred that is not in Loot adds that cred.
  - **The dumps count too.** A paste of the whole run also reads what nxc_plus dumped on an admin login:
    - `── LOOT: SAM HASHES` adds local NT hashes. The empty-password hash `31d6cfe0…` is skipped.
    - The end-of-run `[+] PLAINTEXT` list, from LSA, adds cleartexts. `DOMAIN\user` is a domain account and a bare name is local.
    - `── LOOT: GPP PASSWORDS / AUTOLOGIN` adds the SYSVOL creds.
    - `── LOGGED-ON USERS` is stored as the box's sessions.
    - `── NETWORK INTERFACES` stores the box's pivot subnet when the host is dual-homed.

    A secret Loot already holds is merged, not doubled, so pasting the same run twice changes nothing. A truncated paste reads whatever sections it has. Two Next Moves rules then fire:
    - Pass-the-Ticket for a domain user logged on to a box (MEDIUM).
    - The Ligolo route for a pivot subnet (HIGH).
  - **Refusals count too.** A `[-]` line, or a "no auth on smb, wmi" row, is recorded as tried and refused on that box, so Next Moves stops telling you to try that cred there. A refusal lands only on a Loot cred with the same secret and the same scope (nxc_plus tries each account as a local and a domain login), never adds a cred, and never overrides a login already known there. Loot shows the refusals as one ✗ chip per box.
  - Skipped: guest logins, null sessions, timeouts and refused connections (the box did not answer, which says nothing about the password), Kerberos ticket logins, and repeats.
- **+ login on a Loot row.** Record one by hand: pick the box, the protocol and whether it was admin. Each cred row shows its logins as chips (★ admin, ✗ failed); × removes one.
- **What Loot already had:** the "works on" field and the credential validation grid.

**Confidence tiers.**

| Tier | Shown | Means |
|---|---|---|
| HIGH | open | The data says it works: a DCSync right or a path to Domain Admin from an Owned account, an ACL edge or a LAPS/gMSA read to something high value, membership of Backup, Server or Account Operators, an admin or WinRM login that gives a shell, an MSSQL login. |
| MEDIUM | folded | Worth doing, but it may fail: dump an admin box not dumped yet, collect sessions again, spray a cracked password, pass a hash, crack a DCC2 hash, roast an account, try a cred on boxes it has not been tested on. |
| LOW | behind **Show heuristic suggestions** | Guesses from account names only (`sql_svc` is probably admin on the SQL box), and a "crack it" move for a hash whose crack ladder already ran and exhausted. Verify before you trust them. |

**On the card tabs too.** The top HIGH suggestion also shows as the first line of the loose-ends strip under the progress bar, for example "⚡ web_svc → MSSQL on IP 3 - MS02 (Paths)". Clicking it opens Paths on that suggestion. Hiding it on the Paths page moves the strip to the next HIGH one; with no HIGH suggestion, or Paths switched off, the line is not there.

Each tier shows 3 until **Show all**. When two rules end in the same command for the same cred, only the higher one shows.

**Cracked or exhausted hashes.** Every crack-only hash in Loot carries a crack state (**not attempted**, **ladder exhausted**, **cracked**), set from the picker under its crack ladder in the Spray panel. A "crack it" suggestion for a hash marked **ladder exhausted** drops to LOW, loses its command and says the hash is likely not the intended route. One marked **cracked** does not show at all.

**Each suggestion** has **Copy** (the command with the rule's own cred filled in, never rewritten to the spray lists), **Open card →**, **Show in graph** (when it has a path), **Why?** (the rule's id and the facts that made it fire) and **Hide**.

**Dismissals.** **Hide** puts a suggestion away and "N hidden - show" brings them back for a look. Hidden suggestions come back by themselves after a new BloodHound import or a new Loot cred, because what was a dead end may not be any more.

### When it says "no path"

Read the line under the query. It names what the collection lacks:

- **0 sessions.** A yellow banner on the tab says so. Collect again with admin rights to get logon sessions.
- **No local-admin data for member servers.** bloodhound-python run as a low-privilege user cannot read local groups on Server 2016 and later.
- **Owned users have no privileges.**

A path that goes through a box (credentials found on disk, a reused local password) is never in BloodHound data. Dump credentials from the boxes you own, add them to Loot, and the paths update.

### Code

| Piece | Where |
|---|---|
| Parser (zip to graph) | `paths/parser.js`. Running `node paths/parser.js <zip>` prints the summary of a zip. |
| Graph (nested groups, high value, Owned, shortest path) | `paths/graph.js` |
| The 15 queries | `paths/queries.js`. check.py fails the build if a query has no test in `tests/paths/queries.test.js`. |
| The tab | `paths/ui.js` |
| Next Moves | `paths/rules.json` (26 rules), `paths/rules.js` (the engine), `paths/state-adapter.js` (reads Loot, workbook and graph), `paths/next-ui.js` (the section), `paths/probe-import.js` (nxc_plus logs, JSON and terminal pastes, loot included; fixture `tests/fixtures/nxcplus-loot.txt`). check.py fails the build if a rule has no test in `tests/paths/rules.test.js`, names an unknown condition or a missing card, or has a lab name, IP or `$IP` in its text (use `{target.ip}`). |
| Tests | `make test-paths` (node unit tests on the invented corp.local fixture in `tests/fixtures/`) and `tests/test_paths_ui.py`, `tests/test_next_moves.py` (browser) |

## Crack ladder

Atlas recommends one ladder for every hash, and nothing past it. It follows OffSec's "rockyou + shipped rules" guidance:

```sh
hashcat -m <MODE> hash.txt /usr/share/wordlists/rockyou.txt
hashcat -m <MODE> hash.txt /usr/share/wordlists/rockyou.txt -r /usr/share/hashcat/rules/best66.rule -O
hashcat -m <MODE> hash.txt /usr/share/wordlists/rockyou.txt -r /usr/share/hashcat/rules/rockyou-30000.rule -O
```

If step 3 exhausts clean, re-examine the attack path: the hash is likely not the intended route. Bigger rule sets (OneRuleToRuleThemAll) and online crackers are not the answer, and `check.py` fails any card that names them.

- hashcat 7 replaced `best64.rule` with `best66.rule`. John's `/usr/share/john/rules/best64.rule` is not a drop-in: hashcat skips the John-syntax rules it cannot run, so 77 rule lines give 20 candidates.
- `-w 3` is left out on purpose because it makes the Kali desktop lag. It appears only as an optional speed tip on the Offline cracking workflow card.
- One-time setup, if `/usr/share/hashcat/rules/` is empty:

  ```sh
  sudo mkdir -p /usr/share/hashcat/rules && cd /tmp && wget -q https://github.com/hashcat/hashcat/archive/refs/heads/master.tar.gz -O hc.tar.gz && tar xzf hc.tar.gz && sudo cp hashcat-master/rules/*.rule /usr/share/hashcat/rules/
  ```

## Active cred groups

The Active cred picker in the header groups Loot by what each credential can do. The groups appear in this order, and a group with no creds is left out:

1. Domain — password (sprayable)
2. Domain — NT hash (PtH)
3. Local — password (--local-auth)
4. Local — NT hash (--local-auth PtH)
5. Machine accounts (any user ending in `$`)
6. Crack-only (cannot spray/PtH): DCC2, Kerberoast, AS-REP, NetNTLMv2, shadow
7. Key / ticket
8. UNKNOWN TYPE — set type in Loot to use
9. Bulk spray lists (the `users_*.txt` + `passwords_*.txt` / `hashes_*.txt` pairs)

Each entry keeps its Loot number.

- **Crack-only.** These entries are greyed and italic. Picking one shows a "crack it first" tooltip. Every card line that needs the secret is greyed and says the cred can't fire it, and the secret is never filled in.
- **Unknown type.** A cred with no type triggers a warning line at the top of Loot, and its type badge on the row becomes a picker.
- **check.py** fails the build if a Loot type has no group, if app.js's crack-only list differs from the Paths engine's, or if any code path adds a cred without a kind and a scope.

## Loot page

The vault is split into sections. Each one folds, and the open/closed state is remembered.

1. **⚡ Admin / Pwn3d! wins**: one line per account that nxc printed `(Pwn3d!)` for, with where it is admin and where it is only a valid login. The name jumps to the full row.
2. **🔑 Local accounts**: spray these with `--local-auth`.
3. **🌐 Domain accounts**: spray these at the DC, without `--local-auth`. Machine accounts (`$`) are here too.
4. **🔥 Crack-only**: DCC2, Kerberoast, AS-REP and NetNTLMv2 hashes. They are a crack queue and never get an nxc line. A hash is greyed once its account has a cleartext.
5. **❓ Unresolved**: autologon secrets with no owner yet. The **?** on the row shows the two Winlogon reg queries that name the owner.
6. **📋 Bulk lists**: the `users_` / `passwords_` / `hashes_` files and the list spray, per set.

- **One row per account.** An account is the user plus its scope, plus the box for a local account. Every secret for it sits in the row. The proven one shows first (admin, then a valid login, then newest), and the rest fold under **N secrets ▸**. Login chips past the third fold under **+N more ▸**.
- **Row actions:** ⚡ spray (or the crack ladder for a hash), ⛓ Paths (domain and machine accounts only), ✎ edit. **NEW** marks a cred added in the last 30 minutes.
- **Filter bar:** search (user, secret, box, tag, note), type, scope, status (Pwn3d! / valid / refused / untested), box (the box it came from or works on) and sort. **By box** swaps the sections for one section per source box, for pivot planning.
- **Bulk bar:** tick rows (or a table's header box) to spray them all at one box or every box, copy them as `user:secret` lines, tag them, or delete them.
