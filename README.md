# OSCP Atlas

A self-hosted OSCP methodology app: the card curriculum, per-box workbook, Loot vault and evidence notes. Deployment is covered in [DEPLOY.md](DEPLOY.md).

## Paths (beta)

Paths is a small BloodHound viewer built into Atlas. Import a SharpHound or bloodhound-python zip, and it shows OSCP-relevant attack paths from the accounts you own to Domain Admin. It needs no Docker or Neo4j, takes no port (so no 8080 clash with Ligolo), and works offline.

**Scope.** Paths covers OSCP-common edges (23 incl. Contains). ADCS ESC1-15, Azure/AzureAD and cross-forest trust paths are intentionally not supported. Use BloodHound CE if you need those.

A path that Certipy or BloodHound CE shows and Paths does not is out of scope, not a bug. The 23 edges are MemberOf, AdminTo, HasSession, CanRDP, CanPSRemote, ExecuteDCOM, SQLAdmin, Owns, GenericAll, GenericWrite, WriteDacl, WriteOwner, ForceChangePassword, AddMember, AddSelf, AllowedToDelegate, AllowedToAct, GpLink, AllExtendedRights, DCSync, ReadLAPSPassword, ReadGMSAPassword and Contains.

### Import workflow

1. **Switch it on.** Tick **Paths (beta)** in the ⚙ config bar and the **⌖ Paths** tab appears. The code (about 600 KB) loads only the first time you open the tab.

2. **Collect** from Kali with any working domain credential:

   ```
   bloodhound-python -u '<USER>' -p '<PASS>' -d '<DOMAIN>' -ns $DC_IP -c All --zip
   ```

   Running SharpHound on a box works too. Legacy and CE output formats are both read, and so are partial collections (`-c Default`). A missing file means fewer paths, not an error.

3. **Import.** On the Paths tab, press **Import BloodHound zip** and pick the zip. Atlas shows a summary such as "13 users, 3 computers, 85 relationships", with the file name and time.
   - Importing a newer zip replaces the older one. **Clear** forgets it.
   - The server stores the graph as `paths.json`, next to your state file but not inside it.
   - A named save keeps a copy of its graph, and loading that save brings the graph back.

4. **Owned is automatic.** An account counts as Owned when a usable domain or machine credential for it is in Loot. Matching ignores case and any `DOMAIN\` or `@domain` part.
   - **Local creds own nothing.** MS01's local Administrator is not `CORP\Administrator`.
   - **Crack-only hashes own nothing until cracked:** DCC2, NetNTLMv2, Kerberoast and AS-REP hashes.
   - **A box with its proof captured owns its computer.** If the workbook has the proof/root flag for a box, that box's computer counts as Owned, matched by name (for example "IP 2 - MS01" is `ms01$`).
   - You can also tick **Owned** on any node by hand.
   - A cred added to Loot is Owned the next time the screen redraws. No re-import is needed.

5. **Read the queries.** The left column holds 13 fixed questions:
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

6. **From Loot.** Every domain cred row has a **Paths →** button that opens that account's path to Domain Admin. A 🌿 marks accounts that have a path. On a crack-only hash the 🌿 means "crack this one first".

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
| The 13 queries | `paths/queries.js`. check.py fails the build if a query has no test in `tests/paths/queries.test.js`. |
| The tab | `paths/ui.js` |
| Tests | `make test-paths` (node unit tests on the invented corp.local fixture in `tests/fixtures/`) and `tests/test_paths_ui.py` (browser) |
