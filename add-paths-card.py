"""v10-ad-paths: the Atlas Paths workflow as a card on 5 Find next host, right after BloodHound collection."""
import json
p = 'curriculum.json'; c = json.load(open(p)); by = {i['id']: i for i in c}
assert 'v10-ad-paths' not in by
bh = by['v3-ad-1']
collect, tunnel = bh['commands'][0], bh['commands'][1]
assert collect['cmd'].startswith('bloodhound-python') and '--dns-tcp' in tunnel['cmd']
S = lambda sec, text, links=None: dict({"cmd": "", "step": True, "section": sec, "explanation": text}, **({"links": links} if links else {}))
card = {
  "id": "v10-ad-paths", "phase": "AD Set: 5 Find next host",
  "title": "Atlas Paths — import the zip, read the paths to Domain Admin",
  "objective": "Turn the BloodHound collection into the shortest way from what you own to Domain Admin, without leaving Atlas.",
  "description": "Import the bloodhound-python or SharpHound zip on the Paths tab. It marks what you own from Loot and the workbook, runs 13 OSCP queries, and gives the card and a ready-to-run command for every step of a path.",
  "env": "kali", "kind": "check", "scope": "domain", "workflow": True, "priority": 2,
  "prereqs": [{"text": "A BloodHound zip - collect it with the BloodHound collection card", "need": "cred"},
              {"text": "Paths (beta) ticked in the ⚙ config bar"}],
  "commands": [dict(collect, section="COLLECT", explanation="Collect from Kali if you have not yet - the zip lands in the current folder",
                    links=[["v3-ad-1", "BloodHound collection"]])],
  "alternatives": [
    dict(tunnel, section="COLLECT", fallback=True, useWhen="you collect through a Ligolo pivot - re-run it on dns.resolver.LifetimeTimeout"),
    S("IMPORT", "Tick Paths (beta) in the ⚙ config bar, open ⌖ Paths, press Import BloodHound zip and pick the zip. The head line shows N users, N computers, N relationships and the time; a newer zip replaces the older one."),
    S("IMPORT", "Check the Owned count in the head line: domain and machine creds in Loot, plus every box whose proof is captured in the workbook. A local cred or an uncracked DCC2 hash owns nothing - crack it and add the cleartext. Tick Owned by hand on a node you control another way."),
    S("IMPORT", "A yellow \"Session collection empty\" banner means the zip has no logon sessions, so paths through a logged-on admin are missing. Re-collect as admin (or run SharpHound on a box you own) and import again."),
    S("READ", "Shortest paths from Owned to Domain Admins first. The line under it says what was found, or what the collection lacks when nothing was."),
    S("READ", "Then Kerberoastable, AS-REP and Password-not-required (accounts to roast or try with a blank password), Who can DCSync, LAPS / gMSA readers, and ACL path within 4 hops.",
      [["v3-ad-3", "Kerberoasting"], ["v3-ad-4", "AS-REP Roasting"]]),
    S("ACT", "Work the path top to bottom. Each step has a card button and, where a one-liner exists, a Copy button with the names, the acting account's secret from Loot and the box IP already filled in.",
      [["v3-ad-10", "ACL abuse"], ["v3-adx-11", "ForceChangePassword"], ["v3-ad-14", "DCSync"]]),
    S("ACT", "Every new cred: add it to Loot and come back - Owned updates at once. After admin on a new box, collect again and re-import.",
      [["v3-ad-newcred-loop", "New cred loop"]]),
    S("ACT", "Need ADCS, Azure or trust paths? Paths leaves them out on purpose - use BloodHound CE (sudo bloodhound-start, on the BloodHound collection card).",
      [["v3-ad-1", "BloodHound collection"]]),
  ],
  "expected": "The head line reads \"<file> · <time> · N users, N computers, N relationships · N owned\". Shortest paths from Owned to Domain Admins lists each Owned account with its path hop by hop, or an amber line naming what the collection lacks.",
  "interpretation": "Domain Admin here means in Domain Admins or Enterprise Admins, able to DCSync, or admin on a DC. \"No path\" is usually the collection, not the domain: 0 sessions, no local-admin data for member servers (bloodhound-python as a low-priv user cannot read local groups on Server 2016+), or Owned accounts with no rights yet. A route through a box - credentials on disk, a reused local password - is never in BloodHound data, so loot the boxes you own and add what you find to Loot.",
  "decision": [
    {"set": "done_find", "when": "A path from an Owned account to Domain Admin - work it step by step with the card and command under each step. Record it in Evidence."},
    {"set": "done_none", "when": "Imported, Owned is right, and the Owned queries say no path - COMPLETE for now; get the next credential (spray, roast, loot the boxes) and come back.", "next": "v3-ad-newcred-loop"},
    {"set": "review", "when": "The banner or the amber line says sessions or local-admin data are missing - re-collect as admin, then import again."},
    {"set": "blocked", "when": "Import fails or shows 0 users - not a BloodHound zip, or the collection failed; go back to the BloodHound collection card and collect again.", "next": "v3-ad-1"},
  ],
  "seeAlso": [{"id": "v3-ad-1", "title": "BloodHound collection and relationship analysis", "why": "collect the zip; BloodHound CE for what Paths leaves out"},
              {"id": "v4-ad-ref-bhqueries", "title": "BloodHound queries — attack-path reference", "why": "what each edge means"}],
  "links": [], "tools": ["bloodhound-python"],
}
c.insert(c.index(bh) + 1, card)
json.dump(c, open(p, 'w'), indent=1, ensure_ascii=False); open(p, 'a').write('\n')
