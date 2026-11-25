#!/usr/bin/env python3
"""Technical-accuracy corrections (V4 spec §9) to tasks outside the rebuilt
AD workflow. Idempotent: matches on the text it replaces."""
import json, io, os, sys

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'curriculum.json')

# (id, field, where, old_fragment, new_text)
FIXES = [
 ('v3-ad-newcred-loop', 'description', None,
  "Key point: a higher-priv cred does NOT reveal more of the directory graph "
  "(any domain user already reads users/groups/ACLs/trusts). What it improves is "
  "Session + LocalAdmin collection — who is logged in where, and who is local admin "
  "where — because that needs local admin on the target. So re-collect each time "
  "your access grows.",
  "Key point: an ordinary domain user reads MOST of the directory — users, groups, "
  "trusts and the ACLs on ordinary objects — but not reliably all of it. Attributes "
  "flagged confidential, objects inside restrictively-ACL'd OUs, and some security "
  "descriptors stay invisible to a low-privileged account, so an early graph is a "
  "partial map rather than the whole truth. Higher privileges improve more than "
  "sessions and local admins: they can also expose LAPS and GMSA password "
  "readability, confidential attributes and ACLs on protected objects, on top of the "
  "HasSession and AdminTo edges that genuinely do require local admin on each host. "
  "So re-collect after every privilege gain."),

 ('v3-ad-newcred-loop', 'commands', 1,
  "2) COLLECT once with your first cred — pulls the whole graph. Any valid domain "
  "user sees all of it",
  "2) COLLECT with your first cred — pulls most of the graph. A plain domain user "
  "gets objects, memberships, trusts and ordinary ACLs, but not guaranteed everything"),

 ('v3-ad-newcred-loop', 'commands', 2,
  "3) RE-COLLECT after you get local admin on a box — the ONLY data better creds "
  "improve: HasSession + AdminTo edges (the path to DA)",
  "3) RE-COLLECT after you gain local admin — adds HasSession and AdminTo edges, and "
  "can also surface LAPS/GMSA reads and attributes your first pass could not read"),
]


def main():
    data = json.load(io.open(SRC, encoding='utf-8'))
    by_id = {i['id']: i for i in data}
    applied, already, missing = 0, 0, []

    for tid, field, idx, old, new in FIXES:
        it = by_id.get(tid)
        if not it:
            missing.append(tid + ' (task not found)'); continue
        if field == 'description':
            if old in it['description']:
                it['description'] = it['description'].replace(old, new); applied += 1
            elif new in it['description']:
                already += 1
            else:
                missing.append(tid + '/description (text not matched)')
        else:
            try:
                tgt = it['commands'][idx]
            except (IndexError, KeyError):
                missing.append(f'{tid}/commands[{idx}] (index out of range)'); continue
            if old in tgt['explanation']:
                tgt['explanation'] = tgt['explanation'].replace(old, new); applied += 1
            elif new in tgt['explanation']:
                already += 1
            else:
                missing.append(f'{tid}/commands[{idx}] (text not matched)')

    io.open(SRC, 'w', encoding='utf-8').write(
        json.dumps(data, indent=1, ensure_ascii=False) + '\n')
    print('accuracy fixes applied: %d  already-correct: %d' % (applied, already))
    for m in missing:
        print('  NOT APPLIED:', m)
    return 1 if missing else 0


if __name__ == '__main__':
    sys.exit(main())
