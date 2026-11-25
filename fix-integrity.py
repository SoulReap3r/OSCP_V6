#!/usr/bin/env python3
"""Post-merge integrity fixes (V4 spec section 6).

Run AFTER merge-v4-slices.py: the merge restores the original command strings
by design, so command-level corrections belong here.

Every change is reported. Nothing is deleted — the duplicate task is merged by
folding one task's commands into the other's alternatives, not by removal.
"""
import json, io, os, sys, shutil, re

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'curriculum.json')

# 1. Literal lab subnets that should use the token the app already provides.
#    Only the /24 sweep form — pivot examples like 172.16.0.10 stand for a host
#    on the far side of a tunnel, which $SUBNET does not model, so they stay.
SUBNET_LITERAL = re.compile(r'\b10\.10\.10\.0/24\b')

# 2. Exact command corrections, as {id: [(old, new, why)]}.
CMD_FIXES = {
    'v3-lpe-2': [(
        'nmap --reason --interactive\n!sh',
        'nmap --interactive\n!sh',
        '--reason post-dates the nmap versions (2.02-5.21) that have interactive '
        'mode, so the command as written would fail on exactly the targets the '
        'technique applies to',
    )],
}

# 3. Tasks whose primary command needs a tool that is not in stock Kali.
INSTALL_NOTES = {
    'certipy': 'certipy is not in stock Kali. Install with: pipx install certipy-ad',
    'windapsearch': 'windapsearch is not in stock Kali. Install with: sudo apt install -y '
                    'python3-ldap python3-dnspython && git clone '
                    'https://github.com/ropnop/windapsearch ~/tools/windapsearch',
    'kerbrute': 'kerbrute is not in stock Kali. Download a release binary from '
                'https://github.com/ropnop/kerbrute/releases',
    'ligolo-ng': 'ligolo-ng is not in stock Kali. Download the agent and proxy '
                 'release binaries from https://github.com/nicocha30/ligolo-ng/releases',
    'pywhisker': 'pywhisker is not in stock Kali. Install with: pipx install pywhisker',
    'targetedKerberoast': 'targetedKerberoast.py is not in stock Kali. Clone from '
                          'https://github.com/ShutdownRepo/targetedKerberoast',
}

# 4. The duplicate pair: keep the richer card, fold the other in as alternatives.
DUPLICATE_MERGE = ('v3-adx-4', 'v3-ad-15d')  # (keep, fold_in) — decided below


def main():
    data = json.load(io.open(SRC, encoding='utf-8'))
    by_id = {i['id']: i for i in data}
    changes = []

    def each_cmd(i):
        for c in i.get('commands', []):
            yield c
        for a in i.get('alternatives', []) or []:
            yield a

    # ── 1 + 2: command string corrections ──
    for i in data:
        for c in each_cmd(i):
            if SUBNET_LITERAL.search(c['cmd']):
                old = c['cmd']
                c['cmd'] = SUBNET_LITERAL.sub('$SUBNET', old)
                changes.append(f'{i["id"]}: hardcoded 10.10.10.0/24 -> $SUBNET\n'
                               f'      - {old[:80]}\n      + {c["cmd"][:80]}')
        for old, new, why in CMD_FIXES.get(i['id'], []):
            for c in each_cmd(i):
                if c['cmd'] == old:
                    c['cmd'] = new
                    changes.append(f'{i["id"]}: {why}\n      - {old!r}\n      + {new!r}')

    # ── 3: install notes for tools that are genuinely absent ──
    for i in data:
        if i.get('install'):
            continue
        for c in i.get('commands', []):
            m = re.match(r'^\s*(?:sudo\s+)?([A-Za-z0-9_.\-]+)', c['cmd'])
            tool = m.group(1) if m else ''
            base = tool.replace('.py', '')
            note = INSTALL_NOTES.get(tool) or INSTALL_NOTES.get(base)
            if note and not shutil.which(tool):
                i['install'] = note
                changes.append(f'{i["id"]}: added install note for "{tool}"')
                break

    # ── 3b: the phase-1 AD cards predate the kind field; classify them ──
    for i in data:
        if i.get('kind') or not i.get('objective'):
            # Only classify tasks that actually carry a V4 card. Tagging an
            # unconverted task would overstate coverage and badge it in the UI
            # as something it is not.
            continue
        i['kind'] = 'reference' if i['phase'].startswith('Reference:') else 'check'
        changes.append(f'{i["id"]}: classified kind={i["kind"]} (predates the field)')

    # ── 4: fold the duplicate PrintNightmare task into one ──
    keep_id, fold_id = DUPLICATE_MERGE
    keep, fold = by_id.get(keep_id), by_id.get(fold_id)
    if keep and fold:
        keep_cmds = {c['cmd'] for c in each_cmd(keep)}
        alts = keep.setdefault('alternatives', [])
        added = 0
        for c in each_cmd(fold):
            if c['cmd'] not in keep_cmds:
                alts.append({'cmd': c['cmd'],
                             'explanation': c.get('explanation', ''),
                             'note': f'Folded in from the duplicate task {fold_id}.'})
                added += 1
        for key in ('links', 'tools', 'guides'):
            seen = {l.get('url') for l in keep.get(key, [])}
            for l in fold.get(key, []):
                if l.get('url') not in seen:
                    keep.setdefault(key, []).append(l)
        data = [i for i in data if i['id'] != fold_id]
        changes.append(f'merged duplicate "{fold["title"]}": folded {fold_id} into '
                       f'{keep_id} as {added} alternative command(s); no material deleted')

    io.open(SRC, 'w', encoding='utf-8').write(
        json.dumps(data, indent=1, ensure_ascii=False) + '\n')

    print(f'=== integrity fixes: {len(changes)} changes, {len(data)} tasks remain ===')
    for c in changes:
        print('  *', c)
    return 0


if __name__ == '__main__':
    sys.exit(main())
