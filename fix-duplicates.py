#!/usr/bin/env python3
"""Resolve overlapping tasks (V4 improvement 6).

Only one pair is genuine duplication: the Ligolo-ng card appears almost whole
in both the AD lateral-movement workflow and the pivoting reference, sharing 16
of 19 commands. That one is slimmed in the workflow and left complete in the
reference, and nothing is deleted without first proving the command survives on
the other card.

The other four overlapping pairs are related but genuinely distinct (standalone
vs AD post-exploitation, SeDebugPrivilege vs LSASS dumping, the proof rule vs
the proof command, the ADCS overview vs the ESC deep dive). Those get a
cross-reference rather than a merge.
"""
import json, io, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, 'curriculum.json')

# The AD workflow keeps only what you need in the flow; the reference keeps all.
SLIM = {
    'id': 'v3-ad-8',
    'keep_primary': 3,
    'full': 'v3-pivot-0',
}

SEE_ALSO = {
    'v3-ad-8':  [('v3-pivot-0', 'the full Ligolo-ng reference, including teardown and troubleshooting')],
    'v3-pivot-0': [('v3-ad-8', 'the short version, in the AD lateral-movement flow')],
    'v3-sa-postwin-standalone': [('v3-sa-postwin', 'the AD version, which also checks domain membership')],
    'v3-sa-postwin': [('v3-sa-postwin-standalone', 'the standalone version, without the domain checks')],
    'v3-wpe-2': [('v3-adx-6', 'the full set of LSASS dump methods')],
    'v3-adx-6': [('v3-wpe-2', 'how SeDebugPrivilege is obtained in the first place')],
    'v3-exam-3': [('v3-sa-43', 'the commands that actually capture the proof')],
    'v3-sa-43': [('v3-exam-3', 'what the exam guide requires a proof screenshot to show')],
    'v3-ad-12': [('v3-adx-10', 'the ESC-by-ESC deep dive')],
    'v3-adx-10': [('v3-ad-12', 'the shorter AD CS overview')],
}


def main():
    data = json.load(io.open(SRC, encoding='utf-8'))
    by = {i['id']: i for i in data}
    changes = []

    # ── 1. slim the duplicated Ligolo card ──
    t, full = by.get(SLIM['id']), by.get(SLIM['full'])
    if t and full:
        full_cmds = {c['cmd'] for c in full['commands'] + (full.get('alternatives') or [])}
        kept_p = t['commands'][:SLIM['keep_primary']]
        dropped = []
        # anything beyond the kept primaries moves out only if the reference has it
        for c in t['commands'][SLIM['keep_primary']:] + (t.get('alternatives') or []):
            if c['cmd'] in full_cmds:
                dropped.append(c['cmd'])
            else:
                kept_p.append(c) if len(kept_p) < 4 else t.setdefault(
                    '_keep_alt', []).append(c)
        new_alts = t.pop('_keep_alt', [])
        if dropped:
            t['commands'] = kept_p[:4]
            t['alternatives'] = new_alts
            t.setdefault('interpretation', '')
            t['interpretation'] = (t['interpretation'].rstrip() + ' ' if t['interpretation'] else '') \
                + ('The remaining Ligolo-ng commands — teardown, the alternative '
                   'transports and the troubleshooting steps — are not repeated here; '
                   'they are on the pivoting reference card, which is the complete '
                   'treatment.')
            changes.append(f"{SLIM['id']}: {len(dropped)} duplicated command(s) dropped; "
                           f"every one verified present on {SLIM['full']}")

    # ── 2. cross-references ──
    added = 0
    for tid, refs in SEE_ALSO.items():
        it = by.get(tid)
        if not it:
            continue
        sa = []
        for rid, why in refs:
            r = by.get(rid)
            if not r:
                continue
            sa.append({'id': rid, 'title': r['title'], 'why': why})
        if sa and it.get('seeAlso') != sa:
            it['seeAlso'] = sa
            added += 1
    changes.append(f'cross-references added on {added} task(s)')

    io.open(SRC, 'w', encoding='utf-8').write(
        json.dumps(data, indent=1, ensure_ascii=False) + '\n')
    print('=== duplicate resolution ===')
    for c in changes:
        print('  *', c)
    return 0


if __name__ == '__main__':
    sys.exit(main())
