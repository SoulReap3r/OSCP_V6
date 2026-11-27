#!/usr/bin/env python3
"""Merge converted V4 slices back into curriculum.json.

Every slice is re-validated against its source before anything is written, and
the merge is all-or-nothing: if any slice fails, the curriculum is untouched.

Task order and every field the conversion was not asked to produce (links,
tools, guides) are carried over from the original task, so a slice cannot drop
curated reference links.
"""
import json, io, os, sys, subprocess, glob

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, 'curriculum.json')
SLICES = os.path.join(HERE, 'v4work', 'slices')
OUT = os.path.join(HERE, 'v4work', 'out')
VALIDATOR = os.path.join(HERE, 'v4work', 'validate.py')

# Tasks deliberately removed from the curriculum after their slice was converted.
# Their converted entries are dropped rather than failing the merge, but they are
# listed explicitly so a genuinely unknown id is still a hard error.
RETIRED = {
    'v3-ad-15d',   # duplicate PrintNightmare; folded into v3-adx-4 with all its commands
    'v3-sa-2c',    # AutoRecon; removed from the recon workflow on request
    'v3-sa-36e',   # duplicate Python library hijacking; folded into v3-lpe-6
}

# Fields the conversion owns; everything else is inherited from the original.
CONVERTED_FIELDS = ('kind', 'objective', 'env', 'prereqs', 'expected',
                    'interpretation', 'decision', 'alternatives', 'conditional',
                    'install', 'commands', 'description')


def main():
    names = sorted(os.path.basename(p)[:-5] for p in glob.glob(os.path.join(OUT, '*.json')))
    if not names:
        sys.exit('no converted slices in v4work/out/')

    # 1. validate everything first
    failed = []
    for n in names:
        sp, op = os.path.join(SLICES, n + '.json'), os.path.join(OUT, n + '.json')
        if not os.path.exists(sp):
            failed.append(f'{n}: no matching slice'); continue
        r = subprocess.run([sys.executable, '-I', VALIDATOR, sp, op],
                           capture_output=True, text=True)
        print(r.stdout.strip())
        if r.returncode != 0:
            failed.append(n)
    if failed:
        print('\nREFUSING TO MERGE — these slices did not validate: ' + ', '.join(failed))
        return 1

    # 2. merge
    data = json.load(io.open(SRC, encoding='utf-8'))
    by_id = {i['id']: i for i in data}
    merged = 0
    retired = 0
    unknown = []
    for n in names:
        for conv in json.load(io.open(os.path.join(OUT, n + '.json'), encoding='utf-8')):
            if conv['id'] in RETIRED:
                retired += 1; continue
            orig = by_id.get(conv['id'])
            if orig is None:
                unknown.append(conv['id']); continue
            for f in CONVERTED_FIELDS:
                if f in conv:
                    orig[f] = conv[f]
            merged += 1
    if unknown:
        print('REFUSING TO MERGE — unknown ids: ' + ', '.join(unknown))
        return 1

    io.open(SRC, 'w', encoding='utf-8').write(
        json.dumps(data, indent=1, ensure_ascii=False) + '\n')

    conv_n = sum(1 for i in data if i.get('objective'))
    print(f'\nmerged {merged} converted tasks from {len(names)} slices'
          + (f'; skipped {retired} retired task(s)' if retired else ''))
    print(f'curriculum: {conv_n}/{len(data)} tasks now carry V4 fields')
    return 0


if __name__ == '__main__':
    sys.exit(main())
