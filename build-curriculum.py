#!/usr/bin/env python3
"""Generate curriculum.js from curriculum.json.

curriculum.json stays the editable source of truth. Browsers block fetch()
of local files over file://, so the app ships the same data as a plain
script that assigns window.__CURRICULUM__ — that is what lets index.html
be opened by double-click with no web server running.

Run this after any edit to curriculum.json:
    python build-curriculum.py
"""
import json, os, sys, io

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, 'curriculum.json')
OUT = os.path.join(HERE, 'curriculum.js')

def main():
    with io.open(SRC, encoding='utf-8') as fh:
        data = json.load(fh)

    if not isinstance(data, list) or not data:
        sys.exit('curriculum.json is not a non-empty list')

    ids = [i['id'] for i in data]
    if len(set(ids)) != len(ids):
        sys.exit('duplicate ids in curriculum.json')

    payload = json.dumps(data, ensure_ascii=False, separators=(',', ':'))
    # </script> inside any string would end the tag early
    payload = payload.replace('</', '<\\/')

    with io.open(OUT, 'w', encoding='utf-8') as fh:
        fh.write('/* GENERATED FROM curriculum.json — run build-curriculum.py after editing. */\n')
        fh.write('window.__CURRICULUM__=')
        fh.write(payload)
        fh.write(';\n')

    print('curriculum.js written: %d items, %d KB' % (len(data), os.path.getsize(OUT) // 1024))

if __name__ == '__main__':
    main()
