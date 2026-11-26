#!/usr/bin/env python3
"""Repair the reference links on the Standalone: Web Attacks tasks.

The links in that phase are displaced by 15 positions: the SQL injection cards
point at LFI documentation, the LFI cards point at SSTI, and so on. 30 tasks
show a clean +15 offset and the tail is wrong in other ways, so this reassigns
links by TOPIC rather than trying to unshift.

No URL is invented. Every link here is an existing label/url pair harvested
from the curriculum itself; this script only decides which task each belongs
to. Any label it cannot resolve is reported and the task keeps what it had.
"""
import json, io, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, 'curriculum.json')
PHASE = 'Standalone: Web Attacks'

# task id -> the labels its links should carry, in order
ASSIGN = {
 'v3-sa-web0': ['HackTricks – Web Methodology', 'Gobuster Vhost Mode'],
 'v3-sa-15':   ['PortSwigger – SQL Injection', 'PayloadsAllTheThings – SQLi'],
 'v3-sa-16':   ['HackTricks – LFI', 'PayloadsAllTheThings – LFI'],
 'v3-sa-17':   ['HackTricks – RFI', 'PayloadsAllTheThings – RFI'],
 'v3-sa-18':   ['HackTricks – Command Injection', 'PortSwigger – OS Command Injection'],
 'v3-sa-19':   ['HackTricks – File Upload', 'PayloadsAllTheThings – Upload'],
 'v3-sa-20':   ['HackTricks – WordPress', 'HackTricks – Drupal'],
 'v3-sa-21':   ['HackTricks – SSTI', 'PayloadsAllTheThings – SSTI'],
 'v3-sa-22':   ['HackTricks – XXE', 'PortSwigger – XXE'],
 'v3-sa-23':   ['HackTricks – Deserialization', 'PayloadsAllTheThings – Deserialization'],
 'v3-sa-24':   ['HackTricks – Brute Force', 'SecLists – Default Creds'],
 'v3-sa-24a':  ['HackTricks – SSRF', 'PortSwigger – SSRF'],
 'v3-sa-24b':  ['HackTricks – Path Traversal', 'PortSwigger – Path Traversal'],
 'v3-sa-24c':  ['HackTricks – API Pentesting', 'OWASP API Security Top 10'],
 'v3-sa-24d':  ['HackTricks – JWT', 'PortSwigger – JWT Attacks'],
 'v3-sa-24e':  ['HackTricks – Vhost Enum', 'Gobuster Vhost Mode'],

 'v3-web-0':   ['PortSwigger – UNION Attacks', 'PayloadsAllTheThings – MySQL'],
 'v3-web-1':   ['HackTricks – MSSQL Injection', 'PayloadsAllTheThings – MSSQL'],
 'v3-web-2':   ['HackTricks – PostgreSQL Injection', 'PayloadsAllTheThings – PostgreSQL'],
 'v3-web-3':   ['PortSwigger – Auth Bypass via SQLi', 'PayloadsAllTheThings – Auth Bypass'],
 'v3-web-4':   ['PortSwigger – Blind SQLi', 'PayloadsAllTheThings – Blind SQLi'],
 'v3-web-5':   ['HackTricks – NoSQL Injection', 'PayloadsAllTheThings – NoSQL'],
 'v3-web-6':   ['PayloadsAllTheThings – LFI Windows', 'HackTricks – LFI'],
 'v3-web-7':   ['PayloadsAllTheThings – LFI Linux', 'HackTricks – LFI'],
 'v3-web-8':   ['HackTricks – LFI to RCE', 'PHP Session Poisoning Writeup'],
 'v3-web-9':   ['HackTricks – LFI to RCE via Logs', 'Log Poisoning Guide'],
 'v3-web-10':  ['HackTricks – Upload Bypass', 'PayloadsAllTheThings – Upload Bypass'],
 'v3-web-11':  ['HackTricks – IIS Upload', 'IIS Web Shell Upload'],
 'v3-web-12':  ['HackTricks – SSTI Twig', 'PayloadsAllTheThings – Twig'],
 'v3-web-13':  ['PayloadsAllTheThings – SSTI ERB', 'HackTricks – SSTI'],
 'v3-web-14':  ['SSTI Detection Methodology', 'PayloadsAllTheThings – SSTI'],
 'v3-web-15':  ['PortSwigger – Blind XXE', 'PayloadsAllTheThings – XXE'],
 'v3-web-16':  ['HackTricks – Bypass Filters', 'PayloadsAllTheThings – Cmd Injection'],
 'v3-web-17':  ['HackTricks – Web Pentesting', 'PayloadsAllTheThings'],
 'v3-web-18':  ['HackTricks – Web Pentesting', 'PayloadsAllTheThings'],
 'v3-web-19':  ['HackTricks – Web Pentesting', 'PayloadsAllTheThings'],
 'v3-web-20':  ['HackTricks – WebDAV', 'Cadaver Manual'],
 'v3-web-21':  ['HackTricks – CGI', 'Shellshock Exploit Guide'],
 'v3-web-22':  ['HackTricks – Web Pentesting', 'PayloadsAllTheThings'],
 'v3-web-23':  ['HackTricks – Web Pentesting', 'PayloadsAllTheThings'],
 'v3-web-24':  ['HackTricks – Web Pentesting', 'PayloadsAllTheThings'],
 'v3-web-25':  ['HackTricks – Web Pentesting', 'PayloadsAllTheThings'],
 'v3-web-26':  ['HackTricks – Web Pentesting', 'PayloadsAllTheThings'],
 'v3-web-27':  ['HackTricks – Web Pentesting', 'PayloadsAllTheThings'],
 'v3-web-28':  ['HackTricks – WordPress', 'HackTricks – Brute Force'],
 'v3-web-29':  ['HackTricks – WordPress', 'PayloadsAllTheThings'],
 'v3-web-30':  ['HackTricks – Drupal', 'PayloadsAllTheThings'],
 'v3-web-31':  ['HackTricks – Web Pentesting', 'PayloadsAllTheThings'],
 'v3-web-32':  ['HackTricks – IIS', 'IIS ShortName Scanner'],
 'v3-web-33':  ['HackTricks – Web Pentesting', 'PayloadsAllTheThings'],
 'v3-web-34':  ['HackTricks – Web Pentesting', 'PayloadsAllTheThings'],
 'v3-web-35':  ['HackTricks – Web Pentesting', 'PayloadsAllTheThings'],
 'v3-web-36':  ['HackTricks – Web Pentesting', 'PayloadsAllTheThings'],
 'v3-web-37':  ['HackTricks – Web Pentesting', 'PayloadsAllTheThings'],
 'v3-web-38':  ['HackTricks – Web Pentesting', 'PayloadsAllTheThings'],
 'v3-web-39':  ['HackTricks – Java Deserialization', 'Ysoserial GitHub'],
 'v3-web-40':  ['HackTricks – PHP Deserialization', 'PayloadsAllTheThings – PHP Deser'],
 'v3-web-41':  ['HackTricks – PHP Deserialization', 'PayloadsAllTheThings'],
 'v3-web-42':  ['HackTricks – Web Pentesting', 'PayloadsAllTheThings'],
 'v3-web-43':  ['HackTricks – Web Pentesting', 'PayloadsAllTheThings'],
 'v3-web-44':  ['HackTricks – Web Pentesting', 'PayloadsAllTheThings'],
}


def main():
    data = json.load(io.open(SRC, encoding='utf-8'))

    # harvest every label -> url pair the curriculum already contains
    vocab = {}
    for i in data:
        for l in (i.get('links') or []) + (i.get('tools') or []):
            if isinstance(l, dict) and l.get('label') and l.get('url'):
                vocab.setdefault(l['label'], l['url'])

    missing = sorted({lab for labs in ASSIGN.values() for lab in labs} - set(vocab))
    if missing:
        print('REFUSING: these labels are not in the curriculum vocabulary, so a URL '
              'would have to be invented:')
        for m in missing:
            print('   ', m)
        return 1

    changed = unchanged = 0
    for i in data:
        if i['phase'] != PHASE or i['id'] not in ASSIGN:
            continue
        new = [{'label': lab, 'url': vocab[lab]} for lab in ASSIGN[i['id']]]
        if i.get('links') == new:
            unchanged += 1
        else:
            i['links'] = new
            changed += 1

    io.open(SRC, 'w', encoding='utf-8').write(
        json.dumps(data, indent=1, ensure_ascii=False) + '\n')
    covered = sum(1 for i in data if i['phase'] == PHASE)
    print(f'web links reassigned: {changed} changed, {unchanged} already correct, '
          f'{covered} tasks in the phase')
    print('no URL invented - every link reuses a label/url pair already in the curriculum')
    return 0


if __name__ == '__main__':
    sys.exit(main())
