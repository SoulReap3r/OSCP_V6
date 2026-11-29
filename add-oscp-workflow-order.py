#!/usr/bin/env python3
"""Align the card workflow with the OSCP / PEN-200 order (student's Notion
revision notes, pages 01, 10, 11, 13).

Three changes, all additive or pure reordering - no existing prose edited:

1. Proof capture as an in-flow step, not only a reference. The exam awards
   10 pts per standalone for local.txt and the proof must be read from an
   interactive shell with the IP in frame; Atlas previously only mentioned
   local.txt in Exam Rules, the Proof & Loot reference and Report Writing, so a
   linear run went shell -> privesc with no prompt. Adds a "capture local.txt"
   card right after Shell stabilisation, and a per-host proof card at AD
   step 14 (as each host falls, not batched at the end in v3-ad-16).

2. A "triage & decide" card closing Service Enumeration - the standalone
   twin of AD step 10 (v4-ad-10-review). Mentors' checklist steps 4-5: rank
   surfaces by cost vs payoff and set a stop condition BEFORE going deep.
   Also states that web-vs-service order is by evidence, not list position.

3. Reorder the start of both privesc phases to the PEN-200 order
   (17.1 / 18.1): situational awareness ("run FIRST" - which was buried 10th
   and 14th in list order) -> credential hunting as the low-priv user ->
   automated enumerators -> vectors. Pure list move of existing cards.
"""
import json, io
SRC = 'curriculum.json'
d = json.load(io.open(SRC, encoding='utf-8'))
by = {i['id']: i for i in d}

def idx(_id):
    return next(n for n, i in enumerate(d) if i['id'] == _id)

def insert_after(anchor, card):
    assert card['id'] not in by, card['id']
    d.insert(idx(anchor) + 1, card)

EXAM_GUIDE = 'https://help.offsec.com/hc/en-us/articles/360040165632-OSCP-Exam-Guide'

# ---- 1a. local.txt at foothold (after Shell stabilisation) -----------------
insert_after('v3-sa-27', {
    "id": "v3-sa-27p",
    "phase": "Standalone: Initial Access",
    "title": "Capture local.txt NOW - proof of initial access",
    "description": "You have a stable shell: bank the initial-access points "
        "before anything else. Each standalone pays 10 pts for local.txt and the "
        "exam only accepts it read from an interactive shell with the target IP "
        "in the same screenshot. Do it now, not after privesc - a dropped shell "
        "later costs you the proof you already had.",
    "commands": [
        {"cmd": "find / -name local.txt 2>/dev/null",
         "explanation": "Locate it - usually in a low-priv user's home or desktop, not always yours"},
        {"cmd": "cat $(find / -name local.txt 2>/dev/null | head -1) && whoami && hostname && ip addr show",
         "explanation": "Linux: contents + identity + IP in ONE frame - that is what the grader needs"},
        {"cmd": "dir /s /b C:\\*local.txt 2>nul",
         "explanation": "Windows: locate it"},
        {"cmd": "type C:\\Users\\<user>\\Desktop\\local.txt & whoami & hostname & ipconfig",
         "explanation": "Windows: contents + identity + IP in one frame"},
    ],
    "links": [{"label": "OSCP+ Exam Guide - proofs & screenshots", "url": EXAM_GUIDE}],
    "tools": [],
    "guides": [{"label": "OSCP+ Exam Guide", "url": EXAM_GUIDE}],
    "kind": "check",
    "objective": "Secure the 10 initial-access points for this host the moment you have an interactive shell.",
    "env": "either",
    "prereqs": [{"text": "An interactive shell on the target (stabilised - a web shell does NOT count for proof)", "need": "shell"}],
    "expected": "A 32-hex-character string, plus your username, the hostname and "
        "the target IP in the same output. If find returns nothing you may be in "
        "a container, or local.txt lives under another user you cannot read yet.",
    "interpretation": "Screenshot the whole frame - flag, whoami, hostname, IP - "
        "then paste the flag into the exam control panel immediately; it does not "
        "confirm correctness, and unsubmitted flags are zero. A web shell or any "
        "non-interactive channel is explicitly rejected for proof, which is why "
        "this sits after shell stabilisation. No local.txt readable from here is "
        "not a failure: it means the flag belongs to a user you have not reached, "
        "so note it and come back after privesc or a user switch. proof.txt is "
        "the root/Administrator flag and belongs in the post-exploitation step, "
        "not here. In the AD set each host has its own proof - capture per host.",
    "decision": [
        {"set": "done_find", "when": "Flag captured, screenshotted with IP, and submitted in the control panel"},
        {"set": "review", "when": "Shell works but local.txt is unreadable from this user - revisit after privesc"},
        {"set": "blocked", "when": "Only a web shell so far - get an interactive shell first, then return"},
    ],
    "seeAlso": [{"id": "v3-exam-3", "title": "Proof & Screenshot Requirements", "why": "The exact rules the grader applies"},
                {"id": "v3-sa-43", "title": "Capture proof flags", "why": "proof.txt (root) after privesc"}],
})

# ---- 1b. per-host proof in the AD workflow (step 14, as each host falls) ---
insert_after('v4-ad-14-localpriv', {
    "id": "v4-ad-14-proof",
    "phase": "AD Set: Assume-Breach Workflow",
    "step": 14,
    "title": "Capture this host's proof before moving on",
    "description": "Each machine in the AD set carries its own points "
        "(10 / 10 / 20). Take local.txt and proof.txt on THIS host now - "
        "screenshot with IP, submit in the control panel - before you pivot or "
        "move laterally. Batching proofs at the end risks a lost session and a "
        "lost score.",
    "commands": [
        {"cmd": "type C:\\Users\\<user>\\Desktop\\local.txt & whoami & hostname & ipconfig",
         "explanation": "The low-priv flag for this host, with identity and IP in frame"},
        {"cmd": "type C:\\Users\\Administrator\\Desktop\\proof.txt & whoami & hostname & ipconfig",
         "explanation": "The admin/SYSTEM flag once local admin is achieved (step 14)"},
        {"cmd": "dir /s /b C:\\*local.txt C:\\*proof.txt 2>nul",
         "explanation": "If either is not where expected, find it"},
    ],
    "links": [{"label": "OSCP+ Exam Guide - proofs & screenshots", "url": EXAM_GUIDE}],
    "tools": [],
    "guides": [{"label": "OSCP+ Exam Guide", "url": EXAM_GUIDE}],
    "kind": "check",
    "scope": "host",
    "objective": "Bank this host's points the moment you hold the required access, before any lateral move.",
    "env": "windows",
    "prereqs": [{"text": "An interactive shell on this AD host", "need": "shell"}],
    "expected": "Two 32-hex strings (local.txt at user level, proof.txt only as "
        "Administrator/SYSTEM), each in a frame with whoami, hostname and the IP.",
    "interpretation": "Full points on a Windows host need a shell as SYSTEM, "
        "Administrator, or a user with admin privileges - a Medium-integrity admin "
        "shell is usually accepted but read proof.txt from an elevated context if "
        "you can. Submit both flags in the panel as you go; the panel gives no "
        "feedback. If you only have local.txt here, that is still 10 pts - record "
        "it, mark review, and continue the chain; do not sit on an unsubmitted "
        "flag. v3-ad-16 at the end is the final sweep, not the first time you "
        "capture.",
    "decision": [
        {"set": "done_find", "when": "Both flags captured, screenshotted with IP and submitted"},
        {"set": "review", "when": "local.txt submitted but proof.txt needs local admin you do not yet have"},
    ],
    "seeAlso": [{"id": "v3-ad-16", "title": "AD set proof capture - ALL machines", "why": "The end-of-chain sweep that confirms nothing was missed"},
                {"id": "v3-exam-3", "title": "Proof & Screenshot Requirements", "why": "Grader rules"}],
})

# ---- 2. Triage & decide, closing Service Enumeration -----------------------
insert_after('v3-sa-14g', {
    "id": "v3-sa-triage",
    "phase": "Standalone: Service Enumeration",
    "title": "Triage & decide - rank surfaces, set a stop condition",
    "description": "Enumeration is done; do not drift into exploitation by list "
        "order. Rank what you found by evidence, pick ONE surface to go deep on, "
        "and write down when you will stop. This is the standalone twin of the AD "
        "set's consolidate-and-decide step, and the single habit that prevents "
        "rabbit holes under exam pressure.",
    "commands": [
        {"cmd": "grep -h open scans/alltcp.nmap scans/targeted.nmap 2>/dev/null | sort -u",
         "explanation": "One screen of everything open with versions - the raw material for the ranking"},
        {"cmd": "Rank each surface: works without creds? custom content or unusual config? identity/cross-service clues? a clear next test? High = yes to these; Low = default content, login wall with no creds, nothing new after the timebox",
         "explanation": "The mentors' triage criteria - evidence, not gut"},
        {"cmd": "Write the decision in your notes: '<host>: pursuing <surface> because <evidence>; stop and re-triage after <N> min with no new evidence'",
         "explanation": "A stop condition set BEFORE you start is the only one you will honour"},
    ],
    "links": [{"label": "Mentors' engagement checklist (notes page 11)", "url": "https://app.notion.com/p/426eee95ce3881c49c91d5f878d9552e"}],
    "tools": [],
    "guides": [{"label": "OSCP+ Exam Guide", "url": EXAM_GUIDE}],
    "kind": "check",
    "objective": "Turn the enumeration output into one deliberate choice of attack surface, with a timebox, before touching an exploit.",
    "env": "kali",
    "prereqs": [{"text": "Full TCP (+ UDP top ports) and targeted service scans complete", "need": "scan"}],
    "expected": "A short ranked list - usually one High surface (most often web, or "
        "an unauthenticated service with custom content) and several Lows - plus "
        "a written stop time. If everything ranks Low, that is itself the finding: "
        "re-check the scan coverage (UDP, all 65535 TCP, vhosts) before concluding.",
    "interpretation": "Web Attacks and Service Exploitation sit next to each other "
        "in this workbook but the order you work them is decided HERE, by evidence, "
        "not by which phase is listed first - web is the most common standalone "
        "foothold, but an anonymous FTP with a web root or a null SMB share with "
        "scripts outranks a static site. A version string plus a searchsploit hit "
        "is a High on its own. When the timebox expires with no new evidence, come "
        "back to this card and pick the next surface rather than digging deeper on "
        "a hunch; note why you stopped so you do not re-run it later. Also reuse "
        "this step after every foothold - new access changes the ranking.",
    "decision": [
        {"set": "done_find", "when": "One surface chosen with a reason and a stop time - go to its exploitation card"},
        {"set": "review", "when": "Nothing ranks High - re-check scan coverage (UDP, full TCP, vhosts) before exploitation"},
        {"set": "done_none", "when": "Re-triaged after the timebox and switched surface - record the dead end"},
    ],
    "seeAlso": [{"id": "v4-ad-10-review", "title": "Consolidate findings and decide the next move", "why": "The AD-set version of this step"},
                {"id": "v3-ref-7a", "title": "I'm stuck - emergency checklist", "why": "When the timebox keeps expiring"}],
})

# ---- 3. PEN-200 order at the top of each privesc phase ----------------------
def move_to_phase_front(phase, ids):
    """ids in desired final order; everything else keeps its relative order."""
    for cid in reversed(ids):
        card = next(i for i in d if i['id'] == cid)
        d.remove(card)
        first = next(n for n, i in enumerate(d) if i['phase'] == phase)
        d.insert(first, card)

move_to_phase_front('Standalone: Windows Privilege Escalation', ['v3-wpe-0', 'v3-sa-41', 'v3-sa-37'])
move_to_phase_front('Standalone: Linux Privilege Escalation',   ['v3-lpe-0', 'v3-sa-35', 'v3-sa-28'])

io.open(SRC, 'w', encoding='utf-8').write(json.dumps(d, indent=1, ensure_ascii=False) + '\n')
print('ok', len(d), 'tasks')
