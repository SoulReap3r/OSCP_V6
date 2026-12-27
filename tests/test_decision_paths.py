#!/usr/bin/env python3
"""Every check card must tell you what to do next, on every outcome.

A decision row that states an outcome and stops is where the workflow breaks:
you read "every credential was refused", agree with it, and sit there. These
checks are structural - they do not care what a card says, only that each
branch exists and ends in an instruction."""
import os, sys, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pw import atlas, Checks

chk = Checks()
ACTION = re.compile(r'\b(go|move|try|retry|come back|then|next|record|feed|spray|run|return|'
                    r'note|stop|skip|pull|read|check|look|dump|crack|use|keep|mount|reach|work|stay|'
                    r'complete|nothing to do)\b',   # COMPLETE is itself the instruction
                    re.I)

with atlas() as (page, js, qsa, texts, attrs, errors):
    cards = js("return data.filter(i=>i.kind==='check')")
    chk('there are check cards to audit', len(cards) > 200, f'{len(cards)} cards')

    no_dec = [c['id'] for c in cards if not c.get('decision')]
    chk('every check card has a decision block', not no_dec, str(no_dec[:5]))

    def missing(pred):
        return [c['id'] for c in cards if not pred({x['set'] for x in c['decision']})]
    chk('every card has a success branch', not missing(lambda s: s & {'done_find', 'done'}),
        str(missing(lambda s: s & {'done_find', 'done'})[:5]))
    chk('every card has a clean-negative branch', not missing(lambda s: 'done_none' in s),
        str(missing(lambda s: 'done_none' in s)[:5]))
    chk('every card has an unresolved branch', not missing(lambda s: s & {'review', 'blocked'}),
        str(missing(lambda s: s & {'review', 'blocked'})[:5]))

    dead = [c['id'] for c in cards
            if not all(ACTION.search(x['when']) for x in c['decision'])]
    chk('every decision row ends in something to do', not dead, f'{len(dead)} rows: {dead[:5]}')

    eva = [c['id'] for c in cards
           # "Record it in Evidence" or the workbook wording "Record the host and service ..."
           if not any(re.search(r'Evidence|\brecord', x['when'], re.I) for x in c['decision'] if x['set'] in ('done_find', 'done'))]
    chk('every success branch reminds you to record the evidence', not eva,
        f'{len(eva)} cards: {eva[:5]}')

    # A clean negative must not be sent to the attack card for a service that
    # gave nothing - that is the wrong direction and was a real bug.
    back = []
    for c in cards:
        if not c['id'].startswith('v6-exp-'):
            continue
        for x in c['decision']:
            if x['set'] == 'done_none' and 'enumeration' in x['when'].lower():
                back.append(c['id'])
    chk('a clean negative is never sent back to enumeration', not back, str(back[:5]))

    # The next card is data, not frozen text, so it can be resolved against
    # the box in front of you instead of pointing at a folded-away tab.
    nxt = [c for c in cards for x in c['decision'] if x.get('next')]
    chk('decision rows carry a next-card id, not a baked-in title',
        len(nxt) > 100, f'{len(nxt)} rows')
    ids = {c['id'] for c in js("return data")}
    dangling = [x['next'] for c in cards for x in c['decision']
                if x.get('next') and x['next'] not in ids]
    chk('every next-card id resolves to a real card', not dangling, str(dangling[:5]))
    chk('no title was left behind in the text',
        not [c['id'] for c in cards for x in c['decision']
             if x.get('next') and 'Next:' in x['when']])

    chk('no doubled COMPLETE wording',
        not [c['id'] for c in cards
             for x in c['decision'] if re.search(r'COMPLETE\.\s*COMPLETE', x['when'])])
    # ── what the page prints, on an AD host and on a standalone ─────────────
    # The same outcome (a credential, SYSTEM) leads to a different card on each,
    # and a "Next:" that points at a hidden card silently names another one.
    def nexts(cid, role):
        return js("""const [id,role]=arguments[0];
          state={version:2,active:0,workspaces:[{...fresh('T'),target:'10.0.0.11',os:'windows',role:role,
            ports:[{port:'445',open:true},{port:'1433',open:true}],checks:{}}],loot:{creds:[],flags:[]},credVal:{},domainChecks:{}};
          phase=data.find(x=>x.id===id).phase;save();fields();renderChecklist();
          const card=document.querySelector('[data-id="'+id+'"]');
          return card?[...card.querySelectorAll('.decision-when')].map(e=>e.textContent):[]""", [cid, role])
    title = lambda cid: re.sub(r'\s*\([^)]*\)\s*$', '', js("return data.find(x=>x.id===arguments[0]).title", cid))
    ROUTES = [  # card, role, goes to, must not go to
        ('v6-exp-mssql', 'member', 'v3-ad-newcred-loop', None),
        ('v6-exp-mssql', 'standalone', 'v3-sa-triage', 'v3-ad-newcred-loop'),
        ('v3-sa-39', 'member', 'v3-sa-postwin', 'v8-sa-proof-win'),
        ('v3-sa-39', 'standalone', 'v8-sa-proof-win', 'v3-sa-postwin'),
        ('v3-sa-postwin', 'member', 'v3-pivot-0', None),
        ('v3-pivot-0', 'member', 'v3-ade-0', None),
        ('v3-ade-0', 'member', 'v4-ad-12-services', None),
        ('v4-ad-12-services', 'member', 'v3-sa-triage', None),
        ('v3-ad-6', 'member', 'v4-ad-state', None),
        ('v3-ad-14', 'member', 'v10-ad-paths', None),
        ('v3-ad-15', 'member', 'v3-ad-16', 'v3-ad-15a'),
        ('v3-ad-16', 'member', None, 'v3-adx-0'),
    ]
    for cid, role, to, never in ROUTES:
        got = nexts(cid, role)
        chk(f'{cid} on a {role} host leads to {to or "no other card"}',
            bool(got) and (not to or any(f' Next: {title(to)}.' in g for g in got))
            and (not never or not any(f' Next: {title(never)}.' in g for g in got)), str(got))

    # Gaps found on the lab runs: each must be readable on its rendered card.
    def body(cid, role):
        return js("""const [id,role]=arguments[0];
          state={version:2,active:0,workspaces:[{...fresh('T'),target:'10.0.0.11',os:'windows',role:role,
            ports:[{port:'80',open:true,note:'http Microsoft IIS httpd 10.0'},{port:'445',open:true}],checks:{}}],
            loot:{creds:[],flags:[]},credVal:{},domainChecks:{}};
          phase=data.find(x=>x.id===id).phase;save();fields();renderChecklist();
          const card=document.querySelector('[data-id="'+id+'"]');
          return card?card.textContent:''""", [cid, role]) or ''
    GAPS = [
        ('v3-sa-web0', 'standalone', ['db,sqlite,sqlite3,sql', 'Invalid Hostname']),
        ('v3-sa-3', 'standalone', ['db,sqlite,sqlite3,sql']),
        ('v3-web-36', 'standalone', ['db,sqlite,sqlite3']),
        ('v3-sa-24a', 'standalone', ['--data-urlencode', '__RequestVerificationToken', 'Judge it by your listener']),
        ('v3-ad-identify', 'member', ['names for the starting credential', 'Reconnect the VPN']),
        ('v3-pivot-0', 'member', ['Agent dropped', 'reconnect the lab VPN']),
        ('v3-sa-42a', 'standalone', ['NAME NOT FOUND']),
    ]
    for cid, role, wants in GAPS:
        text = body(cid, role)
        for want in wants:
            chk(f'{cid} shows "{want}"', want in text, f'{len(text)} chars rendered')

    chk('no JS errors', not errors, str(errors))

chk.finish()
