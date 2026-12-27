#!/usr/bin/env python3
"""Active cred picker groups (2026-12-16): the vault split by what a cred can
fire - passwords, NT hashes (domain ones marked 🟡), machine accounts, crack-only,
key / ticket, UNKNOWN TYPE - then the bulk spray lists. Empty groups are left
out. A crack-only pick (DCC2) shows its tooltip and greys every spray / PtH
line on the cards with a note, and never fills its secret into them. An
untyped cred gets a Loot warning and a Type picker. Fake values throughout."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pw import atlas, Checks

chk = Checks()
NT = 'aad3b435b51404eeaad3b435b51404ee:' + '1' * 32
DCC2_TIP = "DCC2 hashes are crack-only. Crack to plaintext first, then switch Active Cred to the plaintext entry."
LABELS = {
    'pw': 'Passwords',
    'nt': 'NT hashes',
    'machine': 'Machine accounts',
    'crack': 'Crack-only (cannot spray/PtH)',
    'other': 'Key / ticket (use with its own tool)',
    'unknown': 'UNKNOWN TYPE — set type in Loot to use',
    'lists': 'Bulk spray lists',
}
# one cred per group, in vault order (the picker number is index + 1)
CREDS = [
    ('unknown', "{user:'support',secret:'Supp0rt!',domain:'corp.local',machine:'MS01'}"),
    ('pw', "{user:'jdoe',secret:'Summer2024!',kind:'password',domain:'corp.local',machine:'MS01'}"),
    ('nt', "{user:'celia',secret:arguments[0],kind:'ntlm',domain:'corp.local',machine:'MS01'}"),
    ('pw', "{user:'localadm',secret:'L0calPw!',kind:'password',domain:'',machine:'MS01'}"),
    ('nt', "{user:'Administrator',secret:arguments[0],kind:'ntlm',domain:'',machine:'MS01'}"),
    ('machine', "{user:'MS01$',secret:arguments[0],kind:'ntlm',domain:'corp.local',machine:'MS01'}"),
    ('crack', "{user:'web_svc',secret:'$DCC2$10240#web_svc#'+'4'.repeat(32),kind:'dcc2',domain:'corp.local',machine:'MS01'}"),
    ('crack', "{user:'sql_svc',secret:'$krb5tgs$23$*sql_svc$CORP.LOCAL$corp.local/sql_svc*$aa$bb',kind:'kerberoast',domain:'corp.local',machine:'MS01'}"),
    ('other', "{user:'deploy',secret:'-----BEGIN OPENSSH PRIVATE KEY-----',kind:'key',domain:'',machine:'MS01'}"),
]
BOX = "{...fresh('MS01'),target:'10.10.80.22',role:'member',domain:'corp.local',os:'windows'},{...fresh('DC01'),target:'10.10.80.10',role:'dc',domain:'corp.local',os:'windows'}"


def load(js, page, creds):
    js("state={version:2,active:0,workspaces:[" + BOX + "],loot:{creds:[" + ','.join(creds)
       + "],flags:[]},domainChecks:{},credVal:{}};reconcileLootScopes();save();fields();renderAll()", NT)
    page.wait_for_timeout(250)


def groups(js):
    g = js("""return [...document.querySelectorAll('#cfg-cred optgroup')].map(g=>({label:g.label,
        opts:[...g.querySelectorAll('option')].map(o=>({v:o.value,raw:o.textContent,t:o.textContent.replace(/🟡 |🔵 /gu,''),dis:o.disabled,cls:o.className,title:o.title}))}))""")
    ids = {label: gid for gid, label in LABELS.items()}
    return [{**x, 'id': ids.get(x['label'])} for x in g]


with atlas(960, 1400) as (page, js, qsa, texts, attrs, errors):
    # ── every group populated, in the spec's order ─────────────────────────────
    load(js, page, [c for _, c in CREDS])
    g = groups(js)
    order = ['pw', 'nt', 'machine', 'crack', 'other', 'unknown', 'lists']
    chk('all groups present, in order: passwords, NT hashes, machine, crack-only, key/ticket, unknown, bulk lists',
        [x['id'] for x in g] == order, str([x['id'] for x in g]))
    chk('group labels read as specified', all(x['label'] == LABELS[x['id']] for x in g), str([x['label'] for x in g]))
    byid = {x['id']: x for x in g}
    for n, (gid, _) in enumerate(CREDS, 1):
        user = js("return state.loot.creds[arguments[0]].user", n - 1)
        chk(f'#{n} {user} sits in {gid} and keeps its vault number',
            any(o['v'] == str(n - 1) and o['t'].startswith(f'{n} · {user}') for o in byid[gid]['opts']), str(byid[gid]['opts']))
    marked = {o['t'].split(' · ')[1].split(' ')[0]: '🟡' in o['raw'] for gid in ('pw', 'nt') for o in byid[gid]['opts']}
    chk('in the shared groups the domain accounts carry the marker and the local ones do not',
        marked == {'jdoe': True, 'celia': True, 'localadm': False, 'Administrator': False}, str(marked))
    m = byid['machine']['opts']
    chk('machine group opens with the disabled "rare on OSCP" subtitle',
        m[0]['dis'] and m[0]['t'] == "not useful unless you need the box's own hash context (rare on OSCP)" and m[0]['cls'] == 'cred-grp-sub', str(m[0]))
    chk('no subtitle on the other groups', all(not o['dis'] for x in g if x['id'] != 'machine' for o in x['opts']))
    ck = byid['crack']['opts']
    chk('crack-only entries carry the muted class', all(o['cls'] == 'cred-opt-crack' for o in ck) and len(ck) == 2, str(ck))
    chk('DCC2 entry tooltip is the crack-first text', ck[0]['title'] == DCC2_TIP, ck[0]['title'])
    chk('Kerberoast entry names its own type', ck[1]['title'].startswith('Kerberoast (TGS) hashes are crack-only.'), ck[1]['title'])
    sty = js("""const o=document.querySelector('#cfg-cred option.cred-opt-crack'),p=document.querySelector('#cfg-cred optgroup[label="Passwords"] option');
        const a=getComputedStyle(o),b=getComputedStyle(p);return [a.fontStyle,a.color,b.color]""")
    chk('crack-only entries render italic in a muted colour', sty[0] == 'italic' and sty[1] != sty[2], str(sty))
    chk('bulk spray lists still hold the four pairs',
        [o['v'] for o in byid['lists']['opts']] == ['L:du-pw', 'L:du-h', 'L:lu-h', 'L:lu-pw'])
    chk('the blank pick stays first, outside the groups',
        js("return [document.querySelector('#cfg-cred').firstElementChild.tagName,document.querySelector('#cfg-cred').firstElementChild.value]") == ['OPTION', ''])

    # ── each group alone: only it and the lists show; empty groups never render ─
    for gid, c in CREDS:
        load(js, page, [c])
        ids = [x['id'] for x in groups(js)]
        chk(f'only {gid} populated -> picker shows [{gid}, lists]', ids == [gid, 'lists'], str(ids))
    load(js, page, [])
    chk('empty vault -> only the bulk lists group, blank reads "no creds yet"',
        [x['id'] for x in groups(js)] == ['lists'] and js("return $('cfg-cred').options[0].textContent") == 'no creds yet')
    chk('no empty optgroup is ever drawn', js("return [...document.querySelectorAll('#cfg-cred optgroup')].every(g=>g.querySelector('option'))"))

    # ── unknown type: Loot warns, the Type cell picks it, the cred moves group ─
    load(js, page, [c for _, c in CREDS])
    js("setPage('loot');renderAll()"); page.wait_for_timeout(300)
    warn = js("return (document.querySelector('#loot-body .loot-untyped-warn')||{}).textContent||''")
    chk('Loot shows one warning line naming the untyped cred', warn.startswith('⚠ 1 credential has no type (support)') and 'set Type' in warn, warn)
    chk('the untyped row has a Type picker, typed rows do not',
        js("return document.querySelectorAll('#loot-body select.loot-kind-set').length") == 1)
    js("const s=document.querySelector('#loot-body select.loot-kind-set');s.value='password';s.onchange()"); page.wait_for_timeout(250)
    chk('setting the type stores it and clears the warning',
        js("return state.loot.creds[0].kind") == 'password' and not js("return !!document.querySelector('#loot-body .loot-untyped-warn')"))
    ids = [x['id'] for x in groups(js)]
    chk('support leaves UNKNOWN TYPE for Passwords', 'unknown' not in ids
        and any(o['t'].startswith('1 · support') for x in groups(js) if x['id'] == 'pw' for o in x['opts']), str(ids))

    # ── crack-only Active cred: tooltip, and the spray card will not fire it ───
    js("setPage('checklist');state.active=0;phase='AD Set: 6 Spray & Paths';showAllTabs=true;renderAll()"); page.wait_for_timeout(300)
    js("const s=$('cfg-cred');s.value='6';s.onchange()"); page.wait_for_timeout(300)
    chk('picking the DCC2 entry makes it the active cred (no silent swap)', js("return (activeCred()||{}).user") == 'web_svc')
    tip = js("return [...document.querySelectorAll('.cred-tip')].map(e=>e.textContent)")
    chk('picking it shows the crack-only tooltip', tip == [DCC2_TIP], str(tip))
    chk('the picker itself reads muted while a crack-only cred is active',
        js("return $('cfg-cred').classList.contains('cred-crack-active')"))
    card = js("""const c=document.querySelector('.task-card[data-id="v3-ad-5"]');c.querySelectorAll('details').forEach(d=>d.open=true);
        return [...c.querySelectorAll('.cmd-block')].map(b=>({cmd:(b.querySelector('code.cmd-code')||{}).textContent||'',
          blocked:b.classList.contains('cmd-cred-blocked'),note:(b.querySelector('.cmd-cred-block')||{}).textContent||''}))""")
    blocked = [b for b in card if b['blocked']]
    chk('Password spraying: every line that takes the secret is greyed', len(blocked) >= 3
        and all("<PASS>" in b['cmd'] or "'password'" in b['cmd'] for b in blocked), str([b['cmd'][:60] for b in blocked]))
    chk('each greyed line says this cred cannot fire it',
        all(b['note'].startswith("This cred can't fire this command: web_svc is a crack-only DCC2 hash.") for b in blocked), str(blocked[:1]))
    chk('the DCC2 secret is never substituted into a card line', not any('$DCC2$' in b['cmd'] for b in card))
    free = [b for b in card if not b['blocked']]
    chk('lines with no secret (net accounts, list files, a typed guess) stay live',
        any(b['cmd'].startswith('net accounts') for b in free) and any('Password123!' in b['cmd'] for b in free)
        and any('users_local.txt -p passwords_local.txt' in b['cmd'] for b in free), str([b['cmd'][:50] for b in free]))
    chk('sub() keeps <PASS> unfilled for the DCC2 cred on an nxc line',
        "-p '<PASS>'" in js("return sub(\"nxc smb $IP -u '<USER>' -p '<PASS>'\")"))
    chk('a hash-identify line is not treated as auth', not js("return cmdNeedsSecret(\"hashid2 '<HASH>'\")"))

    # ── back to a plaintext: the lines fire again, the tooltip goes ────────────
    js("const s=$('cfg-cred');s.value='1';s.onchange()"); page.wait_for_timeout(300)
    chk('switching to the plaintext clears the tooltip and the muted picker',
        not js("return !!document.querySelector('.cred-tip')") and not js("return $('cfg-cred').classList.contains('cred-crack-active')"))
    n = js("""const c=document.querySelector('.task-card[data-id="v3-ad-5"]');return c.querySelectorAll('.cmd-cred-blocked').length""")
    chk('no greyed lines with a plaintext active', n == 0, str(n))
    chk("jdoe's password fills the spray line",
        any("-p 'Summer2024!'" in x for x in js("""return [...document.querySelectorAll('.task-card[data-id="v3-ad-5"] code.cmd-code')].map(e=>e.textContent)""")))
    chk('no JS errors', not errors, str(errors))

chk.finish()
