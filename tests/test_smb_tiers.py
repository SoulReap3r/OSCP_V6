#!/usr/bin/env python3
"""SMB access tiers (2026-12-16). The Service Enumeration / Exploitation tabs
open with a prerequisite callout on standalone and AD boxes alike. The SMB
exploitation card reads anonymous -> any valid cred (list, browse, pull,
impacket-smbclient) -> local admin (nxc -x, psexec, wmiexec, smbexec), and the
admin lines carry a NEEDS LOCAL ADMIN tag that greys them for a cred with only
a login on this box. smbmap is never a primary and always carries the signing
note. impacket-smbclient has a Tools card; the share spider has three caps."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pw import atlas, Checks

chk = Checks()
NT = 'aad3b435b51404eeaad3b435b51404ee:' + '1' * 32
ENUM, EXPL = 'Standalone: Service Enumeration', 'Standalone: Service Exploitation'
SMBMAP = 'smbmap often fails on SMB-signed targets with ECONNRESET (error 104). Prefer nxc smb --shares or smbclient -L which handle signing correctly.'


def setup(js, page, role, creds='[]'):
    js("state={version:2,active:0,workspaces:[{...fresh('MS01'),target:'10.10.80.22',role:arguments[0],domain:arguments[0]==='standalone'?'':'corp.local',os:'windows',"
       "ports:[{port:'445',open:true},{port:'139',open:true}]}],loot:{creds:" + creds + ",flags:[]},domainChecks:{},credVal:{}};"
       "reconcileLootScopes();save();fields();setPage('checklist');showAllTabs=true;renderAll()", role)
    page.wait_for_timeout(250)


def banner(js, page, ph):
    js("setPhase(arguments[0]);renderAll()", ph); page.wait_for_timeout(200)
    return js("""const b=document.getElementById('phase-banner');return b&&!b.hidden?{pre:(b.querySelector('.pb-prereq-text')||{}).textContent||'',
        tag:(b.querySelector('.pb-prereq-tag')||{}).textContent||'',text:(b.querySelector('.pb-text')||{}).textContent||'',
        btn:[...b.querySelectorAll('.pb-prereq .pb-btn')].map(x=>x.textContent)}:null""")


def card(js, page, cid, ph):
    js("setPhase(arguments[0][1]);rememberCollapse(arguments[0][0],false);renderAll()", [cid, ph]); page.wait_for_timeout(250)
    return js("""const c=document.querySelector('.task-card[data-id="'+arguments[0]+'"]');if(!c)return null;
        c.querySelectorAll('details').forEach(d=>d.open=true);
        return {blocks:[...c.querySelectorAll('.cmd-block')].map(b=>({cmd:(b.querySelector('code.cmd-code')||{}).textContent||'',
            needs:(b.querySelector('.cmd-needs')||{}).textContent||'',needsOk:!!b.querySelector('.cmd-needs.ok'),
            blocked:b.classList.contains('cmd-needs-blocked'),note:(b.querySelector('.cmd-needs-note')||{}).textContent||'',
            callout:(b.querySelector('.cmd-callout')||{}).textContent||''})),
          heads:[...c.querySelectorAll('.wf-section')].map(h=>h.textContent),
          alts:[...c.querySelectorAll('pre.alt-cmd')].map(p=>p.textContent), text:c.textContent}""", cid)


with atlas(960, 1400) as (page, js, qsa, texts, attrs, errors):
    # ── tab prerequisite callouts ──────────────────────────────────────────────
    for role in ('standalone', 'member'):
        setup(js, page, role)
        e, x = banner(js, page, ENUM), banner(js, page, EXPL)
        chk(f'{role}: Service Enumeration opens with the prerequisite callout',
            e and e['tag'] == 'PREREQUISITE' and 'ANY valid credential works - standard user is enough' in e['pre']
            and 'see Service Exploitation' in e['pre'] and e['btn'] == ['Service Exploitation →'], str(e))
        chk(f'{role}: Service Exploitation names LOCAL ADMIN / Pwn3d! and the ADMIN$ error',
            x and 'LOCAL ADMIN on the target - Pwn3d! on SMB/WMI in Loot' in x['pre'] and "'ADMIN$ is not writable'" in x['pre']
            and 'see Service Enumeration' in x['pre'] and x['btn'] == ['← Service Enumeration'], str(x))
        chk(f'{role}: the "7 If spray fails" line shows only on an AD box',
            bool(e and e['text']) == (role == 'member') and bool(x and x['text']) == (role == 'member'), str((e, x)))
    w = banner(js, page, 'Standalone: Web Attacks')
    chk('Web Attacks has no prerequisite callout', not w or not w['pre'], str(w))
    js("setPhase(arguments[0]);renderAll()", ENUM); page.wait_for_timeout(150)
    js("document.querySelector('#phase-banner .pb-prereq .pb-btn').click()"); page.wait_for_timeout(200)
    chk('the callout button jumps to Service Exploitation', js("return phase") == EXPL)

    # ── the SMB card: order, sections, split nxc lines ─────────────────────────
    setup(js, page, 'standalone')
    c = card(js, page, 'v6-exp-smb', EXPL)
    cmds = [b['cmd'] for b in c['blocks']]
    # the tiers are a result picker now: each result shows only its own lines
    chips = js("return [...document.querySelectorAll('.task-card[data-id=\"v6-exp-smb\"] .access-bar:not(.pivot-bar) .access-chip')].map(b=>b.textContent)")
    tiers = ['Check access', 'Anonymous read', 'Authenticated read', 'Admin reported', 'Writable share', 'Legacy host']
    chk('the picker runs check -> anonymous -> any valid cred -> local admin -> writable share -> legacy',
        [x for x in chips if x in tiers] == tiers, str(chips))
    seen = {}
    for t in tiers:
        js("setAccessChoice('v6-exp-smb',arguments[0]);renderAll()", t); page.wait_for_timeout(150)
        seen[t] = js("return [...document.querySelectorAll('.task-card[data-id=\"v6-exp-smb\"] .cmd-block')].filter(b=>!b.classList.contains('access-hide')).map(b=>b.querySelector('code.cmd-code').textContent)")
    ex = lambda x: ' -x ' in x or x.startswith(('impacket-psexec', 'impacket-wmiexec', 'impacket-smbexec'))
    chk('command execution shows only under Admin reported',
        [t for t in tiers if any(ex(x) for x in seen[t])] == ['Admin reported'], str({t: [x[:40] for x in v if ex(x)] for t, v in seen.items()}))
    chk('Anonymous read shows only no-credential lines', seen['Anonymous read'] and all(x.startswith('smbclient -N ') for x in seen['Anonymous read']), str(seen['Anonymous read']))
    js("setAccessChoice('v6-exp-smb','Check access');renderAll()"); page.wait_for_timeout(150)
    def at(pfx):
        return next((n for n, x in enumerate(cmds) if x.startswith(pfx)), 999)
    psexec = at('impacket-psexec')
    for pfx in ["smbclient -L //10.10.80.22 -U ", "smbclient //10.10.80.22/'<SHARE>' -U ", "impacket-smbclient "]:
        chk(f'"{pfx.strip()}" sits before psexec', at(pfx) < psexec, str(cmds))
    chk('authenticated mget is on the card',
        any(x.startswith("smbclient //10.10.80.22/'<SHARE>' -U ") and "mget *" in x for x in cmds), str(cmds))
    chk('nxc --shares and nxc -x are two separate lines',
        any(x.endswith(' --shares') and ' -x ' not in x for x in cmds) and any(x.endswith('-x whoami') and '--shares' not in x for x in cmds))
    chk('the "Drop -x and add --shares" wording is gone', 'Drop -x and add --shares' not in c['text'])
    chk('the anonymous line carries the null-session annotation',
        c['blocks'][0]['callout'].startswith('The anonymous smbclient -N works only if the server allows null sessions (rare on Server 2016+).'), c['blocks'][0]['callout'])
    adm = [b for b in c['blocks'] if b['needs']]
    chk('exactly the four exec lines carry NEEDS LOCAL ADMIN (nxc -x, psexec, wmiexec, smbexec)',
        sorted(b['cmd'].split()[0] + (' -x' if ' -x ' in b['cmd'] else '') for b in adm)
        == ['impacket-psexec', 'impacket-smbexec', 'impacket-wmiexec', 'nxc -x'], str([b['cmd'][:40] for b in adm]))
    chk('no cred known on the box: tag shown, nothing greyed', all(not b['blocked'] for b in c['blocks']))

    # ── a cred with only a login here: exec lines grey, browse lines stay live ─
    login = ("[{user:'jdoe',secret:'Summer2024!',kind:'password',domain:'',machine:'MS01',active:true,"
             "probes:[{host:'10.10.80.22',proto:'smb',result:'login',src:'manual'}]}]")
    setup(js, page, 'standalone', login)
    c = card(js, page, 'v6-exp-smb', EXPL)
    blocked = [b for b in c['blocks'] if b['blocked']]
    chk('login-only cred: the four admin lines grey', len(blocked) == 4 and all(b['needs'] for b in blocked), str([b['cmd'][:40] for b in blocked]))
    chk('each says why: no Pwn3d!, ADMIN$ / rpc_s_access_denied',
        all(b['note'].startswith('jdoe has only a valid login on MS01, no Pwn3d!') and 'ADMIN$ is not writable' in b['note'] for b in blocked), blocked[0]['note'] if blocked else '')
    chk('browse lines stay live and filled for the login-only cred',
        any(b['cmd'] == "smbclient -L //10.10.80.22 -U '<DOMAIN>\\jdoe%Summer2024!'" and not b['blocked'] for b in c['blocks']),
        str([b['cmd'] for b in c['blocks'] if b['cmd'].startswith('smbclient -L')]))
    js("state.credVal={};state.loot.creds[0].probes=[];state.loot.creds[0].works='MS01';save();renderAll()")
    c = card(js, page, 'v6-exp-smb', EXPL)
    chk('works-on alone (no probe) also counts as a login-only cred', sum(b['blocked'] for b in c['blocks']) == 4)

    # ── an admin cred: tag turns green, nothing greyed ─────────────────────────
    js("state.loot.creds[0].probes=[{host:'MS01',proto:'smb',result:'admin',src:'manual'}];save();renderAll()")
    c = card(js, page, 'v6-exp-smb', EXPL)
    adm = [b for b in c['blocks'] if b['needs']]
    chk('Pwn3d! on SMB (by hostname): the tag reads ✓ and nothing is greyed',
        adm and all(b['needsOk'] and '✓ Pwn3d!' in b['needs'] and not b['blocked'] for b in adm), str(adm[:1]))
    js("state.loot.creds[0].probes=[{host:'10.10.80.22',proto:'winrm',result:'admin',src:'manual'}];save();renderAll()")
    c = card(js, page, 'v6-exp-smb', EXPL)
    chk('Pwn3d! on WinRM only is not local admin on SMB: the lines grey', sum(b['blocked'] for b in c['blocks']) == 4)

    # ── an NT hash: smbclient and impacket-smbclient pass it ───────────────────
    setup(js, page, 'member', "[{user:'celia',secret:'" + NT + "',kind:'ntlm',domain:'corp.local',machine:'MS01',active:true}]")
    c = card(js, page, 'v6-exp-smb', EXPL)
    cmds = [b['cmd'] for b in c['blocks']]
    chk('NT hash active: smbclient -L passes it with --pw-nt-hash',
        "smbclient -L //10.10.80.22 -U 'corp.local\\celia%" + '1' * 32 + "' --pw-nt-hash" in cmds, str([x for x in cmds if x.startswith('smbclient -L')]))
    chk('NT hash active: impacket-smbclient turns into -hashes :NT',
        any(x.startswith("impacket-smbclient 'corp.local'/'celia'@10.10.80.22 -hashes :" + '1' * 32) for x in cmds), str([x for x in cmds if 'impacket-smbclient' in x]))

    # ── smbmap deprecated ──────────────────────────────────────────────────────
    c = card(js, page, 'v3-sa-4', ENUM)
    chk('SMB enumeration: no smbmap primary; the null-session --shares line took its place',
        not any(b['cmd'].startswith('smbmap') for b in c['blocks']) and "nxc smb 10.10.80.22 -u '' -p '' --shares" in [b['cmd'] for b in c['blocks']],
        str([b['cmd'] for b in c['blocks']]))
    chk('SMB enumeration: both smbmap fallbacks show the signing note', c['text'].count(SMBMAP) == 2)
    for cid, ph in (('v3-ade-5', 'AD Set: 5 Find next host'), ('v4-tool-smb', 'Reference: Tools')):
        c = card(js, page, cid, ph)
        chk(f'{cid}: smbmap line carries the signing note', c and SMBMAP in c['text'])

    # ── share spider: three caps and the note ──────────────────────────────────
    c = card(js, page, 'v3-ade-5', 'AD Set: 5 Find next host')
    sp = [x for x in [b['cmd'] for b in c['blocks']] + c['alts'] if 'spider_plus' in x]
    chk('spider_plus: default, 10 MB and 1 GB caps, all downloading',
        len(sp) == 3 and all('-o DOWNLOAD_FLAG=True' in x for x in sp) and sp[0].endswith('DOWNLOAD_FLAG=True')
        and sp[1].endswith('MAX_FILE_SIZE=10485760') and sp[2].endswith('MAX_FILE_SIZE=1073741824'), str(sp))
    # the spiders are fallbacks on this card now: the cap note travels with the default one
    chk("the 50KB-cap note sits under the default spider",
        js("""const c=document.querySelector('.task-card[data-id="v3-ade-5"]');
              const row=[...c.querySelectorAll('.alt-row')].find(r=>r.querySelector('pre.alt-cmd').textContent.endsWith('DOWNLOAD_FLAG=True'));
              return !!row&&(row.querySelector('.alt-callout')||{textContent:''}).textContent
                .startsWith("The default 50KB cap skips installers and large binaries. Look at the output 'Files filtered' count")"""))
    chk('the spider names where the files land', '~/.nxc/modules/nxc_spider_plus/' in c['text'] and 'to /tmp' not in c['text'])

    # ── impacket-smbclient Tools card ──────────────────────────────────────────
    c = card(js, page, 'v4-tool-impacket-smbclient', 'Reference: Tools')
    cmds = [b['cmd'] for b in c['blocks']] if c else []
    chk('impacket-smbclient card: password, PtH, Kerberos (FQDN + -target-ip) and local lines',
        len(cmds) == 4 and '-hashes :' in cmds[1] and '-k -no-pass' in cmds[2] and '-target-ip 10.10.80.22' in cmds[2] and "@'MS01.corp.local'" in cmds[2], str(cmds))
    chk('its manual is the captured --help', c and 'Use Kerberos authentication' in c['text'])
    chk('no JS errors', not errors, str(errors))

chk.finish()
