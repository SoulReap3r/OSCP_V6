#!/usr/bin/env python3
"""Close three gaps in the AD assume-breach workflow.

The workflow enumerated the domain thoroughly and then stopped. It never
covered the loop that actually gets you across an AD set:

  foothold -> escalate locally -> dump -> reuse -> next host

Specifically missing:
  1. Local privilege escalation on an AD member host. You need local admin
     before you can dump credentials, and dumping is how you move. 51 AD tasks
     and not one of them said so; the 24 Windows privesc tasks sat in another
     section with no route to them.
  2. Per-host service enumeration. Step 5 sweeps protocols and step 6 does
     shares, but nothing says "this host runs MSSQL, go and work it".
  3. The movement chain itself. Lateral Movement listed the tools but no card
     tied them into a repeatable loop.

These are ROUTING cards. They do not duplicate the privesc or service
material - they point at it with the AD-specific reason for going there, the
same pattern the recon phase uses to hand off to service enumeration.
"""
import json, io, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, 'curriculum.json')
WF = 'AD Set: Assume-Breach Workflow'

C = lambda cmd, expl: {'cmd': cmd, 'explanation': expl}


def new_tasks():
    return {
 # inserted before the existing PowerView card
 'v4-ad-12-services': {
   'id': 'v4-ad-12-services', 'phase': WF, 'step': 12, 'env': 'kali', 'kind': 'check',
   'title': 'Work the services each host runs',
   'objective': 'Turn "I can authenticate" into code execution, by attacking the '
     'services on each assigned host rather than only the domain.',
   'description': 'A routing step. The domain enumeration above told you who exists; '
     'this is where you get a shell. A domain credential is often also a valid login '
     'to MSSQL, a web application or WinRM on a member server.',
   'prereqs': [
     {'text': 'Open ports recorded for each host', 'need': 'scan'},
     {'text': 'A validated domain credential', 'need': 'cred'},
   ],
   'commands': [
     C('Tick each open port in the Services panel, then work the listed guides',
       'The matching per-service enumeration cards are listed for this host — SMB, '
       'HTTP, MSSQL, WinRM and the rest'),
     C("nxc mssql $IP -u user -p 'password' -d domain.local",
       'A domain credential against MSSQL is one of the most common footholds on an '
       'AD member server, and xp_cmdshell gives you SYSTEM directly'),
   ],
   'expected': 'Either a service that accepts your domain credential — a [+] from nxc '
     'on mssql or winrm, a login that works on a web app — or confirmation that none '
     'of them do.',
   'interpretation': 'The AD set is still a set of machines, and the usual way onto a '
     'member server is an ordinary service, not a domain attack. Work the services in '
     'order of likely payoff: WinRM and MSSQL first because a domain credential often '
     'just works there, then web, then the rest. If nothing accepts the credential you '
     'hold, that is a result — it points you back at the domain path (roasting, ACLs, '
     'delegation) rather than at this host. Nothing here is hidden: every service guide '
     'is reachable from the Standalone tabs whether or not the port is recorded.',
   'decision': [
     {'set': 'done_find', 'when': 'A service accepted the credential and you have code execution — go to the local escalation step'},
     {'set': 'done_none', 'when': 'Every service on every assigned host refused the credential — a complete check that sends you back to the domain path'},
     {'set': 'review',    'when': 'A service is reachable but you have not finished testing it'},
   ],
   'seeAlso': [
     {'id': 'v3-sa-1', 'title': 'Targeted service and version detection',
      'why': 'what is actually listening on each host'},
   ],
 },

 'v4-ad-14-localpriv': {
   'id': 'v4-ad-14-localpriv', 'phase': WF, 'step': 14, 'env': 'windows', 'kind': 'check',
   'title': 'Escalate to local admin on the foothold host',
   'objective': 'Get from a user shell to local administrator or SYSTEM, because that '
     'is what credential dumping requires and credential dumping is how you move on.',
   'description': 'The step the AD methodology most often skips. A domain user shell '
     'on a member server gives you almost nothing; local admin on it gives you every '
     'credential that host has cached, and those are what open the next machine.',
   'conditional': {'when': 'you hold a shell on an AD host but are not yet local admin '
     'there. If nxc already reported (Pwn3d!) for your credential on this host, you are '
     'admin and can skip straight to dumping.'},
   'prereqs': [
     {'text': 'An interactive shell on an authorised lab host', 'need': 'shell'},
     {'text': 'You are NOT already local admin — check with: net localgroup administrators'},
   ],
   'commands': [
     C('whoami /priv && whoami /groups',
       'Decides the route: SeImpersonatePrivilege points at the potato family, '
       'membership of a privileged local group points elsewhere'),
     C('Work the Windows Privilege Escalation section, then return here',
       'The 24 cards there are the full methodology — service misconfigurations, '
       'unquoted paths, AlwaysInstallElevated, token privileges, kernel exploits'),
   ],
   'expected': 'A privilege list naming SeImpersonatePrivilege or similar, and a group '
     'list. After escalation, whoami returns nt authority\\system or a local admin.',
   'interpretation': 'This is a routing step into the standalone Windows privilege '
     'escalation methodology, which applies unchanged on a domain-joined host — the '
     'machine does not care that it is in a domain. Two AD-specific notes. First, '
     'SeImpersonatePrivilege is common on member servers running services, and is the '
     'fastest route when present. Second, do not grind local escalation before checking '
     'the graph: BloodHound may show your current user already has admin somewhere else, '
     'and an easy host beats a hard one. Once you are admin here, the next step is '
     'dumping, not more enumeration.',
   'decision': [
     {'set': 'done_find', 'when': 'Local admin or SYSTEM obtained — go straight to credential dumping'},
     {'set': 'done_none', 'when': 'Every escalation route checked and none works on this host — record it and try another host rather than grinding'},
     {'set': 'na',        'when': 'Your credential already shows (Pwn3d!) here, so you are admin already'},
     {'set': 'blocked',   'when': 'No shell on this host yet — get one first via the service step'},
   ],
   'seeAlso': [
     {'id': 'v3-wpe-0', 'title': 'Windows privilege escalation — situational awareness',
      'why': 'the full local escalation methodology, which applies unchanged on a domain host'},
     {'id': 'v3-ad-6b', 'title': 'Credential dumping from compromised hosts',
      'why': 'what to do the moment you are admin'},
   ],
 },

 'v4-ad-15-move': {
   'id': 'v4-ad-15-move', 'phase': WF, 'step': 15, 'env': 'kali', 'kind': 'check',
   'title': 'Move to the next host, and repeat',
   'objective': 'Convert admin on one machine into access on the next, and keep '
     'repeating until the domain controller falls.',
   'description': 'The loop that actually crosses an AD set, stated once so it is not '
     'left implicit: escalate, dump, validate what fell out, pick the next host, repeat.',
   'prereqs': [
     {'text': 'Local admin on at least one host', 'need': 'root'},
     {'text': 'Credentials dumped from it and saved to Loot', 'need': 'cred'},
   ],
   'commands': [
     C("nxc smb $SUBNET -u user -p 'password' -d domain.local --continue-on-success",
       'Spray every credential you just dumped across the assigned hosts — "(Pwn3d!)" '
       'tells you where the next foothold is'),
     C('Re-collect BloodHound as the new identity and re-read the path to Domain Admin',
       'New privileges reveal edges the first collection could not see'),
   ],
   'expected': 'A [+] or (Pwn3d!) for at least one credential on at least one host you '
     'could not previously reach — or confirmation that none of the dumped credentials '
     'work anywhere new.',
   'interpretation': 'The loop in order: escalate locally, dump, validate each credential, '
     'spray it, pick the host where it is admin, repeat. Most OSCP AD sets are three '
     'machines and fall in two iterations. A local Administrator hash that is identical '
     'across hosts means a shared local admin password, which is the single fastest path '
     'across a set — try it everywhere before anything clever. If nothing new opens, stop '
     'looping and go back to the domain attacks: the route to the DC is more often a '
     'Kerberos or ACL path than another member server. Mark the host owned and capture '
     'proof before you move on, because a revert takes the flag with it.',
   'decision': [
     {'set': 'done_find', 'when': 'A dumped credential opened a new host — loop: escalate there, dump again'},
     {'set': 'done_none', 'when': 'Every dumped credential sprayed and nothing new opened — go back to the domain escalation path'},
     {'set': 'review',    'when': 'A credential works somewhere but you have not yet escalated on that host'},
   ],
   'seeAlso': [
     {'id': 'v3-ad-7', 'title': 'PsExec / WMI / WinRM',
      'why': 'how to turn a working credential into a shell on the next host'},
     {'id': 'v3-ad-16', 'title': 'AD set proof capture — ALL machines',
      'why': 'capture proof on each host before moving on'},
   ],
 },
}


def main():
    data = json.load(io.open(SRC, encoding='utf-8'))
    by = {i['id']: i for i in data}
    new = new_tasks()

    if all(k in by for k in new):
        print('already applied'); return 0

    # the existing PowerView card becomes step 13, re-enumerate becomes 16
    renum = {'v3-ad-2a': 13, 'v4-ad-13-reenum': 16}
    for tid, st in renum.items():
        if tid in by:
            by[tid]['step'] = st
            print(f'  {tid}: step -> {st}')

    for t in new.values():
        t.setdefault('links', [])
        t.setdefault('tools', [])

    # splice each new card in immediately before the task that now follows it
    order = [('v4-ad-12-services', 'v3-ad-2a'),
             ('v4-ad-14-localpriv', 'v4-ad-13-reenum'),
             ('v4-ad-15-move', 'v4-ad-13-reenum')]
    for nid, before in order:
        if nid in by:
            continue
        idx = next((n for n, i in enumerate(data) if i['id'] == before), len(data))
        data.insert(idx, new[nid])
        by[nid] = new[nid]
        print(f'  inserted {nid} before {before}')

    io.open(SRC, 'w', encoding='utf-8').write(
        json.dumps(data, indent=1, ensure_ascii=False) + '\n')
    wf = [i for i in data if i['phase'] == WF]
    print(f'\n{WF}: {len(wf)} tasks')
    for i in sorted(wf, key=lambda x: (x.get('step') or 0)):
        print(f"  step {i.get('step'):>2}  {i['title']}")
    return 0


if __name__ == '__main__':
    sys.exit(main())
