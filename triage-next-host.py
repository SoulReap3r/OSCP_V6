"""v4-ad-12-services -> credentialed triage of the next host (no -sCV, no -p-, no searchmap)."""
import json
p = 'curriculum.json'; c = json.load(open(p)); x = {i['id']: i for i in c}['v4-ad-12-services']
x['title'] = 'Triage the next host — what can my creds reach?'
x['objective'] = 'Know which services the next host runs and which of them accept the credential you hold, before you pick how to get on it.'
x['description'] = ('The next host is a new workspace. One top-ports scan through the tunnel for service discovery, '
                    'then the Active cred against every login protocol it runs. A credential that works is the way in - not a CVE.')
x['expected'] = ('The scan lists the open ports. Each nxc line prints [+] for an accepted login, (Pwn3d!) for local admin, '
                 'or [-] STATUS_LOGON_FAILURE / a refused connection; nxc_plus prints the same per protocol in one run.')
x['interpretation'] = ('Credential reuse is how the next host in an AD set usually opens: the account you just took, or one from the spray, '
                       'is accepted on SMB, WinRM, MSSQL, RDP or SSH. [+] without Pwn3d! on SMB still means a valid login - read shares '
                       'and try WinRM and RDP, which only need the Remote Management / Remote Desktop group. An MSSQL login is a door '
                       'through xp_cmdshell. A protocol that refuses the connection is a closed port, not a wrong credential. '
                       'Nothing accepted means this host waits for a better credential, not that it needs an exploit.')
x['decision'] = [
    {"set": "done_find", "when": "A protocol accepts the credential ([+] or Pwn3d!) - that is a door. Record it in Evidence and open it with the door card.", "next": "v4-ad-foothold"},
    {"set": "done_find", "when": "MSSQL accepts the login - record it in Evidence and go to the MSSQL exploit card for xp_cmdshell.", "next": "v6-exp-mssql"},
    {"set": "done_none", "when": "Scanned, every protocol refused this credential - COMPLETE for now; get a new credential from the spray or the domain paths and come back.", "next": "v3-ad-newcred-loop"},
    {"set": "review", "when": "The scan through the tunnel is incomplete or the route drops - check the Ligolo session and re-run the scan."}]
x['seeAlso'] = [s for s in x['seeAlso'] if s['id'] != 'v3-recon-searchmap']
C = lambda proto, d=True: f"nxc {proto} $IP -u '<USER>' -p '<PASS>'" + (" -d '<DOMAIN>'" if d else '')
x['commands'] = [
    {"cmd": "nmap -sT -Pn --top-ports 1000 $IP -oA scans/top-$IP",
     "explanation": "One scan, service discovery only, on the new workspace so $IP is the next host: a connect scan because SYN and ping do not cross the Ligolo route. Import the XML in the Services panel so the host's ports light up"}]
x['alternatives'] = [
    {"cmd": C('smb'), "explanation": "SMB with the Active cred. [+] is a valid login (read the shares); (Pwn3d!) is local admin - psexec"},
    {"cmd": C('winrm'), "explanation": "WinRM (5985). (Pwn3d!) here means evil-winrm gives you a shell"},
    {"cmd": C('mssql'), "explanation": "MSSQL (1433). A valid login is the classic AD-set door: xp_cmdshell, see the MSSQL exploit card"},
    {"cmd": C('rdp'), "explanation": "RDP (3389). [+] means the account may log on over RDP - xfreerdp3 for a desktop"},
    {"cmd": C('ssh', False), "explanation": "SSH (22), on a Linux or OpenSSH-for-Windows host. No -d: nxc ssh takes the bare username"},
    {"cmd": "nxc_plus -t $IP -u '<USER>' -p '<PASS>' -d '<DOMAIN>'",
     "explanation": "The wrapper for all of the above: the same credential against every protocol the host runs, domain and local pass, in one run"},
    {"cmd": "", "step": True,
     "explanation": ("This is credentialed triage on an AD member server, not CVE hunting. For unauthenticated port-scan + version + exploit, "
                     "go to Standalone Recon / Service Enum tabs; they're better organised there. CVE hunting on an AD box is a last resort - "
                     "try credential reuse first (6 Spray & Paths), BloodHound paths, and known AD attacks."),
     "links": [["v3-sa-0", "Standalone Recon"]]}]
json.dump(c, open(p, 'w'), indent=1, ensure_ascii=False); open(p, 'a').write('\n')

# v4-ad-10-review (same tab): drop the searchmap line - it told you to CVE-hunt
# before any domain trick, the opposite of the triage card's footer note.
c = json.load(open(p)); r = {i['id']: i for i in c}['v4-ad-10-review']
before = len(r['alternatives'])
r['alternatives'] = [m for m in r['alternatives'] if 'searchmap' not in (m.get('cmd') or '')]
assert len(r['alternatives']) == before - 1
json.dump(c, open(p, 'w'), indent=1, ensure_ascii=False); open(p, 'a').write('\n')
