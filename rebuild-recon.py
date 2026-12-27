#!/usr/bin/env python3
"""Restructure Standalone: Recon & Scanning into the reviewed 7-step workflow.

Driven by the user's command-by-command audit of tasks 6-13. Every command
written here was run on this Kali box (bash and zsh) before being committed;
the broken ones are replaced with tested equivalents and the reason is recorded
in the card.

Changes:
  * ordered: connectivity/discovery -> full TCP -> service detection -> UDP ->
    OS and hostname -> service-specific enumeration -> research and review
  * nmap is the primary scanner; rustscan, masscan and connect scans are
    alternatives
  * fixed: parallel ping sweep, open-port extraction, empty-port handling,
    SearchSploit field parsing, the NSE <service> shell-redirection error
  * scan rates reduced to reliable defaults, with the fast variants kept as
    explicit alternatives
  * removed the duplicate -Pn scan (the primary already skips host discovery)
  * NSE script categories moved to their own reference phase
  * searchmap moved after service/version detection, syntax verified against
    searchmap --help on this machine
  * AutoRecon task deleted, as instructed
"""
import json, io, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, 'curriculum.json')
PHASE = 'Standalone: Recon & Scanning'
NSE_PHASE = 'Reference: Nmap NSE Scripts'
DELETE = {'v3-sa-2c'}          # AutoRecon - removed on request

C = lambda cmd, expl: {'cmd': cmd, 'explanation': expl}
A = lambda cmd, expl, note=None: ({'cmd': cmd, 'explanation': expl}
                                  | ({'note': note} if note else {}))

# Verified on this box: $SUBNET already carries /24, so the network part is
# derived from it rather than hardcoded.
PING_SWEEP = (
    'net=$(echo "$SUBNET" | cut -d/ -f1 | cut -d. -f1-3); mkdir -p scans; '
    'seq 1 254 | xargs -P 64 -I{} sh -c "ping -c1 -W1 $net.{} >/dev/null 2>&1 '
    '&& echo $net.{}" | sort -t. -k4 -n | tee scans/live-hosts.txt')

PORT_EXTRACT = (
    'mkdir -p scans && sudo nmap -Pn -p- --min-rate 1000 -oA scans/$BOXNAME_nmap $IP >/dev/null; '
    "ports=$(grep -E '^[0-9]+/tcp[[:space:]]+open[[:space:]]' scans/$BOXNAME_nmap.nmap "
    '| cut -d/ -f1 | paste -sd,); '
    'if [ -z "$ports" ]; then echo "NO open TCP ports parsed - check the scan '
    'finished and the host is reachable"; else echo "OPEN PORTS: $ports"; fi')

SEARCHSPLOIT_PIPE = (
    'mkdir -p scans && nmap -Pn -sCV -p <PORTS> -oA scans/$BOXNAME_targeted_nmap $IP >/dev/null; '
    "awk '/^[0-9]+\\/tcp[ \\t]+open[ \\t]/{ $1=\"\"; $2=\"\"; $3=\"\"; "
    'sub(/^[ \\t]+/,""); if (length($0)>3) print }\' scans/$BOXNAME_targeted_nmap.nmap | sort -u '
    '| while IFS= read -r v; do echo "== $v"; '
    'searchsploit $(echo "$v" | awk \'{print $1, $2}\') 2>/dev/null | sed -n \'1,6p\'; done')

VPN_CHECK = (
    'if ip -4 addr show tun0 2>/dev/null | grep -q "inet "; then '
    'echo "tun0 UP: $(ip -4 -o addr show tun0 | awk \'{print $4}\')"; '
    'else echo "tun0 has no IPv4 address - the VPN is not connected"; fi; '
    'ip route get $IP 2>/dev/null | head -1 || echo "no route to $IP"')


def tasks():
    return [

# ── 1 ────────────────────────────────────────────────────────────────────────
{
 'id': 'v3-recon-1', 'phase': PHASE, 'step': 1, 'env': 'kali', 'kind': 'check',
 'title': 'Confirm connectivity, and discover hosts only if you need to',
 'objective': 'Establish that you can actually reach the target range, and — only '
   'when you were given a subnet rather than a list of IPs — work out which hosts are alive.',
 'description': 'Connectivity first: almost every "the box is down" moment is a '
   'dropped VPN or a missing route, not a dead target. Host discovery is a separate '
   'question, and one you often do not need to ask.',
 'conditional': {'when': 'you were handed a subnet or network range. If you were '
   'assigned specific target IPs — which is the normal OSCP case — confirm '
   'connectivity and go straight to step 2.'},
 'prereqs': [{'text': 'A target address or range in the workspace', 'need': 'target'}],
 'commands': [
   C(VPN_CHECK,
     'Confirms tun0 holds an address AND that a route to the target exists — an '
     'interface can exist with no address and no route'),
   C('mkdir -p scans && sudo nmap -sn $SUBNET -oG - | awk \'/Up$/{print $2}\' '
     '| sort -t. -k4 -n | tee scans/live-hosts.txt',
     'Primary host discovery across the range, written to scans/live-hosts.txt'),
 ],
 'expected': 'The VPN check prints "tun0 UP: <address>/24" and a route line. The '
   'sweep prints one address per live host, lowest last-octet first. On a range where '
   'ICMP is filtered it can legitimately print nothing.',
 'interpretation': 'An empty sweep does not mean an empty network — it usually means '
   'ICMP is filtered, which is why the -PA/-PS probe variant exists in Alternatives. '
   'If the route line is missing or points at the wrong interface, stop and fix the '
   'VPN; scanning will only waste time. Discovery is about finding hosts, not ports: '
   'do not read anything into it beyond "this address answered".',
 'decision': [
   {'set': 'done_find', 'when': 'Live hosts identified and recorded, or connectivity confirmed to your assigned IPs'},
   {'set': 'done_none', 'when': 'The range answered nothing on ICMP and the TCP-probe variant also found nothing — note it and scan your assigned IPs directly'},
   {'set': 'na',        'when': 'You were given specific target IPs, so there is no range to discover'},
   {'set': 'blocked',   'when': 'No tun0 address or no route — the VPN is down, fix that first'},
 ],
 'alternatives': [
   A('mkdir -p scans && sudo nmap -sn -PA -PS21,22,80,443,445,3389 $SUBNET -oG - '
     '| awk \'/Up$/{print $2}\' | sort -t. -k4 -n | tee scans/live-hosts.txt',
     'Discovery by TCP ACK/SYN probes instead of ICMP — use when the plain -sn sweep '
     'comes back empty'),
   A(PING_SWEEP,
     'Parallel ping sweep with no nmap, 64 at a time, correctly sorted',
     'Rewritten: the previous version hardcoded 10.10.10.x, printed job-control '
     'notices, and piped `wait` into sort so the output was never actually sorted. '
     'This version derives the network from $SUBNET and uses xargs -P instead of '
     'background jobs.'),
   A('while read ip; do ttl=$(ping -c1 -W1 "$ip" 2>/dev/null | grep -oP \'ttl=\\K[0-9]+\'); '
     'echo "$ip ttl=$ttl"; done < scans/live-hosts.txt | tee scans/host-ttl.txt',
     'Rough OS guess per host from the TTL (~64 Linux, ~128 Windows)',
     'A hint only. TTL is decremented by each hop and can be set arbitrarily, so '
     'never let it override what the service scan tells you.'),
   A('sudo arp-scan -I eth0 -l | tee scans/arp-scan.txt',
     'Layer-2 discovery, which finds hosts that drop all IP probes',
     'Only works on a local Ethernet segment, and only with the right -I interface. '
     'Across a routed VPN tunnel (tun0) there is no ARP, so this returns nothing '
     'useful — check your interface with `ip -4 addr` first.'),
 ],
},

# ── 2 ────────────────────────────────────────────────────────────────────────
{
 'id': 'v3-sa-0', 'phase': PHASE, 'step': 2, 'env': 'kali', 'kind': 'check',
 'title': 'Full TCP port scan',
 'objective': 'Establish the complete set of open TCP ports, so that no service is '
   'missed because it sits outside the top 1000.',
 'description': 'Every later decision depends on this list being complete. Scan all '
   '65535 ports once, properly, rather than scanning the common ones repeatedly.',
 'prereqs': [{'text': 'A reachable target address', 'need': 'target'}],
 'commands': [
   C('mkdir -p scans && sudo nmap -Pn --reason -p- --min-rate 1000 -oA scans/$BOXNAME_nmap $IP',
     'Full TCP SYN scan of all 65535 ports at a rate that stays reliable over a VPN'),
   C(PORT_EXTRACT,
     'Re-runs the scan quietly and prints a comma-separated list of the OPEN ports, '
     'ready to paste into the -p of the next step'),
 ],
 'expected': 'A PORT/STATE/SERVICE/REASON table listing only the ports that responded, '
   'and files scans/$BOXNAME_nmap.{nmap,gnmap,xml}. The extraction command prints '
   '"OPEN PORTS: 22,80,445" or an explicit message when nothing was open.',
 'interpretation': 'Only "open" counts. "closed" means something answered with a reset, '
   '"filtered" means nothing came back at all, and the two have very different causes — '
   'a wholly filtered result usually means the host is down or the VPN dropped, not that '
   'the box is hardened. If the scan reports all 65535 ports filtered, go back to the '
   'connectivity check in step 1 before scanning again. --min-rate is a floor, not a '
   'target: 1000 is a reliable default over a lab VPN, and the faster variant in '
   'Alternatives trades reliability for time, which on a scored exam is rarely worth it.',
 'decision': [
   {'set': 'done_find', 'when': 'Open ports identified and recorded against this host — tick them in the service panel so the relevant guides surface'},
   {'set': 'done_none', 'when': 'The scan completed and genuinely no TCP port is open — rare, so confirm with the connect scan before believing it'},
   {'set': 'review',    'when': 'Everything came back filtered — treat as inconclusive and re-check connectivity'},
   {'set': 'blocked',   'when': 'The scan will not run or the VPN is down'},
 ],
 'alternatives': [
   A('mkdir -p scans && nmap -Pn --reason -p- -sT --min-rate 5000 $IP -oA scans/$BOXNAME_nmap-connect',
     'Full TCP connect scan — use when SYN scanning is unavailable (no root) or gives '
     'inconsistent results'),
   A('mkdir -p scans && sudo nmap -Pn --reason -p- --min-rate 10000 -oA scans/$BOXNAME_nmap $IP',
     'The fast variant',
     'Aggressive for a VPN: at this rate nmap will drop probes and silently miss open '
     'ports. Use it for a first look under time pressure, then confirm with the '
     'reliable scan above.'),
   A('mkdir -p scans && rustscan -a $IP --ulimit 5000 -- -sCV -oA scans/rustscan',
     'RustScan finds the open ports quickly and hands them to nmap for -sCV in one pass'),
   A('mkdir -p scans && masscan -p1-65535 $IP --rate=1000 -oG scans/masscan.txt',
     'masscan over the full range',
     'Rarely worth it against a single host — it is built for large ranges, and its '
     'results still need confirming with nmap.'),
   A('nmap -Pn -p 445,3389,5985,80 --reason $IP',
     'Quick probe of the ports that matter most, when you need an answer immediately'),
   A('ping -c2 -W2 $IP; nc -zvw3 $IP 445 2>&1 | tail -1',
     'Reachability check from two angles',
     'Neither failing proves the host is down: ICMP is often filtered and 445 may '
     'simply be closed. Read this alongside the route check in step 1.'),
 ],
},

# ── 3 ────────────────────────────────────────────────────────────────────────
{
 'id': 'v3-sa-1', 'phase': PHASE, 'step': 3, 'env': 'kali', 'kind': 'check',
 'title': 'Targeted service and version detection',
 'objective': 'Establish exactly what software and version sits behind each open port, '
   'because the version string is what every exploit search keys on.',
 'description': 'Run this against the port list from step 2, not against everything. '
   'This is the single most valuable scan in the whole methodology.',
 'prereqs': [
   {'text': 'Open TCP ports identified in step 2', 'need': 'scan'},
 ],
 'commands': [
   C('mkdir -p scans && nmap -Pn --reason -sCV -p <PORTS> -oA scans/$BOXNAME_targeted_nmap $IP',
     'Version detection plus the default NSE scripts, against the open ports only'),
 ],
 'expected': 'Each open port annotated with a product and version, and default-script '
   'output underneath — HTTP titles, SMB signing and OS guess, certificate names, '
   'anonymous FTP. <PORTS> fills in from the ports you ticked for this host.',
 'interpretation': 'A precise version is a finding; "tcpwrapped" or a bare service name '
   'is not, and means you should probe that port by hand. Read the script output, not '
   'just the version column — an HTTP title naming an application, or SMB signing being '
   'disabled, is often more useful than the banner. Where nmap reports a version it is '
   'inferring from behaviour, so treat it as strong evidence rather than proof, and '
   'confirm before committing to a version-specific exploit.',
 'decision': [
   {'set': 'done_find', 'when': 'Products and versions identified for every open port and recorded'},
   {'set': 'review',    'when': 'One or more ports came back tcpwrapped or unidentified — probe those by hand before moving on'},
   {'set': 'blocked',   'when': 'The scan cannot complete against this host'},
 ],
 'alternatives': [
   A('mkdir -p scans && nmap -Pn --reason -sCV -p <PORTS> --script=default,vuln -oA scans/vuln $IP',
     'Adds the vuln category on top of version detection',
     'Slow, and prone to false positives. Run it once the obvious routes are exhausted, '
     'and verify anything it reports.'),
   A('nmap -Pn --reason --script=banner -p <PORTS> $IP',
     'Grabs raw banners where -sCV could not identify the service'),
   A(SEARCHSPLOIT_PIPE,
     'Scans, extracts each service version, and queries SearchSploit for each one',
     'Rewritten: the previous version kept --reason in the same command it parsed. '
     '--reason inserts a REASON column between STATE and SERVICE, which shifted every '
     'field and fed the service name into SearchSploit instead of the product version. '
     'This version drops --reason from the parsed scan and reads the saved .nmap file.'),
 ],
},

# ── 4 ────────────────────────────────────────────────────────────────────────
{
 'id': 'v4-recon-udp', 'phase': PHASE, 'step': 4, 'env': 'kali', 'kind': 'check',
 'title': 'UDP scanning',
 'objective': 'Find the UDP services worth enumerating — chiefly SNMP, TFTP, DNS and '
   'IKE — without spending an hour on a full UDP sweep.',
 'description': 'Split out from the service scan because UDP behaves nothing like TCP '
   'and needs its own expectations. A top-50 sweep covers everything that realistically '
   'matters on an OSCP box.',
 'conditional': {'when': 'the TCP results have not already given you a way in. UDP is '
   'worth a single top-ports pass on most boxes, but it is rarely where the answer is.'},
 'prereqs': [{'text': 'A reachable target', 'need': 'target'},
             {'text': 'root, because UDP scanning needs raw sockets'}],
 'commands': [
   C('sudo nmap -Pn --reason -sU --top-ports 50 -oA scans/udp-top50 $IP',
     'The 50 most common UDP ports at nmap\'s default timing, which is what makes UDP '
     'results trustworthy'),
 ],
 'expected': 'Most ports reported open|filtered, with any genuinely open service named. '
   'This scan takes minutes, not seconds — that is normal and not a hang.',
 'interpretation': 'open|filtered is the default UDP answer and means nothing came back: '
   'it is inconclusive, not a finding, and it is why UDP scanning is slow to trust. Only '
   'a port nmap marks plainly "open", or one that returns a real response to a protocol '
   'probe, is worth acting on. SNMP on 161 with a guessable community string is the one '
   'UDP finding that regularly changes an OSCP box, so follow it up properly if it '
   'appears. Do not raise the rate to make this faster: UDP has no handshake, so dropped '
   'probes turn directly into missed services.',
 'decision': [
   {'set': 'done_find', 'when': 'A UDP service is genuinely open and recorded — follow its enumeration guide'},
   {'set': 'done_none', 'when': 'The sweep completed with everything open|filtered and nothing responding — a complete check'},
   {'set': 'na',        'when': 'TCP already gave you a foothold and UDP is not needed'},
 ],
 'alternatives': [
   A('sudo nmap -Pn --reason -sU -p 161,162,69,123,500 -sCV -oA scans/udp-targeted $IP',
     'Version detection against the named UDP ports — the focused follow-up once the '
     'top-50 sweep flags something'),
 ],
},

# ── 5 ────────────────────────────────────────────────────────────────────────
{
 'id': 'v3-sa-2', 'phase': PHASE, 'step': 5, 'env': 'kali', 'kind': 'check',
 'title': 'Identify the operating system',
 'objective': 'Decide whether this host is Windows or Linux, because that single fact '
   'selects your entire privilege-escalation path.',
 'description': 'By this point the service scan has usually answered it already. This '
   'step is about committing to the answer, not gathering it again.',
 'prereqs': [{'text': 'Service and version detection completed in step 3', 'need': 'scan'}],
 'commands': [
   C('ping -c 1 $IP | grep ttl',
     'TTL near 64 suggests Linux, near 128 suggests Windows — a hint, not proof'),
 ],
 'expected': 'A single ttl= value, plus whatever step 3 already told you: 445/3389/5985 '
   'and an SMB OS string point to Windows, 22 with an OpenSSH banner points to Linux.',
 'interpretation': 'Prefer the evidence you already hold. The SMB and HTTP banners from '
   'step 3 identify the OS far more reliably than TTL, which any hop or host can change. '
   'Reach for -O only when the service evidence is genuinely ambiguous — its fingerprint '
   'matching is a guess with a confidence score, and it needs root. Record the answer on '
   'the workspace so the right privilege-escalation guides surface.',
 'decision': [
   {'set': 'done_find', 'when': 'OS determined from service evidence and set on the workspace'},
   {'set': 'review',    'when': 'The evidence is contradictory — note both readings and let the first foothold settle it'},
 ],
 'alternatives': [
   A('sudo nmap -Pn --reason -O $IP',
     'Active OS fingerprinting, when the service banners are inconclusive',
     'Needs root, and reports a confidence percentage. Treat a low-confidence guess as '
     'no answer at all.'),
   A('nmap -Pn --reason -sV -p 22,80,135,139,445,3389 $IP',
     'Probes the handful of ports whose presence alone usually settles the question',
     'Normally redundant: step 3 already scanned these if they were open. Use it only '
     'when you want a quick second opinion.'),
 ],
},
{
 'id': 'v3-sa-2b', 'phase': PHASE, 'step': 5, 'env': 'kali', 'kind': 'check',
 'title': 'Resolve hostnames and virtual hosts',
 'objective': 'Make the target\'s hostname and any virtual hosts resolve locally, so '
   'that content served only to the right name is reachable.',
 'description': 'Web applications and Kerberos both care about names. A site that '
   'redirects to a hostname you cannot resolve looks broken until you add the entry.',
 'conditional': {'when': 'a hostname, domain or virtual host has actually turned up — '
   'in a redirect, a TLS certificate, an SMB banner or an nmap script result.'},
 'prereqs': [{'text': 'A hostname discovered from scanning', 'need': 'target'}],
 'commands': [
   C('echo \'$IP  $HOSTNAME $HOSTNAME.domain.local domain.local\' | sudo tee -a /etc/hosts',
     'Adds the host under its short name, FQDN and bare domain'),
   C('grep -E "(^|[[:space:]])$IP([[:space:]]|$)" /etc/hosts; getent hosts $HOSTNAME '
     '|| echo "name does not resolve - check the /etc/hosts line"',
     'Confirms the line was written AND that the name actually resolves, which a plain '
     'grep of /etc/hosts does not prove'),
 ],
 'expected': 'The new /etc/hosts line echoed back, then getent printing "address name" '
   'for the hostname. If getent prints nothing the entry is malformed or the wrong name.',
 'interpretation': 'Writing the file and resolving the name are two different things, '
   'which is why the check uses getent rather than just reading /etc/hosts back. A '
   'duplicate or conflicting entry for the same name will silently win, so check for '
   'earlier lines if resolution surprises you. Re-run this whenever a new virtual host '
   'appears — vhost discovery frequently turns up names long after the first scan.',
 'decision': [
   {'set': 'done_find', 'when': 'Names resolve and previously broken content now loads'},
   {'set': 'done_none', 'when': 'No hostname has appeared for this target — nothing to add'},
   {'set': 'na',        'when': 'The target is addressed by IP only and nothing references a name'},
 ],
 'alternatives': [
   A('echo \'$IP  admin.domain.local dev.domain.local\' | sudo tee -a /etc/hosts',
     'Adds further virtual hosts as you discover them'),
 ],
},

# ── 6 ────────────────────────────────────────────────────────────────────────
{
 'id': 'v4-recon-services', 'phase': PHASE, 'step': 6, 'env': 'kali', 'kind': 'check',
 'title': 'Move to service-specific enumeration',
 'objective': 'Hand off from generic scanning to the enumeration guide for each service '
   'this host actually runs.',
 'description': 'A routing step, not a scan. Scanning is finished; what follows is '
   'decided entirely by what you found.',
 'prereqs': [
   {'text': 'Open ports recorded for this host', 'need': 'scan'},
   {'text': 'Service versions identified in step 3'},
 ],
 'commands': [
   C('Tick each open port in the Services panel at the top of the checklist',
     'The matching enumeration guides are then listed for this host, and guides for '
     'services it does not run stop competing for your attention'),
 ],
 'expected': 'The Services panel lists the guides matching your recorded ports — SMB, '
   'HTTP, LDAP and so on — each linking straight to its card.',
 'interpretation': 'Work the services in order of likely payoff rather than port number: '
   'web and SMB are where most OSCP standalone footholds come from, and an unusual '
   'high-numbered service is often the intended route precisely because it is unusual. '
   'Nothing is hidden by recording services — every guide stays reachable from the tabs, '
   'so a guide not listed here is one click away, not gone.',
 'decision': [
   {'set': 'done_find', 'when': 'Every discovered service has been worked through its own guide'},
   {'set': 'working',   'when': 'Service enumeration is under way'},
   {'set': 'review',    'when': 'Every service enumerated and no foothold found — go to step 7 and research versions properly'},
 ],
},

# ── 7 ────────────────────────────────────────────────────────────────────────
{
 'id': 'v3-recon-searchmap', 'phase': PHASE, 'step': 7, 'env': 'kali', 'kind': 'check',
 'title': 'Research and review the findings',
 'objective': 'Turn the service and version list into a ranked set of candidate '
   'vulnerabilities, and decide whether anything is worth pursuing.',
 'description': 'This belongs after version detection, because every tool here takes a '
   'product and version as input. searchmap is your own wrapper; its flags below were '
   'checked against searchmap --help on this machine.',
 'prereqs': [
   {'text': 'Service versions identified in step 3', 'need': 'scan'},
   {'text': 'A saved nmap XML at scans/$BOXNAME_targeted_nmap.xml or scans/$BOXNAME_nmap.xml'},
 ],
 'commands': [
   C('searchmap --xml scans/$BOXNAME_targeted_nmap.xml',
     'Ingests the scan you already ran and correlates CVEs — no re-scanning, which is '
     'the preferred route once step 3 is done'),
   C('searchsploit <product> <version>',
     'The manual check for one specific product and version, and the one to trust when '
     'automated correlation is ambiguous'),
 ],
 'expected': 'A ranked table of candidate CVEs per service with exploit references. '
   'searchmap enriches from NVD, EPSS, KEV and Exploit-DB, so an empty result where you '
   'have no network access is a tool problem, not a clean bill of health.',
 'interpretation': 'Rankings are leads, not conclusions: a high-scoring CVE still has to '
   'match the exact version, build and configuration in front of you. Confirm the version '
   'independently before committing time to an exploit, and prefer a public exploit you '
   'can read over one you cannot. If correlation returns nothing, check connectivity with '
   '`searchmap doctor` before concluding the service is clean. Remember the exam '
   'restriction on automated exploitation: research tools are fine, automatic exploitation '
   'is not.',
 'decision': [
   {'set': 'done_find', 'when': 'A credible, version-matched candidate identified and recorded'},
   {'set': 'done_none', 'when': 'Versions researched and nothing credible found — a complete result that redirects you to configuration and credentials rather than exploits'},
   {'set': 'review',    'when': 'Correlation returned nothing and searchmap doctor shows a dependency or connectivity problem'},
 ],
 'alternatives': [
   A('searchmap doctor',
     'Checks searchmap\'s own dependencies, connectivity and policy settings — run this '
     'first if results look empty or wrong'),
   A('searchmap $IP',
     'Scans and correlates in one step',
     'Repeats scanning you have already done in steps 2 and 3. Prefer --xml unless you '
     'skipped those.'),
   A('searchmap $IP -v',
     'Same scan with the underlying nmap output shown rather than hidden'),
   A('searchmap $IP --deep-enum',
     'Adds credentialed enumeration suggestions',
     'Only useful once you hold credentials for the host.'),
   A('searchmap $IP --format html -o report.html',
     'Writes an HTML report of the correlation results'),
   A('searchmap cve CVE-2021-41773',
     'Looks up one specific CVE in detail'),
   A("searchmap research 'Apache httpd 2.4.49'",
     'Ad-hoc research on a named product and version'),
 ],
},

# ── moved out of the workflow: NSE reference ─────────────────────────────────
{
 'id': 'v3-recon-0', 'phase': NSE_PHASE, 'env': 'kali', 'kind': 'reference',
 'title': 'Nmap NSE script categories — when to use each',
 'objective': 'Pick the NSE category that answers the question you actually have, '
   'instead of running every category in turn.',
 'description': 'Reference material, not a step. The default scripts already run as part '
   'of -sCV in the service-detection step, so there is no reason to run --script=default '
   'again separately.',
 'commands': [
   C("nmap -Pn --reason --script='safe and discovery' -p <PORTS> $IP",
     'Extra discovery scripts that are safe to run — the category worth reaching for '
     'when -sCV left gaps'),
   C('ls /usr/share/nmap/scripts/ | grep smb',
     'Lists the scripts available for one service; change smb to the service you care '
     'about (http, ftp, ldap, mysql)'),
 ],
 'expected': 'Script output appended under each port, or a list of .nse filenames.',
 'interpretation': 'Categories overlap and some are slow. "default" is already covered '
   'by -sC/-sCV. "vuln" is the one worth running deliberately on a stubborn box, and it '
   'produces false positives you must verify. "auth" is only meaningful against a service '
   'that actually authenticates, so target it per service rather than across every port. '
   'Read a script before running it against an exam target if its name suggests it does '
   'anything more than ask a question — `--script=exploit` is not enumeration.',
 'alternatives': [
   A('nmap -Pn --reason --script=vuln -p <PORTS> $IP',
     'The vuln category against the open ports',
     'Slow and false-positive prone. Verify anything it reports before acting, and be '
     'aware some vuln scripts do more than probe.'),
   A('nmap -Pn --reason --script=auth -p <PORTS> $IP',
     'Authentication-related scripts',
     'Only meaningful against services that authenticate — point it at those ports '
     'specifically rather than the whole list.'),
   A('nmap -Pn --reason --script=default -p <PORTS> $IP',
     'The default category on its own',
     'Already included in the -sCV scan in step 3. Kept for the case where you want the '
     'scripts without version detection.'),
 ],
},
]


def main():
    data = json.load(io.open(SRC, encoding='utf-8'))
    new = tasks()
    new_ids = {t['id'] for t in new}
    by_id = {i['id']: i for i in data}

    # inherit curated references from the task being replaced
    for t in new:
        prev = by_id.get(t['id'], {})
        for k in ('links', 'tools', 'guides'):
            if k not in t and k in prev:
                t[k] = prev[k]
        t.setdefault('links', [])
        t.setdefault('tools', [])

    replaced = {i['id'] for i in data if i.get('phase') == PHASE} | new_ids | DELETE
    out, placed = [], False
    for i in data:
        if i['id'] in replaced:
            if not placed:
                out.extend(new)
                placed = True
            continue
        out.append(i)
    if not placed:
        out.extend(new)

    ids = [i['id'] for i in out]
    assert len(set(ids)) == len(ids), 'duplicate ids after rebuild'

    io.open(SRC, 'w', encoding='utf-8').write(
        json.dumps(out, indent=1, ensure_ascii=False) + '\n')

    wf = [t for t in new if t['phase'] == PHASE]
    print(f'Recon & Scanning rebuilt: {len(wf)} workflow tasks in 7 steps, '
          f'1 task moved to "{NSE_PHASE}", {len(DELETE)} deleted ({", ".join(DELETE)})')
    print(f'curriculum: {len(data)} -> {len(out)} tasks')
    for t in wf:
        print(f"  step {t['step']}  {len(t['commands'])}P/{len(t.get('alternatives') or [])}A  {t['title']}")


if __name__ == '__main__':
    main()
