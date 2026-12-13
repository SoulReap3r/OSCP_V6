"""v3-ad-1: Ligolo DNS note + AFTER COLLECTION (BloodHound CE as Kali ships it);
v3-pivot-0: -api-laddr fallback so 8080 stays free. Facts checked on this Kali:
bloodhound 9.8.0 = CE (bloodhound-start: neo4j + web UI on 127.0.0.1:8080, no
Docker, no /opt/bloodhound); ligolo-ng 0.9.2 flag is -api-laddr (default
127.0.0.1:8080; -api-addr is "flag provided but not defined"); Kali's compose
package is docker-compose (no docker-compose-v2); bloodhound-python -h says
"ingestor for BloodHound LEGACY"."""
import json
p = 'curriculum.json'; c = json.load(open(p)); by = {i['id']: i for i in c}
x = by['v3-ad-1']
# the Ligolo DNS note rides on the --dns-tcp tunnel line: a step there would sit
# between bloodhound-python and the ON THE BOX fallbacks and swallow their fold
t = x['commands'][1]; assert '--dns-tcp' in t['cmd']
t['note'] = ("Over a Ligolo pivot: Kerberos SRV lookups can time out intermittently. If bloodhound-python hangs or errors with "
             "dns.resolver.LifetimeTimeout, just re-run - NTLM fallback is reliable. The clock-skew fix (see 1 Breach Resolve names) "
             "is still worth doing once.")
t['links'] = [["v3-ade-0", "Resolve names and sync time"]]
A = 'AFTER COLLECTION'
old = [m for m in x['alternatives'] if m.get('section') == 'ANALYSE']
assert len(old) == 2 and 'docker compose' in old[0]['cmd'] and 'neo4j console' in old[1]['cmd']
x['alternatives'] = [m for m in x['alternatives'] if m.get('section') != 'ANALYSE'] + [
    {"cmd": "sudo bloodhound-start", "section": A,
     "explanation": ("Open the data: BloodHound CE is the bloodhound package on current Kali - no Docker. Starts neo4j and the CE web app on "
                     "http://127.0.0.1:8080 (the first run offers bloodhound-setup, which sets the admin password). Upload the zip under "
                     "Administration → File Ingest"),
     "note": "sudo bloodhound-stop shuts it down again."},
    {"cmd": "sudo pkill -x ligolo-proxy; sudo ligolo-proxy -selfcert -laddr 0.0.0.0:11601 -api-laddr 127.0.0.1:11081", "section": A,
     "fallback": True,
     "useWhen": "8080 is taken: ligolo-proxy started without -api-laddr holds 127.0.0.1:8080 for its API",
     "explanation": ("Restart Ligolo with its API on 11081, then reconnect the agent (re-run it on the box) and bloodhound-start again. "
                     "Or stop Ligolo while you review BloodHound"),
     "links": [["v3-pivot-0", "Ligolo-ng"]]},
    {"cmd": "sudo apt install -y docker.io docker-compose && curl -sL https://ghst.ly/getbhce -o ~/bhce-compose.yml && sudo docker-compose -f ~/bhce-compose.yml up -d",
     "section": A, "fallback": True,
     "useWhen": "the bloodhound package is not installed and you would rather run the SpecterOps Docker stack",
     "explanation": ("BloodHound CE's own Docker compose file (ghst.ly/getbhce is SpecterOps' link to it). Same UI on http://localhost:8080 - "
                     "same 8080 clash with Ligolo. The first admin password is in sudo docker-compose -f ~/bhce-compose.yml logs | grep -i 'initial password'")},
    {"cmd": "apt list --installed 2>/dev/null | grep -i bloodhound", "section": A, "fallback": True,
     "useWhen": "you want legacy BloodHound (Java GUI, neo4j on 7474)",
     "explanation": ("What you actually have. On current Kali the bloodhound package IS CE and the bloodhound command is a deprecated wrapper "
                     "for bloodhound-start - the legacy GUI is not packaged. CE is the recommended path"),
     "note": "bloodhound-python -h calls itself the ingestor for BloodHound LEGACY; bloodhound-ce-python (apt install bloodhound-ce-python) writes CE data. Do not mix legacy zips into CE."},
]
v = by['v3-pivot-0']
assert v['commands'][0]['cmd'] == 'sudo ligolo-proxy -selfcert -laddr 0.0.0.0:11601'
v['commands'].insert(1, {
    "cmd": "sudo ligolo-proxy -selfcert -laddr 0.0.0.0:11601 -api-laddr 127.0.0.1:11081", "section": "KALI SETUP", "fallback": True,
    "useWhen": "port 8080 is already in use, or you will run BloodHound CE",
    "explanation": ("Port 8080 already in use? Pass -api-laddr 127.0.0.1:11081 to Ligolo so BloodHound CE's 8080 stays free. "
                    "Ligolo's API defaults to 127.0.0.1:8080; the flag is -api-laddr (-api-addr is rejected)")})
json.dump(c, open(p, 'w'), indent=1, ensure_ascii=False); open(p, 'a').write('\n')

# per-command `note` is not rendered by app.js - fold the new notes into the explanations
c = json.load(open(p)); x = {i['id']: i for i in c}['v3-ad-1']
for m in x['commands'] + x['alternatives']:
    if m.get('note') and (m.get('section') == 'AFTER COLLECTION' or 'LifetimeTimeout' in m['note']):
        m['explanation'] = m['explanation'].rstrip('. ') + '. ' + m.pop('note')
json.dump(c, open(p, 'w'), indent=1, ensure_ascii=False); open(p, 'a').write('\n')
