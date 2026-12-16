"""tests/fixtures/nxcplus-loot.txt: an nxc_plus console transcript printed by
nxc_plus's own functions (print_target_block, _print_summary, _print_loot)
with invented values, so the Atlas paste parser is tested on the real
layout and no lab secret is committed. Two hosts: MS01 (local admin by NT
hash: SAM 10 lines / 8 usable, LSA 3 plaintext, 3 logged-on users, dual-homed)
and DC01 (domain user: GPP password + GPP autologin).

    python3 -I tests/fixtures/make_nxcplus_fixture.py tests/fixtures/nxcplus-loot.txt /tmp
(the second argument is where nxc_plus may write its nxc_plus-loot/ folder)"""
import importlib.util, io, contextlib, os, sys
spec = importlib.util.spec_from_file_location("nxp", os.path.expanduser("~/nxc_plus/nxc_plus.py"))
nxp = importlib.util.module_from_spec(spec); spec.loader.exec_module(nxp)
S, A, T = nxp.Success, nxp.AuthType, nxp.TargetResult
LM = 'aad3b435b51404eeaad3b435b51404ee'; EMPTY = '31d6cfe0d16ae931b73c59d7e0c089c0'
h = lambda c: (c * 32)[:32]
ADM = h('3c')
ms01 = T(target='192.168.50.141', real_ip='192.168.50.141', hostname='MS01', domain='oscp.exam',
  target_info='Windows Server 2022 Build 20348 x64 (name:MS01) (domain:oscp.exam) (signing:False) (SMBv1:None)',
  successes=[S('smb', True, 'MS01', 'Administrator', ADM, A.HASH, True, raw_message='MS01\\Administrator:'+ADM+' (Pwn3d!)'),
             S('winrm', True, 'MS01', 'Administrator', ADM, A.HASH, True, raw_message='MS01\\Administrator:'+ADM+' (Pwn3d!)'),
             S('wmi', True, 'MS01', 'Administrator', ADM, A.HASH, True, raw_message='MS01\\Administrator:'+ADM+' (Pwn3d!)')],
  protocol_lines={'rdp-local': [('[-]', 'MS01\\Administrator:'+ADM+' STATUS_LOGON_FAILURE')]},
  nmap_ports=[(135,'msrpc',''),(445,'microsoft-ds',''),(5985,'http','Microsoft HTTPAPI httpd 2.0')])
sam = [('Administrator',500,ADM),('Guest',501,EMPTY),('DefaultAccount',503,EMPTY),('WDAGUtilityAccount',504,h('a1')),
       ('Mary.Williams',1002,h('9a')),('support',1003,h('b2')),('svc_backup',1004,h('c3')),('web_svc',1005,h('d4')),
       ('helpdesk',1006,h('e5')),('labadmin',1007,h('f6'))]
ms01.cred_enum = [
  ('shares', ['ADMIN$     READ,WRITE  Remote Admin', 'C$         READ,WRITE  Default share', 'IPC$       READ        Remote IPC']),
  ('password policy', ['no lockout — spray freely (min len 7)']),
  ('logged-on users', ['OSCP\\celia.almeda              logon_server: DC01',
                       'MS01\\Mary.Williams             logon_server: MS01',
                       'OSCP\\MS01$                     logon_server: ']),
  ('network interfaces', ['DUAL-HOMED → pivot subnet(s): 10.10.50.0/24 (via 10.10.50.141)']),
  ('SAM hashes (local)', [f'{u}:{r}:{LM}:{n}:::' for u, r, n in sam]),
  ('LSA secrets', ['harvested: 3 PLAINTEXT, 1 hash(es) → see loot'])]
ms01.pivot_subnets = ['10.10.50.0/24']
ms01.plaintext = ['Mary.Williams:FakeMaryPw2024', 'cloudbase-init:FakeCbiPw0123456789', 'oscp.exam\\celia.almeda:FakeCeliaPw77']
ms01.loot_hashes = [f'{u}:{r}:{LM}:{n}:::' for u, r, n in sam] + ['OSCP\\MS01$:'+LM+':'+h('77')+':::']
dc01 = T(target='10.10.50.140', real_ip='10.10.50.140', hostname='DC01', domain='oscp.exam', is_dc=True,
  target_info='Windows Server 2022 Build 20348 x64 (name:DC01) (domain:oscp.exam) (signing:True) (SMBv1:None)',
  successes=[S('smb', False, 'oscp.exam', 'celia.almeda', 'FakeCeliaPw77', A.PASSWORD, False, raw_message='oscp.exam\\celia.almeda:FakeCeliaPw77')],
  protocol_lines={'winrm-domain': [('[-]', 'oscp.exam\\celia.almeda:FakeCeliaPw77')]},
  nmap_ports=[(53,'domain',''),(88,'kerberos-sec',''),(445,'microsoft-ds','')])
dc01.cred_enum = [
  ('GPP passwords (SYSVOL)', ['Password: FakeGppPw1', 'newName: ', 'userName: svc_gpp']),
  ('GPP autologin (SYSVOL)', ["Usernames: ['autoadmin']", "Domains: ['oscp.exam']", "Passwords: ['FakeAutoPw2']"])]
dc01.plaintext = ['Password: FakeGppPw1', "Passwords: ['FakeAutoPw2']"]
nx = object.__new__(nxp.NxcPlus)
nx.quiet = False; nx.save_file = nx.creds_file = nx.json_out = nx.log_file = nx.script_file = None
nx._clear_progress = lambda: None
buf = io.StringIO()
cwd = os.getcwd(); os.chdir(sys.argv[2])   # _print_loot writes ./nxc_plus-loot: keep it out of the repo
with contextlib.redirect_stdout(buf):
    for r in (ms01, dc01): nxp.print_target_block(r, None, False)
    nx._print_summary([ms01, dc01]); nx._print_loot([ms01, dc01])
os.chdir(cwd)
open(sys.argv[1], 'w').write(nxp._ANSI_RE.sub('', buf.getvalue()))
