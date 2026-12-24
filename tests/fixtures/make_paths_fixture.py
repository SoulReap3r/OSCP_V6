#!/usr/bin/env python3
"""Build the Atlas Paths test fixture: one invented OSCP-shape lab (DC01, MS01,
MS02 in corp.local - no real lab data) written twice, as a SharpHound CE zip
(data v6, LocalGroups) and as a bloodhound-python legacy zip (data v5,
LocalAdmins / RemoteDesktopUsers / ...). Both must parse to the same graph.

    python3 tests/fixtures/make_paths_fixture.py      # rewrites both zips

The hand-worked answers the tests check against are in LAB_NOTES below.
"""
import json
import os
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
DOM = 'CORP.LOCAL'
DSID = 'S-1-5-21-1111111111-2222222222-3333333333'
S = lambda rid: f'{DSID}-{rid}'
B = lambda rid: f'{DOM}-S-1-5-32-{rid}'      # builtin group, domain-qualified as the collectors write it

LAB_NOTES = """
celia.almeda is the Owned user in the tests (a domain cred in Loot).
Shortest Owned -> Domain Admins (4 edges, unique):
  celia.almeda -MemberOf-> IT SUPPORT -AdminTo-> MS01 -HasSession-> Administrator -MemberOf-> DOMAIN ADMINS
ACL route (5 edges, 2 ACL hops, longer so it never wins):
  celia -MemberOf-> IT SUPPORT -ForceChangePassword-> joe.helpdesk -MemberOf-> HELPDESK -WriteDacl-> TIER0 ADMINS -MemberOf-> DOMAIN ADMINS
ForceChangePassword chain to high value (2 resets):
  celia -MemberOf-> IT SUPPORT -ForceChangePassword-> joe.helpdesk -MemberOf-> HELPDESK -ForceChangePassword-> backup_svc
Who can DCSync: DOMAIN ADMINS, ENTERPRISE ADMINS, DOMAIN CONTROLLERS, svc_adsync (both rights),
  backup_svc (AllExtendedRights), IT OPS ADMINS (GenericAll) - not HELPDESK (GetChanges only).
"""

USERS = {
    # sam: (rid, props)
    'Administrator': (500, {'admincount': True}),
    'krbtgt': (502, {'enabled': False, 'hasspn': True, 'serviceprincipalnames': ['kadmin/changepw'], 'admincount': True}),
    'celia.almeda': (1104, {}),
    'web_svc': (1105, {'hasspn': True, 'serviceprincipalnames': ['HTTP/web01.corp.local']}),
    'sql_svc': (1106, {'hasspn': True, 'serviceprincipalnames': ['MSSQLSvc/ms02.corp.local:1433']}),
    'mary.williams': (1107, {'dontreqpreauth': True}),
    'tom.admin': (1108, {'admincount': True}),
    'joe.helpdesk': (1109, {'passwordnotreqd': True}),
    'backup_svc': (1110, {}),
    'svc_adsync': (1111, {}),
    'gmsa_web$': (1112, {}),
    'legacy_user': (1113, {}),
    'ops.lead': (1114, {}),
}
COMPUTERS = {
    'DC01': (1000, {'isdc': True, 'unconstraineddelegation': True, 'operatingsystem': 'Windows Server 2022 Standard'}, 516),
    'MS01': (1101, {'operatingsystem': 'Windows Server 2019 Standard'}, 515),
    'MS02': (1102, {'unconstraineddelegation': True, 'haslaps': True, 'operatingsystem': 'Windows Server 2019 Standard'}, 515),
}
GROUPS = {
    # name: (sid, members [(name, type)])
    'DOMAIN ADMINS': (S(512), [('Administrator', 'User'), ('TIER0 ADMINS', 'Group')]),
    'DOMAIN USERS': (S(513), []),
    'DOMAIN COMPUTERS': (S(515), []),
    'DOMAIN CONTROLLERS': (S(516), []),
    'ENTERPRISE ADMINS': (S(519), [('Administrator', 'User')]),
    'TIER0 ADMINS': (S(1201), [('tom.admin', 'User')]),
    'IT SUPPORT': (S(1202), [('celia.almeda', 'User')]),
    'HELPDESK': (S(1203), [('joe.helpdesk', 'User')]),
    'WEB ADMINS': (S(1204), [('web_svc', 'User')]),
    'REMOTE ACCESS': (S(1205), []),
    'ADMINISTRATORS': (B(544), [('Administrator', 'User'), ('DOMAIN ADMINS', 'Group'), ('ENTERPRISE ADMINS', 'Group')]),
    'BACKUP OPERATORS': (B(551), [('backup_svc', 'User')]),
    # the rest of the protected set, with two levels of nesting: ops.lead is in
    # ACCOUNT OPERATORS and SERVER OPERATORS only through OPS LEADS -> OPS TEAM
    'SCHEMA ADMINS': (S(518), [('Administrator', 'User')]),
    'ACCOUNT OPERATORS': (B(548), [('OPS TEAM', 'Group')]),
    'SERVER OPERATORS': (B(549), [('OPS TEAM', 'Group')]),
    'PRINT OPERATORS': (B(550), [('ops.lead', 'User')]),
    'OPS TEAM': (S(1206), [('OPS LEADS', 'Group')]),
    'OPS LEADS': (S(1207), [('ops.lead', 'User')]),
    # a non-admin group with GenericAll on the domain: that is DCSync too
    'IT OPS ADMINS': (S(1208), [('legacy_user', 'User')]),
    'DNSADMINS': (S(1209), [('mary.williams', 'User')]),
    'REMOTE MANAGEMENT USERS': (B(580), [('mary.williams', 'User')]),
    'REMOTE DESKTOP USERS': (B(555), [('joe.helpdesk', 'User')]),
}
OUS = {'SERVERS': ('A1A1A1A1-0000-0000-0000-000000000001', ['MS01', 'MS02']),
       'DOMAIN CONTROLLERS': ('A1A1A1A1-0000-0000-0000-000000000002', ['DC01'])}
GPOS = {'DEFAULT DOMAIN POLICY': ('B2B2B2B2-0000-0000-0000-000000000001', 'domain'),
        'SERVERS BASELINE': ('B2B2B2B2-0000-0000-0000-000000000002', 'SERVERS')}
CONTAINER_USERS = ('C3C3C3C3-0000-0000-0000-000000000001', list(USERS))
# computer: {local group rid: [(principal, type)]}
LOCAL = {
    'MS01': {544: [('DOMAIN ADMINS', 'Group'), ('IT SUPPORT', 'Group'), ('WEB ADMINS', 'Group')]},
    'MS02': {544: [('DOMAIN ADMINS', 'Group')], 555: [('HELPDESK', 'Group')],
             562: [('WEB ADMINS', 'Group')], 580: [('IT SUPPORT', 'Group')]},
}
SESSIONS = {'MS01': ['Administrator'], 'MS02': ['sql_svc']}
# (target name, target type, principal name, principal type, right)
ACES = [
    ('joe.helpdesk', 'User', 'IT SUPPORT', 'Group', 'ForceChangePassword'),
    ('TIER0 ADMINS', 'Group', 'HELPDESK', 'Group', 'WriteDacl'),
    ('BACKUP OPERATORS', 'Group', 'HELPDESK', 'Group', 'GenericAll'),
    ('backup_svc', 'User', 'HELPDESK', 'Group', 'ForceChangePassword'),   # 2-reset chain to a high-value account
    ('SERVERS BASELINE', 'GPO', 'HELPDESK', 'Group', 'GenericWrite'),
    ('WEB ADMINS', 'Group', 'HELPDESK', 'Group', 'AddSelf'),
    ('REMOTE ACCESS', 'Group', 'WEB ADMINS', 'Group', 'AddMember'),
    ('svc_adsync', 'User', 'TIER0 ADMINS', 'Group', 'Owns'),
    ('mary.williams', 'User', 'HELPDESK', 'Group', 'WriteOwner'),
    ('legacy_user', 'User', 'joe.helpdesk', 'User', 'GenericWrite'),
    ('ops.lead', 'User', 'sql_svc', 'User', 'GenericWrite'),  # roastable account with outbound control
    ('MS01', 'Computer', 'sql_svc', 'User', 'GenericAll'),    # owned computer control / RBCD lead
    ('MS02', 'Computer', 'IT SUPPORT', 'Group', 'ReadLAPSPassword'),
    ('gmsa_web$', 'User', 'WEB ADMINS', 'Group', 'ReadGMSAPassword'),
    # the domain object: replication rights -> DCSync only with BOTH
    (DOM, 'Domain', 'DOMAIN ADMINS', 'Group', 'GetChanges'),
    (DOM, 'Domain', 'DOMAIN ADMINS', 'Group', 'GetChangesAll'),
    (DOM, 'Domain', 'ENTERPRISE ADMINS', 'Group', 'GetChanges'),
    (DOM, 'Domain', 'ENTERPRISE ADMINS', 'Group', 'GetChangesAll'),
    (DOM, 'Domain', 'DOMAIN CONTROLLERS', 'Group', 'GetChanges'),
    (DOM, 'Domain', 'DOMAIN CONTROLLERS', 'Group', 'GetChangesAll'),
    (DOM, 'Domain', 'svc_adsync', 'User', 'GetChanges'),
    (DOM, 'Domain', 'svc_adsync', 'User', 'GetChangesAll'),
    (DOM, 'Domain', 'HELPDESK', 'Group', 'GetChanges'),            # one of the two: NOT DCSync
    (DOM, 'Domain', 'backup_svc', 'User', 'AllExtendedRights'),
    (DOM, 'Domain', 'IT OPS ADMINS', 'Group', 'GenericAll'),
]
DELEGATE = {'sql_svc': [('DC01', 'Computer')]}          # constrained delegation
ALLOWED_TO_ACT = {'MS01': [('MS02', 'Computer')]}        # RBCD: MS02$ may act on MS01
SPN_TARGETS = {'sql_svc': [('MS02', 1433, 'SQLAdmin')]}


def sid_of(name, typ):
    if typ == 'User':
        return S(USERS[name][0])
    if typ == 'Computer':
        return S(COMPUTERS[name][0])
    if typ == 'Group':
        return GROUPS[name][0]
    if typ == 'GPO':
        return GPOS[name][0]
    if typ == 'OU':
        return OUS[name][0]
    if typ == 'Domain':
        return DSID
    raise KeyError(typ)


def ref(name, typ):
    return {'ObjectIdentifier': sid_of(name, typ), 'ObjectType': typ}


def aces_for(name, typ):
    return [{'PrincipalSID': sid_of(p, pt), 'PrincipalType': pt, 'RightName': r, 'IsInherited': False}
            for (t, tt, p, pt, r) in ACES if t == name and tt == typ]


def build(fmt):
    v = 6 if fmt == 'ce' else 5
    users = []
    for sam, (rid, extra) in USERS.items():
        props = {'name': f'{sam.upper()}@{DOM}', 'domain': DOM, 'domainsid': DSID, 'samaccountname': sam,
                 'enabled': True, 'hasspn': False, 'dontreqpreauth': False, 'passwordnotreqd': False,
                 'unconstraineddelegation': False, 'admincount': False, 'serviceprincipalnames': []}
        props.update(extra)
        users.append({'ObjectIdentifier': S(rid), 'PrimaryGroupSID': S(513), 'Properties': props,
                      'Aces': aces_for(sam, 'User'),
                      'AllowedToDelegate': [ref(n, t) for n, t in DELEGATE.get(sam, [])],
                      'SPNTargets': [{'ComputerSID': sid_of(c, 'Computer'), 'Port': port, 'Service': svc}
                                     for c, port, svc in SPN_TARGETS.get(sam, [])],
                      'HasSIDHistory': [], 'IsDeleted': False, 'IsACLProtected': False})
    computers = []
    for name, (rid, extra, pg) in COMPUTERS.items():
        props = {'name': f'{name}.{DOM}', 'domain': DOM, 'domainsid': DSID, 'samaccountname': f'{name}$',
                 'enabled': True, 'unconstraineddelegation': False, 'haslaps': False}
        props.update(extra)
        sid = S(rid)
        sess = {'Collected': True, 'FailureReason': None,
                'Results': [{'UserSID': sid_of(u, 'User'), 'ComputerSID': sid} for u in SESSIONS.get(name, [])]}
        c = {'ObjectIdentifier': sid, 'PrimaryGroupSID': S(pg), 'Properties': props, 'Aces': aces_for(name, 'Computer'),
             'AllowedToDelegate': [], 'AllowedToAct': [ref(n, t) for n, t in ALLOWED_TO_ACT.get(name, [])],
             'Sessions': sess, 'PrivilegedSessions': {'Collected': True, 'FailureReason': None, 'Results': []},
             'RegistrySessions': {'Collected': True, 'FailureReason': None, 'Results': []},
             'HasSIDHistory': [], 'IsDeleted': False, 'IsACLProtected': False, 'Status': None}
        loc = LOCAL.get(name, {})
        if fmt == 'ce':
            c['IsDC'] = bool(extra.get('isdc'))
            c['LocalGroups'] = [{'ObjectIdentifier': f'{sid}-{r}', 'Name': f'{g}@{name}.{DOM}', 'Collected': True,
                                 'FailureReason': None, 'Results': [ref(p, t) for p, t in loc.get(r, [])]}
                                for r, g in ((544, 'ADMINISTRATORS'), (555, 'REMOTE DESKTOP USERS'),
                                             (562, 'DISTRIBUTED COM USERS'), (580, 'REMOTE MANAGEMENT USERS'))]
            # a local account in the local Administrators group is not a domain principal - must be skipped
            c['LocalGroups'][0]['Results'].append({'ObjectIdentifier': f'{sid}-500', 'ObjectType': 'LocalUser'})
            c['UserRights'] = []
        else:
            for field, r in (('LocalAdmins', 544), ('RemoteDesktopUsers', 555), ('DcomUsers', 562), ('PSRemoteUsers', 580)):
                c[field] = {'Collected': True, 'FailureReason': None, 'Results': [ref(p, t) for p, t in loc.get(r, [])]}
        computers.append(c)
    groups = [{'ObjectIdentifier': sid, 'Properties': {'name': f'{g}@{DOM}', 'domain': DOM, 'domainsid': DSID,
                                                        'admincount': g in ('DOMAIN ADMINS', 'ENTERPRISE ADMINS', 'ADMINISTRATORS', 'BACKUP OPERATORS', 'TIER0 ADMINS')},
               'Members': [ref(n, t) for n, t in members], 'Aces': aces_for(g, 'Group'),
               'IsDeleted': False, 'IsACLProtected': False}
              for g, (sid, members) in GROUPS.items()]
    domains = [{'ObjectIdentifier': DSID, 'Properties': {'name': DOM, 'domain': DOM, 'domainsid': DSID, 'functionallevel': '2016'},
                'Aces': aces_for(DOM, 'Domain'), 'Links': [{'IsEnforced': False, 'GUID': GPOS['DEFAULT DOMAIN POLICY'][0]}],
                'ChildObjects': [{'ObjectIdentifier': gid, 'ObjectType': 'OU'} for gid, _ in OUS.values()]
                + [{'ObjectIdentifier': CONTAINER_USERS[0], 'ObjectType': 'Container'}],
                'Trusts': [], 'GPOChanges': {}, 'IsDeleted': False, 'IsACLProtected': False}]
    ous = [{'ObjectIdentifier': gid, 'Properties': {'name': f'{n}@{DOM}', 'domain': DOM, 'domainsid': DSID},
            'Links': [{'IsEnforced': False, 'GUID': GPOS[g][0]} for g, (_, where) in GPOS.items() if where == n],
            'ChildObjects': [ref(c, 'Computer') for c in kids], 'Aces': [], 'GPOChanges': {},
            'IsDeleted': False, 'IsACLProtected': False}
           for n, (gid, kids) in OUS.items()]
    gpos = [{'ObjectIdentifier': gid, 'Properties': {'name': f'{n}@{DOM}', 'domain': DOM, 'domainsid': DSID},
             'Aces': aces_for(n, 'GPO'), 'IsDeleted': False, 'IsACLProtected': False}
            for n, (gid, _) in GPOS.items()]
    containers = [{'ObjectIdentifier': CONTAINER_USERS[0], 'Properties': {'name': f'USERS@{DOM}', 'domain': DOM, 'domainsid': DSID},
                   'ChildObjects': [ref(u, 'User') for u in CONTAINER_USERS[1]], 'Aces': [],
                   'IsDeleted': False, 'IsACLProtected': False}]
    out = {}
    for t, data in (('users', users), ('computers', computers), ('groups', groups), ('domains', domains),
                    ('ous', ous), ('gpos', gpos), ('containers', containers)):
        meta = {'methods': 0, 'type': t, 'count': len(data), 'version': v}
        if fmt == 'ce':
            meta['collectorversion'] = '2.5.9'
        out[f'20261214120000_{t}.json'] = {'data': data, 'meta': meta}
    return out


def write(fmt, path):
    files = build(fmt)
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as z:
        for name, doc in files.items():
            info = zipfile.ZipInfo(name, date_time=(2026, 12, 14, 12, 0, 0))   # fixed date: a rebuild is byte-identical
            info.compress_type = zipfile.ZIP_DEFLATED
            text = json.dumps(doc, indent=1)
            if fmt == 'legacy':
                text = '\ufeff' + text            # a UTF-8 BOM must not trip the parser
            z.writestr(info, text)


if __name__ == '__main__':
    write('ce', os.path.join(HERE, 'paths-ce.zip'))
    write('legacy', os.path.join(HERE, 'paths-legacy.zip'))
    print('wrote paths-ce.zip and paths-legacy.zip')
