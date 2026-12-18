"""Compare the fixed H27 source assertions with exported observations.

The adapter below translates public shapes. Oracle values, context and line
numbers always come from the supplied corpus. No parser rules are imported.
"""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
OK = {'CORRECT', 'UNRESOLVED_EXPECTED'}
EXCLUDED = {'NOT_VERIFIABLE', 'CORPUS_ERROR', 'ORACLE_ERROR'}
# The assertions survive verbatim. These entries qualify the evidence for R023.
LIMITS = {
    'aaa.domain_authentication_scheme': 'Link syntax is still a candidate in the R023 sources consulted.',
    'acl.rule.bare': 'Bare rule was found on CloudEngine. R023 NetEngine source matching needs a confirmed command reference.',
    'aaa.user_service.multi': 'Combined FTP/Telnet service list is not established by the R023 examples consulted.',
    'bgp.network': 'Exact prefix form for the target release and address family is unconfirmed.',
    'ntp.trusted_key': 'R023 examples use trusted. The reliable spelling remains a candidate from another release.',
}

# Order is significant only for parameters actually ordered in the source.
# Declaration names and scalar arguments differ across the two public stages.
SHAPES = {}
for sem, signature, field in [
    ('system.hostname','hostname','name'), ('clock.timezone','clock_timezone',None),
    ('interface.name','interface','name'), ('interface.description','interface_description','text'),
    ('interface.ipv4','ipv4',None), ('interface.ipv6','ipv6',None),
    ('interface.vpn','vpn_binding','name'), ('interface.switchport_mode','switchport_mode','mode'),
    ('vpn.name','vpn_instance','name'), ('vpn.rd','vpn_rd','rd'),
    ('ssh.rsa_min_bits','ssh_rsa_min','bits'), ('ssh.dh_min_bits','ssh_dh_min','bits'),
    ('ssh.ciphers','ssh_cipher','algorithms'), ('ssh.hmac','ssh_hmac','algorithms'),
    ('ssh.kex','ssh_kex','algorithms'), ('ssh.publickey','ssh_publickey','algorithms'),
    ('ssh.user','ssh_user','name'), ('ssh.acl','ssh_acl','id'),
    ('ssh.source_interface','ssh_source_interface','name'),
    ('acl.number','acl','id'), ('ntp.trusted_key','ntp_trust ntp_trusted','id'),
    ('aaa.authentication_scheme','auth_scheme','name'), ('aaa.domain','aaa_domain','name'),
    ('aaa.methods','aaa_auth_modes','modes'), ('aaa.domain_authentication_scheme','domain_auth','name'),
    ('aaa.password_present','user_password','credential_directive_present'),
    ('vty.authentication','authentication','mode'), ('vty.maximum','vty_max','count'),
    ('vty.available_threshold','vty_threshold','count'),
    ('vty.idle_seconds','vty_timeout','timeout_seconds'), ('console.idle_seconds','console_timeout','timeout_seconds'),
    ('vty.privilege','vty_privilege','level'), ('console.privilege','console_privilege','level'),
    ('vty.screen_length','vty_screen_length','count'), ('console.screen_length','console_screen_length','count'),
    ('vty.history_size','vty_history_size','count'), ('console.history_size','console_history_size','count'),
    ('console.index','console','index'), ('telnet.port','telnet_port','port'), ('telnet.dscp','telnet_dscp','count'),
    ('ftp.idle_seconds','ftp_timeout','timeout_seconds'), ('ftp.max_sessions','ftp_max_sessions','count'),
    ('logging.destination','syslog_host','address'), ('ospf.process','ospf','id'),
    ('ospf.area','ospf_area','area'), ('ospf.network','ospf_network',None),
    ('bgp.asn','bgp','asn'), ('bgp.vpn_instance','bgp_vpn','name'),
    ('bgp.peer_enabled','bgp_peer_enable','address'), ('mpls.lsr_id','mpls_lsr_id','address'),
    ('vlan.id','vlan','id'), ('vrrp.preempt_delay','vrrp_preempt',None), ('vrrp.virtual_ip','vrrp_ip',None),
]:
    SHAPES[sem] = (signature.split(), field)

POLARITIES = {
    'lldp.enabled': {'lldp': True}, 'icmp.timestamp_reply': {'icmp_timestamp': False},
    'ssh.all_interfaces': {'ssh_source_all': False, 'ssh_source_all_positive': True},
    'ssh.ipv6_all_interfaces': {'ssh_source_all_v6': False},
    'snmp.all_interfaces': {'snmp_source_all': False}, 'snmp.enabled': {'snmp': True},
    'ssh.legacy_enabled': {'ssh_legacy': False}, 'ssh.stelnet_enabled': {'stelnet': True},
    'netconf.enabled': {'snetconf': True}, 'telnet.ipv4.enabled': {'telnet_disable': False, 'telnet_enable': True},
    'telnet.ipv6.enabled': {'telnet_v6_disable': False}, 'telnet.all_interfaces': {'telnet_all_interfaces': True},
    'ftp.enabled': {'ftp_enable': True}, 'ftp.all_interfaces': {'ftp_all_interfaces': True},
    'aaa.present': {'aaa': True}, 'ntp.authentication': {'ntp_auth': True},
    'ntp.server_enabled': {'ntp_server_enabled': True, 'ntp_server_disabled': False},
    'interface.admin_enabled': {'shutdown_undo': True, 'shutdown': False},
    'interface.ipv6_enabled': {'ipv6_enable': True}, 'interface.layer2': {'portswitch': True, 'portswitch_undo': False},
    'interface.mpls': {'interface_mpls': True}, 'interface.ldp': {'interface_ldp': True},
    'logging.session_enabled': {'session_log': True}, 'mpls.enabled': {'mpls': True},
    'mpls.ldp_enabled': {'mpls_ldp': True}, 'multicast.enabled': {'multicast_enable': True},
    'bgp.synchronization': {'bgp_sync_disable': False},
}
SPECIAL = {
    'acl.rule': 'acl_rule acl_any acl_bare',
    'aaa.user_level': 'user_level', 'aaa.user_service': 'user_service',
    'aaa.user_ftp_directory': 'user_ftp_directory',
    'snmp.versions': 'snmp_versions', 'snmp.group': 'snmp_v3_group',
    'snmp.user_group': 'snmp_v3_user_group', 'snmp.community': 'snmp_community',
    'snmp.user_auth': 'snmp_v3_auth_cipher', 'snmp.user_privacy': 'snmp_v3_privacy_cipher',
    'ntp.key': 'ntp_key', 'ntp.server': 'ntp_server ntp_server_plain',
    'ssh.user_auth': 'ssh_user_auth', 'ssh.user_service': 'ssh_user_service',
    'bgp.family': 'bgp_family', 'bgp.peer': 'bgp_peer bgp_peer_vpn', 'bgp.peer_source': 'bgp_peer_source',
    'bgp.import_route': 'bgp_import_direct', 'bgp.network': '',
    'mpls.ldp_family': 'mpls_ldp_ipv4', 'route.static': 'static_route', 'vpn.family': 'vpn_family',
    'vpn.rt_import': 'vpn_target', 'vpn.rt_export': 'vpn_target',
    'vty.protocols': 'protocol', 'vty.range': 'vty', 'vty.acl': 'vty_acl',
    'interface.aggregate': 'eth_trunk', 'interface.trunk_vlans': 'trunk_vlan_single trunk_vlan_list',
    'vrrp.priority': 'vrrp_priority',
}
SUPPORTED = set(SHAPES) | set(POLARITIES) | set(SPECIAL)
NORMAL_KEYS = {
    'telnet_enable': 'telnet_disable', 'ntp_server_disabled': 'ntp_server_enabled',
    'ssh_source_all_positive': 'ssh_source_all', 'shutdown': 'shutdown_undo', 'portswitch_undo': 'portswitch',
}


def signatures(key):
    if key in SHAPES:
        return SHAPES[key][0]
    if key in POLARITIES:
        return POLARITIES[key]
    return SPECIAL[key].split()


def adapt(key, command, value):
    if key in POLARITIES:
        meaning = POLARITIES[key][command]
        return meaning if value == {} else value
    if key in SHAPES:
        _, field = SHAPES[key]
        return value.get(field) if field is not None and isinstance(value, dict) else value
    if key == 'acl.rule':
        result = {'sequence': value['id'], 'action': value['action'],
                  'source': value.get('address', 'any')}
        if 'wildcard' in value:
            result['wildcard'] = value['wildcard']
        return result
    if key.startswith('aaa.user_') or key.startswith('ssh.user_') or key in ('snmp.user_group','snmp.user_auth','snmp.user_privacy'):
        result = {'user':value['name']}
        if key == 'aaa.user_service':
            result['services'] = [value['service']]
        elif key == 'ssh.user_auth':
            result['type'] = value['mode']
        elif key in ('snmp.user_auth','snmp.user_privacy'):
            result.update(algorithm=value['algorithm'], secret_present=value['credential_directive_present'])
        else:
            side = {'aaa.user_level':'level','aaa.user_ftp_directory':'directory',
                    'ssh.user_service':'service','snmp.user_group':'group'}[key]
            result[side] = value[side]
        return result
    if key == 'snmp.versions':
        return [value['versions'].removeprefix('v')]
    if key == 'snmp.group':
        return {'name':value['name'],'security':{'privacy':'authPriv','authentication':'authNoPriv',
                                                 'noauthentication':'noAuthNoPriv'}[value['security']]}
    if key == 'snmp.community':
        return {'access':value['access'], 'secret_present': value['credential_directive_present']}
    if key == 'ntp.key':
        return {'id':value['id'],'algorithm':value['algorithm'],'secret_present':value['credential_directive_present']}
    if key == 'ntp.server':
        return {'address':value['address'],'key_id':value['id']} if 'id' in value else value['address']
    if key == 'bgp.family':
        return {'unicast':'ipv4_unicast','vpnv4':'vpnv4'}[value['family']]
    if key == 'bgp.peer':
        return {'address':value['address'], 'remote_as':value['asn']}
    if key == 'bgp.peer_source':
        return {'peer':value['address'], 'interface':value['name']}
    if key == 'bgp.import_route':
        return 'direct' if value == {} else value
    if key == 'mpls.ldp_family':
        return 'ipv4' if value == {} else value
    if key == 'route.static':
        return {'prefix':value['destination'], 'next_hop':value['next_hop']}
    if key == 'vpn.family':
        return value['family'].removesuffix('-family')
    if key.startswith('vpn.rt_'):
        direction = key.rsplit('_',1)[1]+'-extcommunity'
        return value['rt'] if value['direction'] == direction else None
    if key == 'vty.protocols':
        return [value['protocol'] if isinstance(value, dict) else value]
    if key == 'vty.range':
        return [value['first'],value['last']]
    if key == 'vty.acl':
        return {'id':value['id'], 'direction':'inbound'}
    if key == 'interface.aggregate':
        return 'Eth-Trunk'+str(value['id'])
    if key == 'interface.trunk_vlans':
        return value['vlans'] if command == 'trunk_vlan_list' else [value['id']]
    if key == 'vrrp.priority':
        return {'id':value['id'],'priority':value['count']}
    raise KeyError(key)


def compare_value(expected, actual):
    if type(expected) != type(actual):
        return 'INCORRECT_TYPE'
    if isinstance(expected, dict) and isinstance(actual, dict):
        if expected.keys() != actual.keys():
            return 'INCORRECT_VALUE'
        checks = [compare_value(expected[k], actual[k]) for k in expected]
        return 'INCORRECT_TYPE' if 'INCORRECT_TYPE' in checks else 'INCORRECT_VALUE' if any(c not in OK for c in checks) else 'CORRECT'
    if isinstance(expected, list):
        if len(expected) != len(actual):
            return 'INCORRECT_VALUE'
        checks = [compare_value(e,a) for e,a in zip(expected,actual)]
        return 'INCORRECT_TYPE' if 'INCORRECT_TYPE' in checks else 'INCORRECT_VALUE' if any(c not in OK for c in checks) else 'CORRECT'
    return 'CORRECT' if expected == actual else 'INCORRECT_VALUE'


def limit_key(key, expected):
    if key == 'acl.rule' and expected.get('source') == 'any':
        return 'acl.rule.bare'
    if key == 'aaa.user_service' and len(expected['services']) > 1:
        return 'aaa.user_service.multi'
    return key


def oracle_read(root, case):
    source = root / case['config']
    oracle = root / case['oracle']
    for path, kind in ((source,'sha256'),(oracle,'oracle_sha256')):
        if hashlib.sha256(path.read_bytes()).hexdigest() != case[kind]:
            raise ValueError('H27_CORPUS_HASH_MISMATCH')
    return source, json.loads(oracle.read_text(encoding='utf-8'))['expected_facts']


def validate_common(doc, engine):
    if doc is None:
        return False
    from jsonschema import Draft202012Validator
    sys.path.insert(0, str(engine))
    from schemas.router_contract_v1 import RouterContractV1
    schema = json.loads((engine/'schemas/router_contract_v1.schema.json').read_text(encoding='utf-8'))
    RouterContractV1.model_validate(doc)
    Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER).validate(doc)
    return True


def check_public_credentials(source, *exports):
    # Extract only the deliberately synthetic operands following these fixture
    # directives. Never persist or display the literal operands.
    prefixes = ('local-user ', 'snmp-agent community ', 'snmp-agent usm-user ',
                'ntp-service authentication-keyid ', 'peer ')
    slots = (' cipher ', ' irreversible-cipher ', ' password ')
    tokens = set()
    for raw in source.read_text(encoding='utf-8').splitlines():
        line = raw.strip()
        if line.startswith(prefixes) and any(slot in line for slot in slots):
            token = line.rsplit(None,1)[-1].strip('"\'')
            if len(token) > 8:
                tokens.add(token)
    if any(token in channel for token in tokens for channel in exports):
        raise ValueError('H27_CREDENTIAL_EXPORT_DETECTED')
    return len(tokens)


def metric(rows, key):
    values = [row[key] for row in rows if row.get(key) is not None]
    return {'numerator':sum(status in OK for status in values),
            'denominator':sum(status not in EXCLUDED for status in values),
            'exclusions':sum(status in EXCLUDED for status in values),
            'statuses':dict(sorted(Counter(values).items()))}


def expected_reference(row, oracle):
    """Explicit relationships from oracle identifiers, never from parsed facts."""
    key, val = row['semantic_key'], row['expected_value']
    target = {
        'interface.vpn':('vpn.name', val), 'bgp.vpn_instance':('vpn.name', val),
        'interface.aggregate':('interface.name',val), 'ssh.source_interface':('interface.name',val),
        'ssh.acl':('acl.number',val), 'vty.acl':('acl.number',val.get('id') if isinstance(val,dict) else None),
        'bgp.peer_source':('interface.name',val.get('interface') if isinstance(val,dict) else None),
    }.get(key)
    if key == 'ntp.server' and isinstance(val,dict):
        return [other['line'] for other in oracle if other['semantic_key']=='ntp.key'
                and other['expected_value']['id']==val['key_id']]
    if key == 'interface.trunk_vlans':
        identifiers = {other['expected_value']:other['line'] for other in oracle if other['semantic_key']=='vlan.id'}
        return [identifiers[vlan] for vlan in val if vlan in identifiers] if all(vlan in identifiers for vlan in val) else []
    if target is None:
        return None
    return [other['line'] for other in oracle if (other['semantic_key'],other['expected_value'])==target]


def common_value(common, row, oracle_by_line):
    key, wanted = row['semantic_key'],row['expected_value']
    system = common.get('system',{})
    ssh = system.get('management',{}).get('ssh',{})
    ssh_keys = {'ssh.ciphers':'server_encryption_algorithms','ssh.hmac':'server_mac_algorithms',
                'ssh.kex':'server_kex_algorithms','ssh.publickey':'server_publickey_algorithms'}
    if key in ssh_keys:
        return ssh.get(ssh_keys[key]),wanted
    if key == 'system.hostname':
        return system.get('identity',{}).get('hostname'),wanted
    if key == 'telnet.ipv4.enabled':
        return system.get('management',{}).get('telnet',{}).get('enabled'),wanted
    if key == 'ntp.authentication':
        return system.get('ntp',{}).get('authentication_enabled'),wanted
    if key == 'ntp.server':
        target = wanted if isinstance(wanted,dict) else {'address':wanted}
        observed = next((s for s in system.get('ntp',{}).get('servers',[]) if s['address']==target['address']),None)
        return observed,target
    if key == 'route.static':
        target = {'destination':wanted['prefix'],'next_hop':wanted['next_hop']}
        return next((route for route in common.get('routing',{}).get('static_routes',[]) if route['destination']==target['destination']),None),target
    if key == 'vpn.name':
        return next((vrf['name'] for vrf in (common.get('network_instances') or []) if vrf['name']==wanted),None),wanted
    fields = {'interface.description':'description','interface.admin_enabled':'admin_enabled',
              'interface.switchport_mode':'switchport_mode','interface.vpn':'vrf','interface.aggregate':'lag'}
    if key not in fields and key not in ('interface.name','interface.ipv4','interface.ipv6','interface.ipv6_enabled'):
        return None
    name = wanted if key=='interface.name' else oracle_by_line[row['parent_lines'][0]]['expected_value']
    interface = next((i for i in common.get('interfaces') or [] if i['name']==name),{})
    if key == 'interface.name':
        return interface.get('name'),wanted
    if key == 'interface.ipv6_enabled':
        return interface.get('ipv6',{}).get('enabled'),wanted
    if key in ('interface.ipv4','interface.ipv6'):
        family = key.rsplit('.',1)[1]
        return next((a for a in interface.get(family,{}).get('addresses',[]) if a['address']==wanted['address']),None),wanted
    return interface.get(fields[key]),wanted


def classify(doc, oracle):
    statements = {s['line']:s for s in doc['parsed']['statements']}
    by_line = {f['line']:f for f in oracle}
    known_lines = set(by_line)
    facts_at = defaultdict(list)
    for fact in doc['facts']:
        for number in (fact['lines'][:1] if fact['key'].endswith('_reference') else fact['lines']):
            facts_at[number].append(fact)
    rows, reverse = [], []
    for row in oracle:
        line,key,expected = row['line'],row['semantic_key'],row['expected_value']
        if key not in SUPPORTED:
            raise ValueError('Adaptateur H27 manquant pour '+key)
        stmt = statements.get(line, {})
        signature = stmt.get('command')
        facts = facts_at[line]
        limit = LIMITS.get(limit_key(key,expected))
        found = stmt.get('status')=='recognized' and signature in signatures(key)
        out = {'line':line,'key':key,'origin':row['origin'],'source':row['source'],
               'observed_signature':signature, 'observed_status':stmt.get('status')}
        context = 'CORRECT' if stmt.get('parents') == row['parent_lines'] else 'INCORRECT_CONTEXT'
        out['context'] = context if found else 'MISSING'
        out['recognition'] = 'CORRECT' if found else 'UNSUPPORTED'
        out['parameters'] = compare_value(expected,adapt(key,signature,stmt['args'])) if found else 'MISSING'
        # A rejected line still has an observable physical ordinal. Native provenance is separate.
        out['physical_line'] = 'CORRECT' if line in statements else 'INCORRECT_PROVENANCE'
        normalized = [f for f in facts if f['key'] == NORMAL_KEYS.get(signature,signature)] if found else []
        out['native'] = 'MISSING'
        out['native_provenance'] = 'MISSING'
        if normalized:
            f = normalized[0]
            out['native_provenance'] = 'CORRECT' if line in f['lines'] and f['scope']==row['parent_lines'] else 'INCORRECT_PROVENANCE'
            if f['state'] == 'conflict':
                out['native'] = 'INCORRECT_STATE'
            else:
                status = compare_value(expected, adapt(key,signature,f['value']))
                if status in OK and f['state'] == 'unresolved':
                    status = 'UNRESOLVED_EXPECTED' if key=='aaa.password_present' else 'UNRESOLVED_UNEXPECTED'
                out['native'] = status if out['native_provenance'] in OK else out['native_provenance']
            out['native_state'] = f['state']
        if limit:
            out['adjudication'] = limit
            for stage in ('recognition','context','parameters','native','native_provenance'):
                out['original_'+stage] = out[stage]
                out[stage]='NOT_VERIFIABLE'
        refs = expected_reference(row,oracle)
        if refs is not None:
            links = [f for f in facts if f['key'].endswith('_reference') and f['lines'][0] == line]
            declared = [f for f in links if f['state']=='declared']
            multi = key == 'interface.trunk_vlans'
            if not refs or (not multi and len(refs) != 1):
                out['reference'] = 'INCORRECT_STATE' if declared else 'UNRESOLVED_EXPECTED'
            elif not declared:
                out['reference'] = 'UNRESOLVED_UNEXPECTED'
            else:
                witness = declared[0]
                target = {'target_lines':refs} if multi else {'target_line':refs[0]}
                out['reference'] = ('CORRECT' if witness['value']==target and all(n in witness['lines'] for n in refs)
                                    and witness['scope']==row['parent_lines'] else 'INCORRECT_PROVENANCE')
        projected = common_value(doc['common'] or {},row,by_line)
        if projected is not None and not limit:
            observed,target = projected
            if key=='interface.vpn' and refs==[]:
                out['projection'] = 'UNRESOLVED_EXPECTED' if observed is None else 'INCORRECT_STATE'
            else:
                out['projection'] = 'MISSING' if observed is None else compare_value(target,observed)
                if out['projection']=='MISSING' and key.startswith('interface.'):
                    ancestors = row['parent_lines']
                    opaque = [s['line'] for s in statements.values() if ancestors and ancestors[0] in s['parents']
                              and (s['status'] in ('unknown','invalid','protected') or s['marker'])]
                    if opaque:
                        out['projection_opaque_lines'] = opaque
        rows.append(out)
    by_result = {r['line']:r for r in rows}
    for f in doc['facts']:
        line = f['lines'][0]
        row = by_result.get(line)
        original = by_line.get(line)
        if line not in known_lines:
            status = 'INCORRECT_PROVENANCE'
        elif f['scope'] != original['parent_lines'] or any(n not in known_lines for n in f['lines']):
            status = 'INCORRECT_PROVENANCE'
        elif f['key'].endswith('_reference'):
            status = row.get('reference')
            if status is None:
                # Explicitly explain the extra links outside the scored list.
                status = 'UNRESOLVED_EXPECTED' if f['state']=='unresolved' else 'NOT_VERIFIABLE'
        elif f['key'] == NORMAL_KEYS.get(row['observed_signature'],row['observed_signature']):
            status = row['native']
        else:
            status = 'INCORRECT_VALUE'
        reverse.append({'line':line,'key':f['key'],'status':status,'state':f['state']})
    if doc['effective_facts'] or doc['parsed']['declared_complete']:
        raise ValueError('H27_FALSE_COMPLETENESS')
    return rows, reverse


def reverse_projection(common, oracle, case):
    """Check projected collection members against independent declarations."""
    index = defaultdict(list)
    for row in oracle:
        index[row['semantic_key']].append(row)
    suspects = []
    if common['device'] != {'vendor':'huawei','platform':case['platform'],'software_version':case['release']}:
        suspects.append('device')
    names = {r['expected_value']:r['line'] for r in index['interface.name']}
    for interface in common['interfaces'] or []:
        name = interface['name']
        if name not in names:
            suspects.append('interfaces.name')
            continue
        for field, expected_key in {'description':'interface.description','admin_enabled':'interface.admin_enabled',
                                    'vrf':'interface.vpn','lag':'interface.aggregate',
                                    'switchport_mode':'interface.switchport_mode'}.items():
            if field in interface and not any(r['expected_value']==interface[field] and r['parent_lines']==[names[name]]
                                             for r in index[expected_key]):
                suspects.append('interfaces.'+field)
        for family in ('ipv4','ipv6'):
            for address in interface.get(family,{}).get('addresses',[]):
                if not any(r['expected_value']==address and r['parent_lines']==[names[name]] for r in index['interface.'+family]):
                    suspects.append('interfaces.'+family+'.addresses')
    expected_vrfs = {r['expected_value'] for r in index['vpn.name']}
    for network in common['network_instances'] or []:
        if network['name'] not in expected_vrfs or network['kind'] != 'L3VRF':
            suspects.append('network_instances')
    for route in common.get('routing',{}).get('static_routes',[]):
        if not any(r['expected_value']=={'prefix':route['destination'],'next_hop':route['next_hop']} for r in index['route.static']):
            suspects.append('routing.static_routes')
    for server in common['system'].get('ntp',{}).get('servers',[]):
        if not any((r['expected_value'] if isinstance(r['expected_value'],dict) else
                    {'address':r['expected_value']}) == server for r in index['ntp.server']):
            suspects.append('system.ntp.servers')
    return suspects


_STAGES = ('recognition','parameters','context','physical_line','native','native_provenance','projection','reference')


def metrics(rows):
    return {key:metric(rows,key) for key in _STAGES}


def run(corpus, engine, output, raw):
    definition = json.loads((corpus/'manifest.json').read_text(encoding='utf-8'))
    cases, all_rows, all_reverse = [], [], []
    for case in definition['cases']:
        source, oracle = oracle_read(corpus,case)
        dest = raw / case['id']
        dest.mkdir(parents=True, exist_ok=True)
        process = subprocess.run([sys.executable,str(engine/'cli.py'),str(source),'--output',str(dest),
                                  '--os-family','huawei_vrp8','--platform',case['platform'],'--release',case['release'],
                                  '--export-kind','include-default'],capture_output=True,check=True)
        serialized = (dest/'normalized.json').read_text(encoding='utf-8')
        doc = json.loads(serialized)
        secret_checks = check_public_credentials(source, serialized,
                                                  process.stdout.decode(errors='replace'), process.stderr.decode(errors='replace'))
        if not validate_common(doc['common'],engine):
            raise ValueError('H27_PROJECTION_NOT_VALIDATED')
        rows, reverse = classify(doc,oracle)
        projection_surplus = reverse_projection(doc['common'],oracle,case)
        all_rows.extend(rows)
        all_reverse.extend(reverse)
        (dest/'declarations.json').write_text(json.dumps(doc['parsed'],indent=2)+'\n',encoding='utf-8')
        cases.append({'case':case['id'],'original_assertions':len(oracle),'metrics':metrics(rows),
                      'normalized_facts':len(doc['facts']),'diagnostics':doc['issues'],
                      'assertions':rows,'reverse':reverse,'projection_validated':True,
                      'projection_surplus':projection_surplus,'synthetic_credential_checks':secret_checks})
    domains = defaultdict(list)
    for row in all_rows:
        domains[row['key'].split('.')[0]].append(row)
    false_positives = [f for f in all_reverse if f['status'].startswith('INCORRECT') and f['state']=='declared']
    inventory = json.loads((engine/'../resources/huawei/documentation/COMMAND_CATALOG.json').read_text(encoding='utf-8'))
    report = {'cases':cases,'overall':metrics(all_rows),'domains':{k:metrics(v) for k,v in sorted(domains.items())},
              'false_positive_count':len(false_positives)+sum(len(case['projection_surplus']) for case in cases),
              'false_negative_count':sum(r['recognition']=='UNSUPPORTED' for r in all_rows),
              'unsupported_semantic_keys':sorted({r['key'] for r in all_rows if r['recognition']=='UNSUPPORTED'}),
              'candidate_signatures':sum(r['candidate_only'] for r in inventory),
              'signatures':len(inventory),'variants':sum(r['variants'] for r in inventory)}
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    print(json.dumps(report['overall'],ensure_ascii=False))


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--corpus',type=Path,default=ROOT)
    cli.add_argument('--engine',type=Path,required=True)
    cli.add_argument('--output',type=Path,required=True)
    cli.add_argument('--raw',type=Path,required=True)
    args = cli.parse_args()
    run(args.corpus.resolve(),args.engine.resolve(),args.output,args.raw.resolve())
