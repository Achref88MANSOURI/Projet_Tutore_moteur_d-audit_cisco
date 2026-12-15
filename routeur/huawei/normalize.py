"""Conservative normalization of declarations; no default injection or audit."""
from collections import defaultdict, Counter
from itertools import islice
from .models import Fact, HuaweiConfiguration, Parsed
from .catalog import BY_ID
from .projection import project

BLOCKS={'interface','aaa','vty','acl','vpn_instance','vpn_family','bgp','bgp_vpn','vlan','console','aux','ospf','ospf_area','mpls','mpls_ldp','auth_scheme','authz_scheme','acct_scheme','aaa_domain','radius_group','tacacs_template','command_group','isis','bgp_family','route_policy','dhcp_pool','backup_service','backup_profile','traffic_policy','traffic_behavior','nat_instance','nat_address_group'}
SCALARS={'hostname','authentication','protocol','vty_acl','vpn_binding','ssh_rsa_min','ssh_dh_min','ssh_legacy','ssh_source_all','ssh_source_all_v6','telnet_disable','snmp_source_all','lldp','icmp_timestamp','stelnet','snetconf','shutdown_undo','ntp_auth','ntp_server_enabled','snmp','info_center','vty_timeout','vty_max','console_timeout','vty_screen_length','vty_history_size','ssh_cipher','ssh_hmac','ssh_kex','ssh_publickey','ssh_acl','sftp_enable','ssh_source_all_positive','ipv6_enable','portswitch','portswitch_undo','switchport_mode','access_vlan','dhcp_server','session_log','shutdown'}
BOOLEAN={'ssh_legacy':False,'ssh_source_all':False,'ssh_source_all_v6':False,'telnet_disable':False,'snmp_source_all':False,'lldp':True,'icmp_timestamp':False,'stelnet':True,'snetconf':True,'shutdown_undo':True,'ntp_auth':True,'ntp_server_enabled':True,'snmp':True,'info_center':True,'sftp_enable':True,'ssh_source_all_positive':True,'ipv6_enable':True,'portswitch':True,'portswitch_undo':False,'dhcp_server':True,'session_log':True,'shutdown':False}

REFERENCES={'vpn_binding':('vpn_instance','name'),'vty_acl':('acl','id'),'ssh_acl':('acl','id'),'bgp_vpn':('vpn_instance','name'),'ntp_trusted':('ntp_key','id'),'ntp_server':('ntp_key','id'),'domain_auth':('auth_scheme','name'),'domain_authz':('authz_scheme','name'),'domain_acct':('acct_scheme','name'),'domain_radius':('radius_group','name'),'domain_tacacs':('tacacs_template','name'),'eth_trunk':('interface','id'),'backup_id':('backup_service','name'),'backup_profile_ref':('backup_profile','name'),'access_vlan':('vlan','id'),'trunk_vlan_single':('vlan','id'),'isis_enable':('isis','id')}
# A resolved value refers to the configuration, never service reachability or runtime state.
EFFECTIVE_DIRECT={'hostname','ipv4','ipv6','static_route','ssh_cipher','ssh_hmac','ssh_kex','ssh_publickey','ssh_rsa_min','ssh_dh_min','vty_timeout','authentication','protocol','vpn_binding','ipv6_enable','portswitch','switchport_mode','access_vlan'}

BLOCKS.update({'snmp_v3_group', 'snmp_v3_user'})
SCALARS.update({'clock_timezone', 'interface_description', 'interface_mtu', 'interface_ipv6_mtu',
                'interface_trap_enable', 'interface_trap_disable'})
BOOLEAN.update({'interface_trap_enable': True, 'interface_trap_disable': False})
SCALAR_ALIASES = {
    'ssh_source_all_positive': 'ssh_source_all', 'shutdown':'shutdown_undo',
    'portswitch_undo':'portswitch', 'interface_trap_disable':'interface_trap_enable',
    'telnet_enable':'telnet_disable', 'ntp_server_disabled':'ntp_server_enabled',
}
SCALARS.update({'ipv4', 'telnet_enable', 'telnet_v6_disable', 'telnet_all_interfaces', 'telnet_port',
                'telnet_dscp', 'ftp_enable', 'ftp_all_interfaces', 'ftp_max_sessions', 'ftp_timeout',
                'ntp_server_disabled', 'ssh_source_interface', 'vty_threshold', 'console_privilege',
                'console_screen_length', 'console_history_size', 'vty_privilege', 'mpls_lsr_id',
                'bgp_sync_disable', 'snmp_versions'})
BOOLEAN.update({'telnet_enable': True, 'telnet_v6_disable': False, 'telnet_all_interfaces': True,
                'ftp_enable': True, 'ftp_all_interfaces': True, 'ntp_server_disabled': False,
                'interface_mpls': True, 'interface_ldp': True, 'multicast_enable': True,
                'bgp_sync_disable': False})
REFERENCES.update({'snmp_v3_user_group': ('snmp_v3_group', 'group'),
                   'snmp_v3_user_acl': ('acl', 'id'),
                   'ntp_source_interface': ('interface', 'name'),
                   'snmp_source_interface': ('interface', 'name'),
                   'ssh_source_interface': ('interface', 'name'),
                   'bgp_peer_source': ('interface', 'name')})

AUDIT_REFERENCES = {
    'v1_mbgp_import': ('acl', 'id'), 'v1_mbgp_export': ('acl', 'id'),
    'v1_pim_neighbor': ('acl', 'id'), 'v1_pim_join': ('acl', 'id'),
    'v1_pim_register': ('acl', 'id'), 'v1_msdp_import': ('acl', 'id'),
    'v1_msdp_export': ('acl', 'id'), 'v1_igmp_policy': ('acl', 'id'),
    'v1_mld_policy': ('v1_acl6', 'id'), 'v1_ospf_export': ('acl', 'id'),
    'v1_bgp_export': ('acl', 'id'), 'v1_cpu_white': ('acl', 'id'),
    'v1_cpu_black': ('acl', 'id'), 'v1_cpu_flow': ('acl', 'id'),
    'v1_ntp_peer_acl': ('acl', 'id'), 'v1_ntp_aux_acl': ('acl', 'id'),
    'v1_traffic_in': ('traffic_policy', 'name'), 'v1_traffic_class_acl': ('acl', 'id'),
    'v1_loghost_source': ('interface', 'name'), 'v1_loghost_tls': ('v1_ssl_policy', 'name'),
    'v1_loghost_options': ('v1_ssl_policy', 'ssl_policy'),
}

PER_OBJECT_KEY = {
    'vrrp_priority': 'id', 'vrrp_preempt': 'id', 'dhcp_range': 'id', 'backup_id': 'id',
    'snmp_v3_user_group': 'name', 'snmp_v3_user_acl': 'name',
    'snmp_v3_auth_cipher': 'name', 'snmp_v3_privacy_cipher': 'name',
    'ssh_user_auth': 'name', 'ssh_user_service': 'name', 'user_ftp_directory': 'name',
    'user_level': 'name', 'user_service': 'name', 'bgp_peer': 'address',
    'bgp_peer_vpn': 'address', 'bgp_peer_source': 'address',
}


def interface_identity(name):
    return name.replace(' ', '').casefold()


def index_vlan_batches(facts, statements, index):
    """Sweep the bounded VLAN domain, retaining two witnesses for ambiguity."""
    starts, ends = defaultdict(list), defaultdict(list)
    for fact in facts:
        if fact.key == 'v1_vlan_batch':
            line = fact.lines[0]
            for first, last in fact.value['ranges']:
                starts[first].append(line)
                ends[last + 1].append(line)
    if not starts:
        return
    active = {}
    for number in range(min(starts), max(ends)):
        for line in ends.get(number, ()):
            active.pop(line)
        for line in starts.get(number, ()):
            active[line] = statements[line]
        if active:
            detailed = index[('vlan', number)]
            if not detailed or len(active) > 1:
                detailed.extend(islice(active.values(), 2))


def normalize_huawei(parsed: Parsed, *, validate_common=True, audit_v1=False, v2=False):
    if not isinstance(parsed,Parsed): raise TypeError('EXPECTED_PARSED')
    issues=list(parsed.issues); facts=[]; scalars=defaultdict(list); refs=[]; scopes=defaultdict(list)
    by_line={s.line:s for s in parsed.statements}
    rules = BY_ID
    references = REFERENCES
    qualified_candidates = set()
    if audit_v1:
        from .v1_syntax import audit_template
        rules = {**rules, **audit_template(v2)[0]}
        references = {**references, **AUDIT_REFERENCES}
        qualified_candidates = {'traffic_policy', 'traffic_behavior', 'traffic_classifier_binding'}

    if v2:
        qualified_candidates.update({
            'acl_bare', 'info_center', 'ospf_router_id', 'bgp_router_id', 'stelnet_undo',
            'route_policy', 'policy_prefix', 'policy_cost', 'policy_local_pref', 'bgp_peer_policy',
            'vpn_import_ospf', 'bgp_peer_vpn', 'domain_auth', 'domain_authz', 'domain_acct',
            'ntp_trust', 'traffic_share_undo', 'traffic_statistics',
        })
        references.update({
            'v1_ntp_named': ('acl','name'), 'v1_ntp6_access': ('v1_acl6','id'),
            'v1_bgp_import': ('acl','id'),
            'v1_ntp_vpn': ('ntp_key', 'id'), 'v1_ntp_peer': ('ntp_key', 'id'),
            'v1_snmp_group_acl': ('acl', 'id'), 'v1_policy_acl': ('acl', 'id'),
            'v1_log6': ('v1_ssl_policy', 'ssl_policy'), 'v1_log_dns': ('v1_ssl_policy', 'ssl_policy'),
            'v1_ssh6_source': ('interface', 'name'), 'v1_ssh6_acl': ('v1_acl6', 'id'),
        })

    def qualified(command):
        return command in rules and (not rules[command].candidate_only or command in qualified_candidates)

    for s in parsed.statements:
        if s.status!='recognized': continue
        scope=s.parents
        # Qualification is documentation scope only, not device authentication.
        rule=rules.get(s.command)
        if not rule: continue
        source_allows_declarations = audit_v1 or (parsed.platform_qualified and parsed.export_kind == 'include-default')
        state='declared' if source_allows_declarations and qualified(s.command) and not s.marker and all(p in by_line and by_line[p].status=='recognized' and not by_line[p].marker and qualified(by_line[p].command) for p in scope) else 'unresolved'
        origin='marker_unqualified' if s.marker or any(by_line[p].marker for p in scope if p in by_line) else 'unmarked'
        if not audit_v1 and parsed.platform_qualified and parsed.export_kind in ('all', 'inactive') and (s.marker=='*' or any(by_line[p].marker=='*' for p in scope if p in by_line)):
            state='offline'; origin='offline_marker'
        value=BOOLEAN.get(s.command,s.args)
        if s.command in ('v1_stp_off', 'v1_stp_global_on'):
            value = s.command == 'v1_stp_global_on'
        if s.command in ('hostname','vpn_binding'): value=s.args['name']
        if s.command=='interface_description': value=s.args['text']
        if s.command in ('interface_mtu','interface_ipv6_mtu'): value=s.args['mtu']
        if s.command in ('ssh_rsa_min','ssh_dh_min'): value=s.args['bits']
        if s.command in ('authentication','protocol'): value=next(iter(s.args.values()))
        key = {'v1_acl_named': 'acl', 'v1_acl6_named': 'v1_acl6', 'v1_snmp_group_acl': 'snmp_v3_group',
               'v1_acl_terminal': 'acl_bare', 'v1_ssh_auth': 'ssh_user_auth'}.get(s.command, s.command)
        f=Fact(scope=scope,key=key,value=value,lines=(s.line,),state=state,origin=origin)
        if v2 and scope and by_line[scope[0]].command == 'command_group':
            facts.append(f.model_copy(update={'key':'group_member',
                                              'value':{'key':key,'value':value}}))
            continue
        if s.command in SCALARS:
            if s.command in SCALAR_ALIASES: f=f.model_copy(update={'key': SCALAR_ALIASES[s.command]})
            scalars[(scope,f.key)].append(f)
        else: facts.append(f)
        if key in BLOCKS or (audit_v1 and key in ('v1_acl6', 'v1_traffic_shared', 'v1_ssl_policy')):
            scopes[key].append(s)
        if s.command in references and references[s.command][1] in s.args:
            refs.append(s)
    for (_,key),group in scalars.items():
        first=group[0]
        if any(f.value!=first.value for f in group):
            facts.append(first.model_copy(update={'value':None,'state':'conflict','lines':tuple(f.lines[0] for f in group)}));issues.append(f'CONFLICT:{first.lines[0]}')
        else:
            state='declared' if all(f.state=='declared' for f in group) else 'offline' if all(f.state=='offline' for f in group) else 'unresolved'
            facts.append(first.model_copy(update={'state':state,'lines':tuple(f.lines[0] for f in group)}))
    # Repeated numbered ACL rules are ambiguous, even when their forms differ.
    acl_ids=defaultdict(list)
    for j,f in enumerate(facts):
        if f.key in ('acl_rule','acl_any','acl_bare','v1_acl6_rule','v1_acl_advanced_source','v1_acl_advanced_pair',
                     'v1_acl_advanced_any') and f.value.get('id') is not None:
            acl_ids[(f.scope,f.value['id'])].append(j)
    for group in acl_ids.values():
        if len(group)>1:
            issues.append(f'ACL_DUPLICATE_RULE:{facts[group[0]].lines[0]}')
            for j in group: facts[j]=facts[j].model_copy(update={'state':'conflict'})
    keyed=defaultdict(list)
    for j,f in enumerate(facts):
        if f.key in PER_OBJECT_KEY and isinstance(f.value,dict):
            keyed[(f.scope,f.key,f.value[PER_OBJECT_KEY[f.key]])].append(j)
    for group in keyed.values():
        if len(group)>1 and any(facts[j].value!=facts[group[0]].value for j in group):
            issues.append(f'KEYED_CONFLICT:{facts[group[0]].lines[0]}')
            for j in group: facts[j]=facts[j].model_copy(update={'state':'conflict'})
    ntp_servers = defaultdict(list)
    for j, fact in enumerate(facts):
        if fact.key in ('ntp_server', 'ntp_server_plain', 'v1_ntp_vpn', 'v1_ntp_peer'):
            ntp_servers[(fact.value.get('vpn_instance'), fact.value['address'], fact.key == 'v1_ntp_peer')].append(j)
    for group in ntp_servers.values():
        if len({facts[j].value.get('id') for j in group}) > 1:
            issues.append(f'NTP_ASSOCIATION_CONFLICT:{facts[group[0]].lines[0]}')
            for j in group:
                facts[j] = facts[j].model_copy(update={'state': 'conflict'})
    # Resolve identity existence only, not effective activation or policy.
    index=defaultdict(list)
    for kind,field in [('vpn_instance','name'),('acl','id'),('interface','name'),('auth_scheme','name'),('authz_scheme','name'),('acct_scheme','name'),('radius_group','name'),('tacacs_template','name'),('backup_service','name'),('backup_profile','name'),('vlan','id'),('isis','id'),('command_group','name'),('snmp_v3_group','name'),('snmp_v3_user','name')]:
        for s in scopes[kind]:
            identity = interface_identity(s.args[field]) if kind == 'interface' else s.args[field]
            index[(kind,identity)].append(s)
    for s in parsed.statements:
        if s.status == 'recognized' and (s.command == 'ntp_key' or (audit_v1 and s.command == 'v1_ntp_key_extra')):
            index[('ntp_key', s.args['id'])].append(s)
    if audit_v1:
        for target, keys, field in (('v1_acl6', ('v1_acl6',), 'id'),
                                    ('v1_ssl_policy', ('v1_ssl_policy',), 'name'),
                                    ('traffic_policy', ('traffic_policy', 'v1_traffic_shared'), 'name')):
            for key in keys:
                for statement in scopes[key]:
                    index[(target, statement.args[field])].append(statement)
        index_vlan_batches(facts, by_line, index)
    if v2:
        for family,key in [('acl','acl'),('v1_acl6','v1_acl6')]:
            for definition in scopes[key]:
                if 'name' in definition.args:
                    index[(family,definition.args['name'])].append(definition)
    duplicate_scopes=set()
    for group in index.values():
        if len(group)>1:
            issues.append(f'DUPLICATE_OBJECT:{group[0].line}')
            duplicate_scopes.update(s.line for s in group)
    if duplicate_scopes:
        facts=[f.model_copy(update={'state':'conflict'}) if f.state=='declared' and (f.lines[0] in duplicate_scopes or any(p in duplicate_scopes for p in f.scope)) else f for f in facts]
    declared_lines={line for f in facts if f.state=='declared' for line in f.lines}
    peers = defaultdict(list)
    for statement in parsed.statements:
        if statement.status == 'recognized' and statement.command == 'bgp_peer':
            peers[(statement.parents, statement.args['address'])].append(statement)
    for s in refs:
        kind,field=references[s.command]
        target='Eth-Trunk'+str(s.args[field]) if s.command=='eth_trunk' else s.args[field]
        if kind == 'interface': target = interface_identity(target)
        matches=index.get((kind,target),[])
        users = index.get(('snmp_v3_user',s.args['name']), []) if s.command.startswith('snmp_v3_user_') else []
        source_ok = not s.command.startswith('snmp_v3_user_') or (len(users)==1 and users[0].line in declared_lines)
        if s.command == 'bgp_peer_source':
            users = peers[(s.parents, s.args['address'])]
            source_ok = len(users)==1 and users[0].line in declared_lines
        resolved=source_ok and len(matches)==1 and s.line in declared_lines and matches[0].line in declared_lines
        if not resolved: issues.append(f'UNRESOLVED_REFERENCE:{s.line}')
        facts.append(Fact(scope=s.parents,key=s.command+'_reference',value={'target_line':matches[0].line} if resolved else None,lines=(s.line,)+tuple(t.line for t in matches+users),state='declared' if resolved else 'unresolved',origin='marker_unqualified' if s.marker else 'unmarked'))
    if v2:
        for s in parsed.statements:
            if s.status!='recognized' or s.command not in ('v1_ntp_dual','v1_ntp6_access'):
                continue
            if s.command=='v1_ntp6_access' and 'id' in s.args:
                continue
            fields = [('v1_acl6','name')] if s.command=='v1_ntp6_access' else [
                ('acl','id' if 'id' in s.args else 'name'),('v1_acl6','id6' if 'id6' in s.args else 'name6')]
            for family,field in fields:
                targets = index.get((family,s.args[field]),[])
                ok = len(targets)==1 and targets[0].line in declared_lines and s.line in declared_lines
                if not ok:
                    issues.append(f'UNRESOLVED_REFERENCE:{s.line}')
                facts.append(Fact(scope=s.parents,key=s.command+'_'+family+'_reference',
                    value={'target_line':targets[0].line} if ok else None,
                    lines=(s.line,*(t.line for t in targets)),state='declared' if ok else 'unresolved',
                    origin='marker_unqualified' if s.marker else 'unmarked'))
    for statement in parsed.statements:
        if statement.status != 'recognized' or statement.command != 'trunk_vlan_list':
            continue
        targets = [index.get(('vlan', number), []) for number in statement.args['vlans']]
        target_lines = [target.line for group in targets for target in group]
        resolved = (statement.line in declared_lines and all(len(group) == 1 for group in targets)
                    and all(line in declared_lines for line in target_lines))
        if not resolved:
            issues.append(f'UNRESOLVED_REFERENCE:{statement.line}')
        facts.append(Fact(scope=statement.parents, key='trunk_vlan_list_reference',
                          value={'target_lines':target_lines} if resolved else None,
                          lines=(statement.line, *target_lines), state='declared' if resolved else 'unresolved',
                          origin='marker_unqualified' if statement.marker else 'unmarked'))
    policy_nodes = defaultdict(list)
    for statement in scopes['route_policy']:
        policy_nodes[statement.args['name']].append(statement.line)
    for statement in parsed.statements:
        if statement.status == 'recognized' and statement.command in ('bgp_peer_policy', 'vpn_import_ospf'):
            related = policy_nodes[statement.args['name']]
            nodes = [by_line[line] for line in related]
            resolved = (v2 and bool(nodes) and statement.line in declared_lines
                        and all(node.line in declared_lines for node in nodes)
                        and len({node.args['id'] for node in nodes}) == len(nodes))
            if not resolved:
                issues.append(f'UNRESOLVED_REFERENCE:{statement.line}')
            facts.append(Fact(scope=statement.parents, key=statement.command+'_reference',
                              value={'target_lines': related} if resolved else None,
                              lines=(statement.line, *related), state='declared' if resolved else 'unresolved',
                              origin='marker_unqualified' if statement.marker else 'unmarked'))
    for s in parsed.statements:
        if s.command not in ('apply_group_root','apply_group_interface') or s.status!='recognized': continue
        if v2 and s.parents and by_line[s.parents[0]].command == 'command_group':
            continue
        for name in s.args['groups']:
            matches=index.get(('command_group',name),[])
            if len(matches)!=1: issues.append(f'GROUP_REFERENCE_UNRESOLVED:{s.line}')
            facts.append(Fact(scope=s.parents,key='group_reference',value={'target_line':matches[0].line} if len(matches)==1 else None,lines=(s.line,)+tuple(t.line for t in matches),state='declared' if v2 and len(matches)==1 and matches[0].line in declared_lines else 'unresolved',origin='marker_unqualified' if s.marker else 'unmarked'))
    # Detect VTY overlaps with a sweep, without expanding ranges.
    intervals=sorted((s.args['first'],s.args['last'],s.line) for s in scopes['vty']); max_end=-1
    for start,end,line in intervals:
        if start<=max_end: issues.append(f'VTY_OVERLAP:{line}')
        max_end=max(max_end,end)
    facts.sort(key=lambda f:(f.lines[0],f.key))
    common,status=project(parsed,facts,validate=validate_common, static_input=audit_v1)
    counts=Counter(s.status for s in parsed.statements)
    # Static input gives declarations, without promoting them to effective state.
    eligible=not audit_v1 and parsed.declared_complete and parsed.capture_echo_seen and parsed.platform_qualified and parsed.terminator_seen and not issues and all(s.status in ('recognized','structure','metadata') for s in parsed.statements) and all(f.state=='declared' for f in facts)
    effective=tuple(f.model_copy(update={'state':'effective'}) for f in facts if f.key in EFFECTIVE_DIRECT) if eligible else ()
    coverage={'nonempty_lines':len(parsed.statements),'line_status':dict(sorted(counts.items())), 'native_facts':len(facts),'declared_facts':sum(f.state=='declared' for f in facts),'unresolved_facts':sum(f.state=='unresolved' for f in facts),'conflicts':sum(f.state=='conflict' for f in facts),'effective_facts':len(effective),'offline_facts':sum(f.state=='offline' for f in facts),'unresolved_references':sum(x.startswith('UNRESOLVED_REFERENCE:') for x in issues),'recognized_signatures':len({s.command for s in parsed.statements if s.status=='recognized'})}
    return HuaweiConfiguration(parsed=parsed,facts=tuple(facts),issues=tuple(issues),coverage=coverage,common=common,projection_status=status,effective_facts=effective,effective_status='direct_configuration_only' if eligible else 'not_qualified',inheritance_status='unresolved' if any(x.startswith(('INHERITANCE_UNRESOLVED:','GROUP_BOUNDARY_UNVERIFIED:')) for x in issues) else 'not_observed')
