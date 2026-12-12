"""Conservative normalization of declarations; no default injection or audit."""
from collections import defaultdict, Counter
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
REFERENCES.update({'snmp_v3_user_group': ('snmp_v3_group', 'group'),
                   'snmp_v3_user_acl': ('acl', 'id'),
                   'ntp_source_interface': ('interface', 'name'),
                   'snmp_source_interface': ('interface', 'name')})

def normalize_huawei(parsed: Parsed, *, validate_common=True):
    if not isinstance(parsed,Parsed): raise TypeError('EXPECTED_PARSED')
    issues=list(parsed.issues); facts=[]; scalars=defaultdict(list); refs=[]; scopes=defaultdict(list)
    by_line={s.line:s for s in parsed.statements}
    for s in parsed.statements:
        if s.status!='recognized': continue
        scope=s.parents
        # Qualification is documentation scope only, not device authentication.
        rule=BY_ID.get(s.command)
        if not rule: continue
        state='declared' if parsed.platform_qualified and parsed.export_kind=='include-default' and not rule.candidate_only and not s.marker and all(p in by_line and by_line[p].status=='recognized' and not by_line[p].marker and not BY_ID[by_line[p].command].candidate_only for p in scope) else 'unresolved'
        origin='marker_unqualified' if s.marker or any(by_line[p].marker for p in scope if p in by_line) else 'unmarked'
        if parsed.platform_qualified and parsed.export_kind in ('all', 'inactive') and (s.marker=='*' or any(by_line[p].marker=='*' for p in scope if p in by_line)):
            state='offline'; origin='offline_marker'
        value=BOOLEAN.get(s.command,s.args)
        if s.command in ('hostname','vpn_binding'): value=s.args['name']
        if s.command=='interface_description': value=s.args['text']
        if s.command in ('interface_mtu','interface_ipv6_mtu'): value=s.args['mtu']
        if s.command in ('ssh_rsa_min','ssh_dh_min'): value=s.args['bits']
        if s.command in ('authentication','protocol'): value=next(iter(s.args.values()))
        f=Fact(scope=scope,key=s.command,value=value,lines=(s.line,),state=state,origin=origin)
        if s.command in SCALARS:
            if s.command=='ssh_source_all_positive': f=f.model_copy(update={'key':'ssh_source_all'})
            if s.command=='shutdown': f=f.model_copy(update={'key':'shutdown_undo'})
            if s.command=='portswitch_undo': f=f.model_copy(update={'key':'portswitch'})
            if s.command=='interface_trap_disable': f=f.model_copy(update={'key':'interface_trap_enable'})
            scalars[(scope,f.key)].append(f)
        else: facts.append(f)
        if s.command in BLOCKS: scopes[s.command].append(s)
        if s.command in REFERENCES: refs.append(s)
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
        if f.key in ('acl_rule','acl_any') and f.value.get('id') is not None:
            acl_ids[(f.scope,f.value['id'])].append(j)
    for group in acl_ids.values():
        if len(group)>1:
            issues.append(f'ACL_DUPLICATE_RULE:{facts[group[0]].lines[0]}')
            for j in group: facts[j]=facts[j].model_copy(update={'state':'conflict'})
    keyed=defaultdict(list)
    for j,f in enumerate(facts):
        if f.key in ('vrrp_priority','vrrp_preempt','dhcp_range','backup_id') and isinstance(f.value,dict):
            keyed[(f.scope,f.key,f.value['id'])].append(j)
    for group in keyed.values():
        if len(group)>1 and any(facts[j].value!=facts[group[0]].value for j in group):
            issues.append(f'KEYED_CONFLICT:{facts[group[0]].lines[0]}')
            for j in group: facts[j]=facts[j].model_copy(update={'state':'conflict'})
    ntp_servers = defaultdict(list)
    for j, fact in enumerate(facts):
        if fact.key in ('ntp_server', 'ntp_server_plain'):
            ntp_servers[fact.value['address']].append(j)
    for group in ntp_servers.values():
        if len({facts[j].value.get('id') for j in group}) > 1:
            issues.append(f'NTP_ASSOCIATION_CONFLICT:{facts[group[0]].lines[0]}')
            for j in group:
                facts[j] = facts[j].model_copy(update={'state': 'conflict'})
    # Resolve identity existence only, not effective activation or policy.
    index=defaultdict(list)
    for kind,field in [('vpn_instance','name'),('acl','id'),('interface','name'),('auth_scheme','name'),('authz_scheme','name'),('acct_scheme','name'),('radius_group','name'),('tacacs_template','name'),('backup_service','name'),('backup_profile','name'),('vlan','id'),('isis','id'),('command_group','name'),('snmp_v3_group','name'),('snmp_v3_user','name')]:
        for s in scopes[kind]: index[(kind,s.args[field])].append(s)
    for s in parsed.statements:
        if s.status=='recognized' and s.command=='ntp_key': index[('ntp_key',s.args['id'])].append(s)
    duplicate_scopes=set()
    for group in index.values():
        if len(group)>1:
            issues.append(f'DUPLICATE_OBJECT:{group[0].line}')
            duplicate_scopes.update(s.line for s in group)
    if duplicate_scopes:
        facts=[f.model_copy(update={'state':'conflict'}) if f.state=='declared' and (f.lines[0] in duplicate_scopes or any(p in duplicate_scopes for p in f.scope)) else f for f in facts]
    declared_lines={line for f in facts if f.state=='declared' for line in f.lines}
    for s in refs:
        kind,field=REFERENCES[s.command]
        target='Eth-Trunk'+str(s.args[field]) if s.command=='eth_trunk' else s.args[field]
        matches=index.get((kind,target),[])
        users = index.get(('snmp_v3_user',s.args['name']), []) if s.command.startswith('snmp_v3_user_') else []
        source_ok = not s.command.startswith('snmp_v3_user_') or (len(users)==1 and users[0].line in declared_lines)
        resolved=source_ok and len(matches)==1 and s.line in declared_lines and matches[0].line in declared_lines
        if not resolved: issues.append(f'UNRESOLVED_REFERENCE:{s.line}')
        facts.append(Fact(scope=s.parents,key=s.command+'_reference',value={'target_line':matches[0].line} if resolved else None,lines=(s.line,)+tuple(t.line for t in matches+users),state='declared' if resolved else 'unresolved',origin='marker_unqualified' if s.marker else 'unmarked'))
    policy_nodes = defaultdict(list)
    for statement in scopes['route_policy']:
        policy_nodes[statement.args['name']].append(statement.line)
    for statement in parsed.statements:
        if statement.status == 'recognized' and statement.command in ('bgp_peer_policy', 'vpn_import_ospf'):
            related = policy_nodes[statement.args['name']]
            issues.append(f'UNRESOLVED_REFERENCE:{statement.line}')
            facts.append(Fact(scope=statement.parents, key=statement.command+'_reference', value=None,
                              lines=(statement.line, *related), state='unresolved',
                              origin='marker_unqualified' if statement.marker else 'unmarked'))
    for s in parsed.statements:
        if s.command not in ('apply_group_root','apply_group_interface') or s.status!='recognized': continue
        for name in s.args['groups']:
            matches=index.get(('command_group',name),[])
            if len(matches)!=1: issues.append(f'GROUP_REFERENCE_UNRESOLVED:{s.line}')
            facts.append(Fact(scope=s.parents,key='group_reference',value={'target_line':matches[0].line} if len(matches)==1 else None,lines=(s.line,)+tuple(t.line for t in matches),state='unresolved',origin='marker_unqualified' if s.marker else 'unmarked'))
    # Detect VTY overlaps with a sweep, without expanding ranges.
    intervals=sorted((s.args['first'],s.args['last'],s.line) for s in scopes['vty']); max_end=-1
    for start,end,line in intervals:
        if start<=max_end: issues.append(f'VTY_OVERLAP:{line}')
        max_end=max(max_end,end)
    facts.sort(key=lambda f:(f.lines[0],f.key))
    common,status=project(parsed,facts,validate=validate_common)
    counts=Counter(s.status for s in parsed.statements)
    eligible=parsed.declared_complete and parsed.capture_echo_seen and parsed.platform_qualified and parsed.terminator_seen and not issues and all(s.status in ('recognized','structure','metadata') for s in parsed.statements) and all(f.state=='declared' for f in facts)
    effective=tuple(f.model_copy(update={'state':'effective'}) for f in facts if f.key in EFFECTIVE_DIRECT) if eligible else ()
    coverage={'nonempty_lines':len(parsed.statements),'line_status':dict(sorted(counts.items())), 'native_facts':len(facts),'declared_facts':sum(f.state=='declared' for f in facts),'unresolved_facts':sum(f.state=='unresolved' for f in facts),'conflicts':sum(f.state=='conflict' for f in facts),'effective_facts':len(effective),'offline_facts':sum(f.state=='offline' for f in facts),'unresolved_references':sum(x.startswith('UNRESOLVED_REFERENCE:') for x in issues),'recognized_signatures':len({s.command for s in parsed.statements if s.status=='recognized'})}
    return HuaweiConfiguration(parsed=parsed,facts=tuple(facts),issues=tuple(issues),coverage=coverage,common=common,projection_status=status,effective_facts=effective,effective_status='direct_configuration_only' if eligible else 'not_qualified',inheritance_status='unresolved' if any(x.startswith(('INHERITANCE_UNRESOLVED:','GROUP_BOUNDARY_UNVERIFIED:')) for x in issues) else 'not_observed')
