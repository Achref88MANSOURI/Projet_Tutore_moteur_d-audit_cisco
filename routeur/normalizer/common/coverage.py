"""Internal coverage of relevant inventory nodes, not another CLI interpreter.

Only family prefixes are classified. TTP and existing handlers remain the sole
producers of configuration facts. This never attests hardware, defaults or the
origin/completeness of a file; no source text leaves this module.
"""


from parser.logging_commands import possible_destination


IKEV2_DIAGNOSTIC_FIELDS = frozenset({
    'name', 'direction', 'credential_format', 'auth_method', 'keyring_kind', 'operands',
})
MAX_COVERAGE_ISSUES = 128


def summary(engine, *, terminal_inventory=False, pipeline=None, issues=None):
    counts={}
    effective = {}
    line_header_gaps = set()
    for line,node in engine.nodes.items():
        if node.kind!='command':continue
        tokens=node.text.lower().split()
        if not tokens:continue
        action=tokens[0] if tokens[0] in ('no','default') else None
        words=tokens[1:] if action else tokens
        families=[]
        if words[:1]==['username']:families=['local_users']
        elif words[:2]==['ip','domain-name'] or words[:3]==['ip','domain','name']:
            families=['domain_name']
        elif words[:2]==['logging','buffered']:families=['logging_buffered']
        elif words[:2]==['enable','secret']:families=['enable_secret']
        elif words[:2]==['enable','password']:families=['enable_password']
        elif words[:2]==['service','password-encryption']:families=['password_encryption']
        elif words[:3] in (['ip','ssh','time-out'],['ip','ssh','timeout']):families=['ssh_timeout']
        elif words[:3]==['ip','ssh','version']:families=['ssh_version']
        elif words[:3]==['ip','ssh','authentication-retries']:families=['ssh_authentication_retries']
        elif words[:4]==['ip','ssh','rsa','keypair-name']:families=['ssh_rsa_keypair_selection']
        elif words[:2]==['service','dhcp']:families=['dhcp_service']
        elif words[:3]==['ip','bootp','server']:families=['bootp_server']
        elif words[:3]==['ip','dhcp','bootp']:families=['dhcp_bootp']
        elif words[:2]==['ip','source-route']:families=['source_routing']
        elif words[:2]==['ip','identd']:families=['identd']
        elif words[:2]==['service','tcp-keepalives-in']:families=['tcp_keepalives_in']
        elif words[:2]==['service','tcp-keepalives-out']:families=['tcp_keepalives_out']
        elif words[:2]==['service','pad']:families=['classic_pad']
        elif words[:2]==['logging','console']:families=['logging_console']
        elif words[:2]==['logging','trap']:families=['logging_trap']
        elif words[:3]==['service','timestamps','debug']:families=['timestamps_debug']
        elif words[:2] in (['banner','exec'],['banner','login'],['banner','motd']):families=['banner_'+words[1]]
        elif words[:2]==['snmp-server','community'] or words[:3]==['snmp','mib','community-map']:
            families=['snmp_communities','snmp_community_access','snmp_community_acl']
        elif words[:2]==['snmp-server','group']:families=['snmp_groups']
        elif words[:2]==['snmp-server','user']:families=['snmp_users']
        elif words[:2]==['snmp-server','host']:
            families=['snmp_hosts']
            # A notification-host credential is not a community declaration.
            # Keep its coverage independent from the configured access inventory.
        elif words[:2]==['ntp','authenticate']:families=['ntp_authenticate']
        elif words[:2]==['ntp','authentication-key']:families=['ntp_authentication_keys']
        elif words[:2]==['ntp','trusted-key']:families=['ntp_trusted_keys']
        elif words[:2]==['ntp','server']:
            families=['ntp_servers'] + (['ntp_source'] if 'source' in words[2:] else [])
        elif words[:2]==['ntp','peer']:
            families=['ntp_servers'] + (['ntp_source'] if 'source' in words[2:] else [])
        elif words[:2]==['ntp','source']:families=['ntp_source']
        elif words[:3] in (['ip','radius','source-interface'],['ip','tacacs','source-interface']):
            families=['aaa_source_interface']
        elif 'source-interface' in words and ('tacacs' in words or 'radius' in words) and (
                engine.os_family != 'iosxe' or words[:2] != ['logging', 'source-interface']):
            families=['aaa_source_interface']
        elif words[:2]==['tacacs-server','key']:
            families=['tacacs_global_key']
        elif words[:3]==['ip','tftp','source-interface']:families=['tftp_source']
        elif words[:2] in (['tacacs-server','host'],['tacacs','server'],['radius-server','host'],['radius','server']):
            families=['aaa_servers']
        elif words[:3] in (['aaa','authentication','login'],['aaa','authentication','enable']):
            families=['aaa_'+words[2]]
        elif words[:3]==['aaa','group','server']:
            families=['aaa_members']
        elif words[:2]==['aaa','accounting'] and len(words)>2:
            families=['aaa_accounting_'+words[2]]
        elif words[:2]==['aaa','new-model']:families=['aaa_login','aaa_enable','aaa_enabled']
        elif words[:2]==['cdp','run']:families=['cdp_global']
        elif words[:2]==['logging','on'] or (words[:2]==['logging','enable'] and
                (engine.os_family != 'iosxe' or node.parent is None)):
            families=['logging_enabled']
        elif words[:2]==['logging','source-interface']:families=['logging_source']
        elif words[:3]==['snmp-server','enable','traps'] and (len(words)==3 or words[3]=='snmp'):
            families=['snmp_notifications']
        root=engine.nodes.get(node.root)
        header=(root.text.lower().split() if root else [])
        if header[:3] == ['aaa','group','server'] and words[:1] in (['server'], ['server-private']):
            families.append('aaa_members')
        if header[:3] == ['aaa','group','server'] and (words[:1] == ['vrf'] or words[:3] == ['ip','vrf','forwarding']):
            families.append('aaa_source_interface')
        if engine.os_family == 'iosxe' and header[:3] == ['aaa','group','server'] and (
                words[:1] == ['vrf'] or words[:3] in (['ip','vrf','forwarding'], ['ipv6','vrf','forwarding'])):
            families.append('xe17_aaa_vrf')
        if header[:1]==['line'] and len(header)>1:
            kind='con' if header[1]=='console' else header[1]
            if (terminal_inventory or engine.os_family == 'iosxe') and header[1][0].isdigit():
                kind='absolute'
            if kind in ('con','aux','tty','vty','absolute'):
                if line==node.root:families=[f'line_{kind}_{p}' for p in ('auth','transport','timeout','acl','exec')]
                elif words[:1]==['login']:families=[f'line_{kind}_auth']
                elif words[:2]==['transport','input']:families=[f'line_{kind}_transport']
                elif words[:1]==['exec-timeout']:families=[f'line_{kind}_timeout']
                elif words[:1]==['exec']:families=[f'line_{kind}_exec']
                elif words[:1]==['access-class'] or words[:2]==['ipv6','access-class']:families=[f'line_{kind}_acl']
            if engine.os_family == 'iosxe' and words[:1] == ['accounting']:
                services = ('commands', 'connection', 'exec', 'network', 'system')
                families.extend('xe17_line_accounting_' + service for service in services
                                if len(words) < 2 or words[1] == service or words[1] not in services)
        if header[:1]==['interface'] and words[:5]==['ip','verify','unicast','source','reachable-via']:
            families=['interface_urpf']
        if header[:1] == ['interface'] and words[:2] == ['ip', 'address']:
            families.append('interface_addresses')
        if node.parent is None and possible_destination(words):
            families.append('logging_destinations')
        if node.parent is None and words[:1] == ['snmp-server']:
            families.append('snmp_activity')
        acl_command = (node.family in ('acl_standard', 'acl_extended') or words[:1] == ['access-list']
                       or words[:2] in (['ip','access-list'], ['ipv6','access-list']))
        if acl_command and words != ['ip', 'access-list', 'helper', 'egress', 'check']:
            families.append('acl_definitions')
        if header[:2] == ['ip', 'ssh'] and node.parent is not None and families == ['local_users']:
            continue  # SSH public-key usernames are a separate namespace.
        if not families and engine.os_family == 'iosxe':
            if words[:3] in (['ip','http','authentication'], ['ip','http','max-connections'],
                             ['ip','http','timeout-policy']):
                if words[:4] == ['ip','http','authentication','aaa'] and len(words)>4 and words[4] in ('exec-authorization','command-authorization'):
                    families = ['xe17_http_authorization']
                else:
                    families = ['xe17_http_' + words[2].replace('-', '_')]
            elif words[:1] == ['login'] and words[1:3] in (['on-success','log'], ['on-failure','log']):
                families = ['xe17_login_' + words[1]]
            elif words[:2] == ['ip','ssh'] and len(words) >= 5 and words[3] == 'algorithm':
                if words[2] in ('server','client') and words[4] in ('encryption','mac','kex','hostkey','publickey'):
                    families = ['xe17_ssh_' + words[2] + '_' + words[4]]
            elif words[:3] in (['parameter-map', 'type', 'webauth'], ['ip', 'admission', 'auth-proxy-banner'],
                               ['ip', 'auth-proxy', 'auth-proxy-banner']) or words[:4] == ['ip', 'admission', 'proxy', 'http']:
                families = ['xe17_webauth']
            elif words[:2] == ['logging','enable'] and node.parent is not None:
                families = ['xe17_archive_logging']
        if engine.os_family == 'iosxe':
            if node.parent is None and words == ['snmp-server']:
                families.append('xe17_snmp_agent_switch')
            if header[:2] == ['crypto', 'ikev2'] or (node.parent is None and words[:2] == ['crypto', 'ikev2']):
                families.append('xe17_vpn_ikev2')
            if header[:3] in (['crypto', 'ipsec', 'profile'], ['crypto', 'ipsec', 'transform-set']) or (
                    node.parent is None and words[:3] in (['crypto', 'ipsec', 'profile'],
                                                          ['crypto', 'ipsec', 'transform-set'])):
                families.append('xe17_vpn_ipsec')
            if header[:1] == ['interface'] and len(header) > 1 and header[1].startswith('tunnel') and words[:1] == ['tunnel']:
                families.append('xe17_vpn_tunnel')
            # Coverage only: do not decode CLI or create normalized facts here.
            # Qualify both HTTP flags separately; an ignored rewrite cannot
            # be masked by a previously observed value.
            if words[:3] == ['ip','http','server']:
                families.append('xe17_http_server')
            elif words[:3] == ['ip','http','secure-server']:
                families.append('xe17_http_secure_server')
            elif words[:1] == ['version'] and node.parent is None:
                families.append('xe17_version')
            elif words[:1] == ['hostname'] and node.parent is None:
                families.append('xe17_hostname')
            elif words[:1] == ['interface'] and node.parent is None:
                families.append('xe17_interface_inventory')
            elif words[:2] in (['vrf', 'definition'], ['ip', 'vrf']) and node.parent is None:
                families.append('xe17_vrf_inventory')
            elif words[:1] == ['banner'] and header[:3] == ['parameter-map','type','webauth']:
                families.append('xe17_webauth')
            elif action and (words[:1] == ['archive'] or words[:2] == ['log','config'] and header[:1] == ['archive']):
                families.append('xe17_archive_logging')
            if words[:3] == ['ip', 'http', 'access-class']:
                families.append('xe17_http_acl')
            if header[:3] == ['ip', 'dhcp', 'pool'] or words[:3] == ['ip', 'dhcp', 'pool']:
                families.append('xe17_dhcp_pools')
            if words[:3] == ['ip', 'dhcp', 'excluded-address']:
                families.append('xe17_dhcp_exclusions')
            if header[:1] == ['interface'] and words[:2] == ['ip', 'helper-address']:
                families.append('xe17_dhcp_relay')
            if header[:1] == ['interface'] and words[:2] == ['ip', 'proxy-arp']:
                families.append('xe17_proxy_arp')
            if (len(header) >= 2 and header[0] == 'interface' and header[1].startswith('loopback')
                    and words[:2] in (['ip', 'address'], ['ip', 'unnumbered'], ['ipv6', 'address'], ['ipv6', 'enable'])):
                families.append('xe17_loopback_addressing')
            if header[:1] == ['interface'] and (words[:2] in (
                    ['ip', 'address'], ['ip', 'unnumbered'], ['ipv6', 'address'], ['ipv6', 'enable'], ['vrf', 'forwarding']
            ) or words[:3] == ['ip', 'vrf', 'forwarding']):
                families.extend(('xe17_source_addressing', 'xe17_source_addressing_subject:' + ''.join(header[1:])))
                if words[:1] == ['ipv6']:
                    families.append('xe17_ipv6_management_addressing')
            families=list(dict.fromkeys(families))
        if not families:continue
        record=engine.records.get(line);validation=engine.validation.get(line,{})
        if pipeline is not None:
            pipeline['relevant_commands'] += 1
            if not record:
                stage = 'unrecognized_commands'
            elif not validation.get('valid') or line in engine.ambiguous or any(
                    state != 'validated' for state in validation.get('fields', {}).values()):
                stage = 'recognized_not_validated'
            elif line in engine.uncertain or not (
                    engine.is_complete(line) or line in engine.completed_history or line in engine.structural):
                stage = 'validated_not_projected'
            else:
                stage = 'projected_commands'
            pipeline[stage] += 1
            if (issues is not None and len(issues) < MAX_COVERAGE_ISSUES
                    and 'xe17_vpn_ikev2' in families and stage != 'projected_commands'):
                issues.append(dict(
                    family='xe17_vpn_ikev2', source_line=line, stage=stage,
                    rule=record['rule'] if record else None,
                    fields=tuple(sorted(IKEV2_DIAGNOSTIC_FIELDS.intersection(
                        name for name, outcome in validation.get('fields', {}).items() if outcome != 'validated')))
                    if stage == 'recognized_not_validated' else (),
                    reason=('AMBIGUOUS_MATCH' if line in engine.ambiguous else
                            'NO_SUPPORTED_RULE' if not record else
                            'FIELD_OR_CONTEXT_VALIDATION' if stage == 'recognized_not_validated'
                            else 'NO_QUALIFIED_PROJECTION')))
        known=bool(record and validation.get('valid') and line not in engine.failed
                   and line not in engine.ambiguous and line not in getattr(engine,'uncertain',set())
                   and all(v=='validated' for v in validation.get('fields',{}).values()))
        if engine.os_family == 'iosxe' and any(f.startswith('xe17_') for f in families):
            known = bool(known and (engine.is_complete(line) or line in engine.completed_history))
            expected = {'xe17_version': {'services_version'}, 'xe17_hostname': {'services_hostname'},
                        'xe17_http_server': {'services_http_on','services_http_off'},
                        'xe17_http_secure_server': {'services_https_on','services_https_off'}}
            for f in families:
                if known and f in expected:
                    known = node.parent is None and record['rule'] in expected[f]
                if known and f == 'xe17_interface_inventory':
                    known = node.parent is None and (record['rule']=='if_header' or record['rule'].startswith('lifecycle_'))
        if engine.os_family == 'iosxe' and any(f.startswith(('aaa_accounting_', 'line_', 'ntp_', 'enable_secret',
                                                            'banner_', 'logging_destinations', 'logging_source')) for f in families):
            known = bool(known and (engine.is_complete(line) or line in engine.completed_history or line in engine.structural))
        if families[0] == 'logging_enabled' and words[1] == 'enable':
            known = False  # The IOS meaning of this spelling is unqualified.
        if line == node.root and families[0].startswith('line_absolute_') and line not in engine.line_intervals.targets:
            known = False
        if known and node.parent is not None and families[0] in ('local_users','snmp_communities','aaa_login','aaa_enable','aaa_servers','logging_source','snmp_notifications','ntp_servers'):
            known=False
        if known and 'local_users' in families:
            known=record['rule'] in {'services_user','services_user_simple','services_user_no_format',
                'services_user_privilege_no_format','services_user_privilege','services_user_remove',
                'services_user_algorithm','services_user_nopassword', 'services_user_privilege_nopassword'}
        if 'snmp_communities' in families:
            known = bool(known and record['rule'].startswith('services_snmp_community')
                         and record['values'].get('supported') and record.get('identity_ref')
                         and (engine.is_complete(line) or line in engine.completed_history))
        if families and families[0] == 'aaa_enable' and words[:2] == ['aaa','authentication']:
            known = bool(known and (record['rule'].startswith('admin_authentication_enable')
                                    or record['rule'] == 'services_aaa_authentication_enable_remove'))
        if 'logging_destinations' in families:
            known = bool(known and record['rule'] in ('services_logging_update', 'services_logging_remove',
                'services_logging_legacy', 'services_logging_legacy_remove') and record['values'].get('supported'))
        if 'ntp_servers' in families and known and record['rule'] in ('services_ntp_association_options', 'services_ntp_association_options_remove'):
            known = bool(record['values'].get('supported'))
        if 'domain_name' in families:
            known = bool(known and node.parent is None and record['rule'] in (
                'services_domain', 'services_domain_alt', 'services_domain_remove',
                'services_domain_alt_remove', 'services_domain_default', 'services_domain_alt_default'))
        if 'logging_buffered' in families:
            known = bool(known and node.parent is None and record['rule'] in (
                'services_logging_buffered', 'services_logging_buffered_size', 'services_logging_buffered_severity',
                'services_logging_buffered_discriminator', 'services_logging_buffered_bare',
                'services_logging_buffered_remove', 'services_logging_buffered_default'))
        if 'acl_definitions' in families:
            known = known and (engine.is_complete(line) or line in engine.completed_history
                               or line in engine.structural or line in engine.retired)
        if 'acl_definitions' in families and not known:
            # Keep the global gap for existing consumers. Only an ACL-specific
            # resolver may use the additional inventory partition.
            missing = getattr(engine, 'withheld_ingress', set())
            if missing:
                root = engine.nodes[node.root].text
                isolated = any(root == 'ip access-list extended ' + name for name in missing)
                families.append('acl_gap_withheld' if isolated else 'acl_gap_other')
        for family in families:
            # Property rewrites are evaluated in source order. A later fully
            # mapped command supersedes an earlier uncertain command only for
            # the same effective line segment.
            if family in {
                'ssh_timeout', 'ssh_version', 'ssh_authentication_retries', 'ssh_rsa_keypair_selection',
                'password_encryption', 'aaa_enabled', 'cdp_global',
                'logging_enabled', 'logging_console', 'logging_trap',
                'bootp_server', 'dhcp_bootp', 'source_routing',
                'ntp_authenticate', 'dhcp_service', 'identd',
                'classic_pad', 'tcp_keepalives_in', 'tcp_keepalives_out',
                'domain_name', 'logging_buffered',
            } and node.parent is None:
                observed = bool(known and (engine.is_complete(line) or line in engine.completed_history))
                # A severity-only/bare logging command need not replace an
                # earlier uncertain size. Explicit size, no and default do.
                prior = effective.get((family, None))
                partial_buffer_update = (family == 'logging_buffered' and known and record['rule'] in (
                    'services_logging_buffered_severity', 'services_logging_buffered_discriminator', 'services_logging_buffered_bare'))
                if not (partial_buffer_update and prior is not None and not prior[1]):
                    effective[(family, None)] = (line, observed)
            if family.startswith('line_') and (family.endswith(('_auth', '_transport', '_timeout', '_exec'))
                    or engine.os_family == 'iosxe' and family.endswith('_acl')):
                if line == node.root:
                    if not known:
                        line_header_gaps.add(family)
                elif node.root in engine.line_intervals.targets:
                    for span in engine.line_intervals.targets[node.root]:
                        name = engine.line_intervals.names[span]
                        effective[(family, name)] = (line, bool(known and (engine.is_complete(line) or line in engine.completed_history)))
            value=counts.setdefault(family,[0,0]);value[0]+=1;value[1]+=int(known)
    for (family, name), (_, known) in effective.items():
        aggregate = family + '_effective'
        value = counts.setdefault(aggregate, [0, 0])
        value[0] += 1
        value[1] += int(known)
        if name is not None:
            counts[family + '_subject:' + name] = [1, int(known)]
    for family in line_header_gaps:
        if terminal_inventory and family.startswith(('line_absolute_', 'line_tty_')):
            counts[family + '_header'] = [1, 0]
        value = counts.setdefault(family + '_effective', [0, 0])
        value[0] += 1
    return [dict(family=f,relevant=n,recognized=k) for f,(n,k) in sorted(counts.items())]
