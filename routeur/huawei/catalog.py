"""Signature metadata and validation of captures produced by TTP."""
from dataclasses import dataclass
from ipaddress import IPv4Network, IPv4Address, IPv6Address

@dataclass(frozen=True)
class Rule:
    id: str
    context: str
    source: str = 'S1'
    sensitive: bool = False
    candidate_only: bool = False

RULES = (
    Rule('hostname', 'root', 'S1'),
    Rule('interface', 'root', 'S1/S11'),
    Rule('vlan', 'root', 'S11'),
    Rule('ipv4', 'interface', 'S1/S11'),
    Rule('ipv6', 'interface', 'S12'),
    Rule('static_route', 'root', 'S1'),
    Rule('aaa', 'root', 'S1'),
    Rule('user_level', 'aaa', 'S1'),
    Rule('user_service', 'aaa', 'S1'),
    Rule('user_password', 'aaa', 'S1', sensitive=True, candidate_only=True),
    Rule('vty', 'root', 'S1'),
    Rule('authentication', 'vty', 'S1'),
    Rule('protocol', 'vty', 'S1'),
    Rule('vty_acl', 'vty', 'S1'),
    Rule('acl', 'root', 'S1'),
    Rule('acl_rule', 'acl', 'S1/S18'),
    Rule('acl_any', 'acl', 'S18'),
    Rule('vpn_instance', 'root', 'S12'),
    Rule('vpn_family', 'vpn_instance', 'S1'),
    Rule('vpn_binding', 'interface', 'S1'),
    Rule('stelnet', 'root', 'S1'),
    Rule('stelnet_undo', 'root', 'S8', candidate_only=True),
    Rule('snetconf', 'root', 'S1'),
    Rule('ssh_legacy', 'root', 'S1'),
    Rule('ssh_rsa_min', 'root', 'S1'),
    Rule('ssh_dh_min', 'root', 'S1'),
    Rule('ssh_source_all', 'root', 'S1'),
    Rule('ssh_source_all_v6', 'root', 'S1'),
    Rule('telnet_disable', 'root', 'S1'),
    Rule('snmp_source_all', 'root', 'S1'),
    Rule('lldp', 'root', 'S1'),
    Rule('icmp_timestamp', 'root', 'S1'),
    Rule('shutdown_undo', 'interface', 'H27-P'),
    Rule('ntp_auth', 'root', 'S18'),
    Rule('ntp_server', 'root', 'S18'),
    Rule('ntp_server_plain', 'root', 'S18'),
    Rule('ntp_trusted', 'root', 'S18'),
    Rule('ntp_key', 'root', 'S18', sensitive=True),
    Rule('ntp_refclock', 'root', 'S18'),
    Rule('ntp_server_enabled', 'root', 'S18'),
    Rule('ntp_trust', 'root', 'S6', candidate_only=True),
    Rule('snmp', 'root', 'H27-S'),
    Rule('info_center', 'root', 'S6', candidate_only=True),
    Rule('bgp', 'root', 'H27-P'),
    Rule('bgp_vpn', 'bgp', 'H27-P'),
    Rule('bgp_peer', 'bgp', 'H27-P'),
    Rule('bgp_peer_vpn', 'bgp_vpn', 'S7', candidate_only=True),
    Rule('vty_timeout', 'vty', 'S19'),
    Rule('vty_max', 'root', 'S19'),
    Rule('console', 'root', 'S19'),
    Rule('aux', 'root', 'S19'),
    Rule('console_timeout', 'console', 'H27-B'),
    Rule('vty_screen_length', 'vty', 'S19'),
    Rule('vty_history_size', 'vty', 'S19'),
    Rule('ssh_cipher', 'root', 'S19'),
    Rule('ssh_hmac', 'root', 'S19'),
    Rule('ssh_kex', 'root', 'S19'),
    Rule('ssh_publickey', 'root', 'S19'),
    Rule('ssh_acl', 'root', 'S19'),
    Rule('ssh_source_all_positive', 'root', 'S19'),
    Rule('ssh_user', 'root', 'S19'),
    Rule('ssh_user_auth', 'root', 'S19'),
    Rule('ssh_user_service', 'root', 'S19'),
    Rule('sftp_enable', 'root', 'S19'),
    Rule('ospf', 'root', 'H27-P'),
    Rule('ospf_area', 'ospf', 'H27-P'),
    Rule('ospf_network', 'ospf_area', 'H27-P'),
    Rule('mpls', 'root', 'H27-P'),
    Rule('mpls_te', 'mpls', 'S19', candidate_only=True),
    Rule('mpls_rsvp', 'mpls', 'S19', candidate_only=True),
    Rule('mpls_ldp', 'root', 'H27-P'),
    Rule('auth_scheme', 'aaa', 'S21'),
    Rule('authz_scheme', 'aaa', 'S21'),
    Rule('acct_scheme', 'aaa', 'S21'),
    Rule('aaa_domain', 'aaa', 'S21'),
    Rule('aaa_auth_modes', 'auth_scheme', 'S21'),
    Rule('domain_auth', 'aaa_domain', 'S21', candidate_only=True),
    Rule('domain_authz', 'aaa_domain', 'S21', candidate_only=True),
    Rule('domain_acct', 'aaa_domain', 'S21', candidate_only=True),
    Rule('domain_radius', 'aaa_domain', 'S21', candidate_only=True),
    Rule('domain_tacacs', 'aaa_domain', 'S21', candidate_only=True),
    Rule('radius_group', 'root', 'S21', candidate_only=True),
    Rule('radius_auth', 'radius_group', 'S21', candidate_only=True),
    Rule('radius_acct', 'radius_group', 'S21', candidate_only=True),
    Rule('radius_secret', 'radius_group', 'S21', sensitive=True, candidate_only=True),
    Rule('tacacs_template', 'root', 'S21', candidate_only=True),
    Rule('tacacs_auth', 'tacacs_template', 'S21', candidate_only=True),
    Rule('tacacs_authz', 'tacacs_template', 'S21', candidate_only=True),
    Rule('tacacs_acct', 'tacacs_template', 'S21', candidate_only=True),
    Rule('tacacs_secret', 'tacacs_template', 'S21', sensitive=True, candidate_only=True),
    Rule('command_group', 'root', 'S21'),
    Rule('apply_group_root', 'root', 'S21'),
    Rule('apply_group_interface', 'interface', 'S21'),
    Rule('ipv6_enable', 'interface', 'S21'),
    Rule('portswitch_undo', 'interface', 'S21'),
    Rule('speed_auto', 'interface', 'S21'),
    Rule('duplex_auto', 'interface', 'S21'),
    Rule('shutdown', 'interface', 'H27-P'),
    Rule('eth_trunk', 'interface', 'H27-I'),
    Rule('isis_enable', 'interface', 'S22'),
    Rule('isis_p2p', 'interface', 'S22'),
    Rule('isis', 'root', 'S23', candidate_only=True),
    Rule('isis_net', 'isis', 'S23', candidate_only=True),
    Rule('isis_level', 'isis', 'S23', candidate_only=True),
    Rule('bgp_family', 'bgp', 'H27-P'),
    Rule('bgp_router_id', 'bgp', 'S23', candidate_only=True),
    Rule('bgp_peer_enable', 'bgp_family', 'H27-P'),
    Rule('bgp_peer_policy', 'bgp_family', 'S23', candidate_only=True),
    Rule('route_policy', 'root', 'S23', candidate_only=True),
    Rule('policy_prefix', 'route_policy', 'S23', candidate_only=True),
    Rule('policy_local_pref', 'route_policy', 'S23', candidate_only=True),
    Rule('policy_cost', 'route_policy', 'S23', candidate_only=True),
    Rule('ospf_router_id', 'ospf', 'S23', candidate_only=True),
    Rule('vpn_rd', 'vpn_family', 'H27-P'),
    Rule('vpn_target', 'vpn_family', 'H27-P'),
    Rule('vpn_import_ospf', 'bgp_vpn', 'S24', candidate_only=True),
    Rule('mpls_l2vpn', 'root', 'S21'),
    Rule('mpls_hello', 'mpls', 'S21'),
    Rule('mpls_hello_gr', 'mpls', 'S21'),
    Rule('mpls_cspf', 'mpls', 'S21'),
    Rule('mpls_oam', 'mpls', 'S21'),
    Rule('snmp_versions', 'root', 'H27-S'),
    Rule('snmp_community', 'root', 'H27-S', sensitive=True),
    Rule('syslog_host', 'root', 'H27-S'),
    Rule('portswitch', 'interface', 'S25'),
    Rule('switchport_mode', 'interface', 'S25'),
    Rule('access_vlan', 'interface', 'S25'),
    Rule('trunk_vlan_single', 'interface', 'S25'),
    Rule('vrrp_ip', 'interface', 'S25'),
    Rule('vrrp_priority', 'interface', 'S25'),
    Rule('vrrp_preempt', 'interface', 'S25'),
    Rule('vrrp_recover', 'interface', 'S25'),
    Rule('dhcp_server', 'interface', 'S25'),
    Rule('dhcp_pool', 'root', 'S25'),
    Rule('dhcp_gateway', 'dhcp_pool', 'S25'),
    Rule('dhcp_range', 'dhcp_pool', 'S25'),
    Rule('dhcp_server_id', 'dhcp_pool', 'S25'),
    Rule('backup_service', 'root', 'S25'),
    Rule('backup_peer', 'backup_service', 'S25'),
    Rule('backup_profile', 'root', 'S25'),
    Rule('backup_service_type', 'backup_profile', 'S25'),
    Rule('backup_id', 'backup_profile', 'S25'),
    Rule('backup_profile_ref', 'dhcp_pool', 'S25'),
    Rule('backup_hot', 'backup_profile', 'S25'),
    Rule('pim_sm', 'interface', 'S26'),
    Rule('igmp_enable', 'interface', 'S26'),
    Rule('session_log', 'root', 'S21'),
    Rule('traffic_policy', 'root', 'S27', candidate_only=True),
    Rule('traffic_behavior', 'root', 'S27', candidate_only=True),
    Rule('traffic_share_undo', 'traffic_policy', 'S27', candidate_only=True),
    Rule('traffic_statistics', 'traffic_policy', 'S27', candidate_only=True),
    Rule('traffic_classifier_binding', 'traffic_policy', 'S27', candidate_only=True),
    Rule('traffic_remark', 'traffic_behavior', 'S27', candidate_only=True),
    Rule('nat_instance', 'root', 'S28', candidate_only=True),
    Rule('nat_port_range', 'nat_instance', 'S28', candidate_only=True),
    Rule('nat_service_group', 'nat_instance', 'S28', candidate_only=True),
    Rule('nat_address_group', 'nat_instance', 'S28', candidate_only=True),
    Rule('nat_section', 'nat_address_group', 'S28', candidate_only=True),
    Rule('nat_outbound_any', 'nat_instance', 'S28', candidate_only=True),
    Rule('bfd_default_peer', 'root', 'S29', candidate_only=True),
    Rule('clock_timezone', 'root', 'S30'),
    Rule('interface_description', 'interface', 'S31'),
    Rule('interface_mtu', 'interface', 'S31'),
    Rule('interface_ipv6_mtu', 'interface', 'S31'),
    Rule('interface_trap_enable', 'interface', 'S31'),
    Rule('interface_trap_disable', 'interface', 'S31'),
    Rule('snmp_v3_group', 'root', 'S32'),
    Rule('snmp_v3_user', 'root', 'S32'),
    Rule('snmp_v3_user_group', 'root', 'S32'),
    Rule('snmp_v3_user_acl', 'root', 'S32'),
    Rule('snmp_trap_reset', 'root', 'S32'),
    Rule('ntp_source_interface', 'root', 'S18'),
    Rule('snmp_source_interface', 'root', 'S32'),
    Rule('telnet_enable', 'root', 'H27-B'),
    Rule('telnet_v6_disable', 'root', 'H27-B'),
    Rule('telnet_all_interfaces', 'root', 'H27-B'),
    Rule('telnet_port', 'root', 'H27-B'),
    Rule('telnet_dscp', 'root', 'H27-B'),
    Rule('ftp_enable', 'root', 'H27-B'),
    Rule('ftp_all_interfaces', 'root', 'H27-B'),
    Rule('ftp_max_sessions', 'root', 'H27-B'),
    Rule('ftp_timeout', 'root', 'H27-B'),
    Rule('vty_threshold', 'root', 'H27-B'),
    Rule('console_privilege', 'console', 'H27-B'),
    Rule('vty_privilege', 'vty', 'H27-B'),
    Rule('console_screen_length', 'console', 'H27-B'),
    Rule('console_history_size', 'console', 'H27-B'),
    Rule('ssh_source_interface', 'root', 'H27-B'),
    Rule('user_ftp_directory', 'aaa', 'H27-B'),
    Rule('ntp_server_disabled', 'root', 'H27-S'),
    Rule('snmp_v3_auth_cipher', 'root', 'H27-S', sensitive=True),
    Rule('snmp_v3_privacy_cipher', 'root', 'H27-S', sensitive=True),
    Rule('mpls_lsr_id', 'root', 'H27-P'),
    Rule('mpls_ldp_ipv4', 'mpls_ldp', 'H27-P'),
    Rule('interface_mpls', 'interface', 'H27-P'),
    Rule('interface_ldp', 'interface', 'H27-P'),
    Rule('bgp_peer_source', 'bgp', 'H27-P'),
    Rule('bgp_sync_disable', 'bgp_family', 'H27-P'),
    Rule('bgp_import_direct', 'bgp_vpn', 'H27-P'),
    Rule('multicast_enable', 'root', 'H27-M'),
    Rule('ipv4_secondary', 'interface', 'H27-P'),
    Rule('acl_bare', 'acl', 'H27-CE', candidate_only=True),
    Rule('trunk_vlan_list', 'interface', 'H27-L'),
)

BY_ID = {r.id:r for r in RULES}

def typed(rule, captures, *, audit_v1=False):
    a={k:v for k,v in captures.items() if v is not None}
    a.pop('neg',None)
    if rule.id.startswith('v1_'):
        from .v1_syntax import validate_captures
        validate_captures(rule.id, a)
    for k in ('id','level','first','last','bits','asn','stratum','minutes','seconds','count','index'):
        if k in a: a[k]=int(a[k])
    if 'minutes' in a and 'seconds' in a and not 0<=a['seconds']<=59: raise ValueError('seconds')
    if 'minutes' in a: a['timeout_seconds']=60*a['minutes']+a.get('seconds',0)
    if 'port' in a:
        a['port']=int(a['port'])
        if not 1<=a['port']<=65535: raise ValueError('port')
    for key in ('modes','groups'):
        if key in a: a[key]=a[key].split()
    if 'algorithms' in a:
        a['algorithms']=a['algorithms'].split()
        if audit_v1:
            a['algorithms'] = list(dict.fromkeys(a['algorithms']))
        elif len(set(a['algorithms']))!=len(a['algorithms']):
            raise ValueError('duplicate algorithm')
    if 'area' in a:
        a['area']=str(IPv4Address(a['area'])) if '.' in a['area'] else str(IPv4Address(int(a['area'])))
    if rule.id == 'vty':
        a.setdefault('last', a['first'])
        if not 0 <= a['first'] <= a['last'] <= 20:
            raise ValueError('interval')
    if rule.id == 'console' and a['index'] != 0:
        raise ValueError('console index')
    if rule.id in ('vty_max','vty_threshold') and not 0 <= a['count'] <= 21:
        raise ValueError('vty count')
    if rule.id in ('user_level','vty_privilege','console_privilege') and not 0 <= a['level'] <= 15:
        raise ValueError('privilege')
    if rule.id == 'telnet_dscp' and not 0 <= a['count'] <= 63:
        raise ValueError('dscp')
    for field in ('rd','rt'):
        if field in a:
            a[field] = route_tag(a[field])
    if rule.id in ('vlan','access_vlan','trunk_vlan_single') and not 1<=a['id']<=4094: raise ValueError('vlan')
    if rule.id == 'trunk_vlan_list':
        ids = [int(value) for value in a['vlans'].split()]
        if any(not 1 <= value <= 4094 for value in ids) or len(ids) != len(set(ids)):
            raise ValueError('vlan list')
        a['vlans'] = ids
    if 'asn' in a and not 1<=a['asn']<=4294967295: raise ValueError('asn')
    if rule.id=='ipv6':
        a['prefix_length']=int(a['prefix_length']); a['address']=str(IPv6Address(a.pop('ipv6')))
        if not 0<=a['prefix_length']<=128: raise ValueError('prefix')
    if rule.id in ('ipv4','ipv4_secondary','dhcp_gateway','nat_section'):
        # ipaddress accepts host masks too: explicitly reject non-contiguous netmasks.
        a['prefix_length']=prefix_length(a.pop('mask')); a['address']=str(IPv4Address(a['address']))
    if rule.id=='static_route':
        a['destination']=str(IPv4Network(f"{a.pop('prefix')}/{prefix_length(a.pop('mask'))}",strict=True)); a['next_hop']=str(IPv4Address(a['next_hop']))
    if 'address' in a and rule.id!='ipv6': a['address']=str(IPv4Address(a['address']))
    if 'source_address' in a: a['source_address']=str(IPv4Address(a['source_address']))
    if rule.id=='dhcp_range':
        start,end=IPv4Address(a['start']),IPv4Address(a['end'])
        if start>end: raise ValueError('range')
        a['start'],a['end']=str(start),str(end)
    if rule.id.startswith('vrrp_') and 'id' in a and not 1<=a['id']<=255: raise ValueError('vrid')
    if rule.id=='vrrp_priority' and not 1<=a['count']<=255: raise ValueError('priority')
    if 'delay' in a: a['delay']=int(a['delay'])
    if 'mtu' in a:
        a['mtu'] = int(a['mtu'])
        if not 64 <= a['mtu'] <= 65535:
            raise ValueError('mtu')
    if rule.id == 'clock_timezone':
        hours, minutes, seconds = map(int, a.pop('offset').split(':'))
        if hours > 23 or minutes > 59 or seconds > 59:
            raise ValueError('offset')
        a['offset_seconds'] = (hours * 3600 + minutes * 60 + seconds) * (-1 if a.pop('direction') == 'minus' else 1)
    if 'wildcard' in a: a['wildcard']=str(IPv4Address('0.0.0.0' if a['wildcard']=='0' else a['wildcard']))
    if rule.id.startswith('v1_'):
        for field in ('window', 'percent', 'flow', 'rate', 'minimum', 'maximum', 'average', 'length', 'precedence',
                      'valid', 'preferred'):
            if field in a:
                a[field] = int(a[field])
        if 'percent' in a and not 0 <= a['percent'] <= 100:
            raise ValueError('percent')
        if 'code' in a and a['code'] != 'all':
            a['code'] = int(a['code'])
            if a['code'] > 255:
                raise ValueError('code')
        if 'source6' in a:
            a['source6'] = str(IPv6Address(a['source6']))
            if a['length'] > 128:
                raise ValueError('length')
        if rule.id == 'v1_ra_prefix' and not 0 <= a['preferred'] <= a['valid'] <= 4294967295:
            raise ValueError('RA lifetime')
        for field in ('destination4', 'destination_mask'):
            if field in a:
                a[field] = str(IPv4Address('0.0.0.0' if a[field] == '0' else a[field]))
        if rule.id == 'v1_vlan_batch':
            a['ranges'] = batch_vlan_ranges(a.pop('vlans'))
        if rule.id == 'v1_loghost_options':
            a.update(loghost_options(a.pop('options')))
        if rule.id == 'v1_log_channel' and not 0 <= a['id'] <= 9:
            raise ValueError('channel')
    if rule.source == 'Huawei NetEngine V2':
        from .v2_syntax import typed_extra
        typed_extra(rule.id, a)
    if rule.sensitive:
        fields = {'ntp_key': ('id','algorithm'), 'snmp_community': ('access',),
                  'snmp_v3_auth_cipher': ('name','algorithm'), 'snmp_v3_privacy_cipher': ('name','algorithm')}
        a = {field: a[field] for field in fields.get(rule.id, ())}
        a['credential_directive_present'] = True
    return a


def batch_vlan_ranges(value):
    tokens = value.split()
    ranges = []
    pos = 0
    while pos < len(tokens):
        first = last = int(tokens[pos])
        pos += 1
        if pos < len(tokens) and tokens[pos] == 'to':
            last = int(tokens[pos + 1])
            pos += 2
        if not 1 <= first <= last <= 4094:
            raise ValueError('vlan range')
        ranges.append([first, last])
    ranges.sort()
    if any(previous[1] >= current[0] for previous, current in zip(ranges, ranges[1:])):
        raise ValueError('overlapping vlan ranges')
    return ranges


def loghost_options(value, *, ipv6=False):
    from .v1_syntax import LOG_OPTIONS

    tokens = iter(value.split())
    options = {}
    transport_end = False
    for key in tokens:
        if key in options:
            raise ValueError('duplicate loghost option')
        # SSL qualifiers are suffixes of the transport, not global options.
        if key in ('version', 'ssl-policy', 'security', 'verify-dns-name'):
            if options.get('transport') != 'tcp' or transport_end:
                raise ValueError('unbound loghost SSL option')
            if key in ('security', 'verify-dns-name') and 'ssl-policy' not in options:
                raise ValueError('unbound loghost SSL qualifier')
            if key == 'version' and 'ssl-policy' in options:
                raise ValueError('loghost tcp version must precede SSL')
        elif 'transport' in options:
            transport_end = True
        options[key] = next(tokens) if LOG_OPTIONS[key] else True
    if ('public-net' in options and 'vpn-instance' in options
            or 'local-time' in options and 'utc' in options):
        raise ValueError('conflicting loghost options')
    if 'port' in options:
        options['port'] = int(options['port'])
        if not 1 <= options['port'] <= 65535:
            raise ValueError('invalid loghost port')
    if 'source-ip' in options:
        options['source_ip'] = str((IPv6Address if ipv6 else IPv4Address)(options.pop('source-ip')))
    if 'vpn-instance' in options:
        options['vpn_instance'] = options.pop('vpn-instance')
    if 'ssl-policy' in options:
        options['ssl_policy'] = options.pop('ssl-policy')
    return options


def route_tag(value):
    first, second = value.split(':')
    second = int(second)
    if '.' in first:
        first = str(IPv4Address(first))
        maximum = 65535
    else:
        asn = int(first)
        if asn > 4294967295:
            raise ValueError('ASN')
        first = str(asn)
        maximum = 4294967295 if asn <= 65535 else 65535
    if second > maximum:
        raise ValueError('route tag')
    return f'{first}:{second}'

def prefix_length(mask):
    if '.' not in mask:
        n=int(mask)
        if not 0<=n<=32: raise ValueError('prefix')
        return n
    n=int(IPv4Address(mask)); inv=n^0xffffffff
    if inv & (inv+1): raise ValueError('non-contiguous netmask')
    return n.bit_count()
