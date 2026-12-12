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
    Rule('shutdown_undo', 'interface', 'S6', candidate_only=True),
    Rule('ntp_auth', 'root', 'S18'),
    Rule('ntp_server', 'root', 'S18'),
    Rule('ntp_server_plain', 'root', 'S18'),
    Rule('ntp_trusted', 'root', 'S18'),
    Rule('ntp_key', 'root', 'S18', sensitive=True),
    Rule('ntp_refclock', 'root', 'S18'),
    Rule('ntp_server_enabled', 'root', 'S18'),
    Rule('ntp_trust', 'root', 'S6', candidate_only=True),
    Rule('snmp', 'root', 'S6', candidate_only=True),
    Rule('info_center', 'root', 'S6', candidate_only=True),
    Rule('bgp', 'root', 'S7', candidate_only=True),
    Rule('bgp_vpn', 'bgp', 'S7', candidate_only=True),
    Rule('bgp_peer', 'bgp', 'S7', candidate_only=True),
    Rule('bgp_peer_vpn', 'bgp_vpn', 'S7', candidate_only=True),
    Rule('vty_timeout', 'vty', 'S19'),
    Rule('vty_max', 'root', 'S19'),
    Rule('console', 'root', 'S19'),
    Rule('aux', 'root', 'S19'),
    Rule('console_timeout', 'console', 'S19', candidate_only=True),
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
    Rule('ospf', 'root', 'S20', candidate_only=True),
    Rule('ospf_area', 'ospf', 'S20', candidate_only=True),
    Rule('ospf_network', 'ospf_area', 'S20', candidate_only=True),
    Rule('mpls', 'root', 'S19', candidate_only=True),
    Rule('mpls_te', 'mpls', 'S19', candidate_only=True),
    Rule('mpls_rsvp', 'mpls', 'S19', candidate_only=True),
    Rule('mpls_ldp', 'root', 'S19', candidate_only=True),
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
    Rule('shutdown', 'interface', 'S21', candidate_only=True),
    Rule('eth_trunk', 'interface', 'S22', candidate_only=True),
    Rule('isis_enable', 'interface', 'S22'),
    Rule('isis_p2p', 'interface', 'S22'),
    Rule('isis', 'root', 'S23', candidate_only=True),
    Rule('isis_net', 'isis', 'S23', candidate_only=True),
    Rule('isis_level', 'isis', 'S23', candidate_only=True),
    Rule('bgp_family', 'bgp', 'S23', candidate_only=True),
    Rule('bgp_router_id', 'bgp', 'S23', candidate_only=True),
    Rule('bgp_peer_enable', 'bgp_family', 'S23', candidate_only=True),
    Rule('bgp_peer_policy', 'bgp_family', 'S23', candidate_only=True),
    Rule('route_policy', 'root', 'S23', candidate_only=True),
    Rule('policy_prefix', 'route_policy', 'S23', candidate_only=True),
    Rule('policy_local_pref', 'route_policy', 'S23', candidate_only=True),
    Rule('policy_cost', 'route_policy', 'S23', candidate_only=True),
    Rule('ospf_router_id', 'ospf', 'S23', candidate_only=True),
    Rule('vpn_rd', 'vpn_family', 'S24', candidate_only=True),
    Rule('vpn_target', 'vpn_family', 'S24', candidate_only=True),
    Rule('vpn_import_ospf', 'bgp_vpn', 'S24', candidate_only=True),
    Rule('mpls_l2vpn', 'root', 'S21'),
    Rule('mpls_hello', 'mpls', 'S21'),
    Rule('mpls_hello_gr', 'mpls', 'S21'),
    Rule('mpls_cspf', 'mpls', 'S21'),
    Rule('mpls_oam', 'mpls', 'S21'),
    Rule('snmp_versions', 'root', 'S11', candidate_only=True),
    Rule('snmp_community', 'root', 'S6', sensitive=True, candidate_only=True),
    Rule('syslog_host', 'root', 'S6', candidate_only=True),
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
)

BY_ID = {r.id:r for r in RULES}

def typed(rule, captures):
    a={k:v for k,v in captures.items() if v is not None}
    a.pop('neg',None)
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
        if len(set(a['algorithms']))!=len(a['algorithms']): raise ValueError('duplicate algorithm')
    if 'area' in a:
        a['area']=str(IPv4Address(a['area'])) if '.' in a['area'] else str(IPv4Address(int(a['area'])))
    if rule.id=='vty' and a['first']>a['last']: raise ValueError('interval')
    if rule.id in ('vlan','access_vlan','trunk_vlan_single') and not 1<=a['id']<=4094: raise ValueError('vlan')
    if 'asn' in a and not 1<=a['asn']<=4294967295: raise ValueError('asn')
    if rule.id=='ipv6':
        a['prefix_length']=int(a['prefix_length']); a['address']=str(IPv6Address(a.pop('ipv6')))
        if not 0<=a['prefix_length']<=128: raise ValueError('prefix')
    if rule.id in ('ipv4','dhcp_gateway','nat_section'):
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
    if rule.sensitive:
        a=({'id':a['id'],'algorithm':a['algorithm']} if rule.id=='ntp_key' else {'access':a['access']} if rule.id=='snmp_community' else {}) | {'credential_directive_present':True}
    return a

def prefix_length(mask):
    if '.' not in mask:
        n=int(mask)
        if not 0<=n<=32: raise ValueError('prefix')
        return n
    n=int(IPv4Address(mask)); inv=n^0xffffffff
    if inv & (inv+1): raise ValueError('non-contiguous netmask')
    return n.bit_count()
