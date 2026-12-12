"""Signature metadata and typed capture validation. Legacy patterns retained only for documentation and migration traceability; TTP templates perform extraction."""
from dataclasses import dataclass
from ipaddress import IPv4Network, IPv4Address, IPv6Address

@dataclass(frozen=True)
class Rule:
    id: str
    context: str
    pattern: str
    source: str = 'S1'
    sensitive: bool = False
    candidate_only: bool = False

NAME = r'[A-Za-z0-9_.:/-]{1,128}'
IP = r'[0-9.]{7,15}'
MASK = r'(?:[0-9.]{7,15}|[0-9]{1,2})'
RULES = (
 Rule('hostname','root',fr'sysname (?P<name>{NAME})'),
 Rule('interface','root',fr'interface (?P<name>{NAME}(?: [0-9]{{1,8}})?)','S1/S11'),
 Rule('vlan','root',r'vlan (?P<id>[0-9]{1,4})','S11'),
 Rule('ipv4','interface',fr'ip address (?P<address>{IP}) (?P<mask>{MASK})','S1/S11'),
 Rule('ipv6','interface',r'ipv6 address (?P<ipv6>[0-9A-Fa-f:]{2,39}) (?P<prefix_length>[0-9]{1,3})','S12'),
 Rule('static_route','root',fr'ip route-static (?P<prefix>{IP}) (?P<mask>{MASK}) (?P<next_hop>{IP})'),
 Rule('aaa','root',r'aaa'),
 Rule('user_level','aaa',fr'local-user (?P<name>{NAME}) level (?P<level>[0-9]{{1,2}})'),
 Rule('user_service','aaa',fr'local-user (?P<name>{NAME}) service-type (?P<service>telnet|ssh)'),
 Rule('user_password','aaa',fr'local-user (?P<name>{NAME}) password(?: .+)?',sensitive=True,candidate_only=True),
 Rule('vty','root',r'user-interface vty (?P<first>[0-9]{1,5}) (?P<last>[0-9]{1,5})'),
 Rule('authentication','vty',r'authentication-mode (?P<mode>aaa|password)'),
 Rule('protocol','vty',r'protocol inbound (?P<protocol>ssh|telnet|all)'),
 Rule('vty_acl','vty',r'acl (?P<id>[0-9]{1,5}) inbound'),
 Rule('acl','root',r'acl (?:number )?(?P<id>[0-9]{1,5})'),
 Rule('acl_rule','acl',fr'rule (?:(?P<id>[0-9]{{1,9}}) )?(?P<action>permit|deny) source (?P<address>{IP}) (?P<wildcard>{IP}|0)','S1/S18'),
 Rule('acl_any','acl',r'rule (?:(?P<id>[0-9]{1,9}) )?(?P<action>permit|deny) source any','S18'),
 Rule('vpn_instance','root',fr'ip vpn-instance (?P<name>{NAME})','S12'),
 Rule('vpn_family','vpn_instance',r'(?P<family>ipv4-family|ipv6-family)','S1'),
 Rule('vpn_binding','interface',fr'ip binding vpn-instance (?P<name>{NAME})','S1'),
 Rule('stelnet','root',r'stelnet server enable','S1'),
 Rule('stelnet_undo','root',r'undo stelnet server enable','S8',candidate_only=True),
 Rule('snetconf','root',r'snetconf server enable','S1'),
 Rule('ssh_legacy','root',r'undo ssh server compatible-ssh1x enable','S1'),
 Rule('ssh_rsa_min','root',r'ssh server rsa-key min-length (?P<bits>[0-9]{1,5})','S1'),
 Rule('ssh_dh_min','root',r'ssh server dh-exchange min-len (?P<bits>[0-9]{1,5})','S1'),
 Rule('ssh_source_all','root',r'undo ssh server-source all-interface','S1'),
 Rule('ssh_source_all_v6','root',r'undo ssh ipv6 server-source all-interface','S1'),
 Rule('telnet_disable','root',r'undo telnet server enable','S1'),
 Rule('snmp_source_all','root',r'undo snmp-agent protocol source-status all-interface','S1'),
 Rule('lldp','root',r'lldp enable','S1'),
 Rule('icmp_timestamp','root',r'undo icmp name timestamp-reply send','S1'),
 Rule('shutdown_undo','interface',r'undo shutdown','S6',candidate_only=True),
 Rule('ntp_auth','root',r'ntp-service authentication enable','S18'),
 Rule('ntp_server','root',fr'ntp-service unicast-server (?P<address>{IP}) authentication-keyid (?P<id>[0-9]{{1,10}})','S18'),
 Rule('ntp_server_plain','root',fr'ntp-service unicast-server (?P<address>{IP})','S18'),
 Rule('ntp_trusted','root',r'ntp-service trusted authentication-keyid (?P<id>[0-9]{1,10})','S18'),
 Rule('ntp_key','root',r'ntp-service authentication-keyid (?P<id>[0-9]{1,10}) authentication-mode (?P<algorithm>hmac-sha256) [^ ]+','S18',sensitive=True),
 Rule('ntp_refclock','root',r'ntp-service refclock-master (?P<stratum>[0-9]{1,2})','S18'),
 Rule('ntp_server_enabled','root',r'undo ntp-service server disable','S18'),
 Rule('ntp_trust','root',r'ntp-service reliable authentication-keyid (?P<id>[0-9]{1,10})','S6',candidate_only=True),
 Rule('snmp','root',r'snmp-agent','S6',candidate_only=True),
 Rule('info_center','root',r'info-center enable','S6',candidate_only=True),
 Rule('bgp','root',r'bgp (?P<asn>[0-9]{1,10})','S7',candidate_only=True),
 Rule('bgp_vpn','bgp',fr'ipv4-family vpn-instance (?P<name>{NAME})','S7',candidate_only=True),
 Rule('bgp_peer','bgp',fr'peer (?P<address>{IP}) as-number (?P<asn>[0-9]{{1,10}})','S7',candidate_only=True),
 Rule('bgp_peer_vpn','bgp_vpn',fr'peer (?P<address>{IP}) as-number (?P<asn>[0-9]{{1,10}})','S7',candidate_only=True),
 # S19: versioned Basic Configuration, configuration scripts and procedures.
 Rule('vty_timeout','vty',r'idle-timeout (?P<minutes>[0-9]{1,6})(?: (?P<seconds>[0-9]{1,2}))?','S19'),
 Rule('vty_max','root',r'user-interface maximum-vty (?P<count>[0-9]{1,5})','S19'),
 Rule('console','root',r'user-interface con (?P<index>[0-9]{1,5})','S19'),
 Rule('aux','root',r'user-interface aux (?P<index>[0-9]{1,5})','S19'),
 Rule('console_timeout','console',r'idle-timeout (?P<minutes>[0-9]{1,6})(?: (?P<seconds>[0-9]{1,2}))?','S19',candidate_only=True),
 Rule('vty_screen_length','vty',r'screen-length (?P<count>[0-9]{1,5})','S19'),
 Rule('vty_history_size','vty',r'history-command max-size (?P<count>[0-9]{1,5})','S19'),
 Rule('ssh_cipher','root',r'ssh server cipher (?P<algorithms>(?:aes(?:128|192|256)_ctr|aes(?:128|256)_gcm)(?: (?:aes(?:128|192|256)_ctr|aes(?:128|256)_gcm))*)','S19'),
 Rule('ssh_hmac','root',r'ssh server hmac (?P<algorithms>sha2_(?:256|512)(?: sha2_(?:256|512))*)','S19'),
 Rule('ssh_kex','root',r'ssh server key-exchange (?P<algorithms>(?:dh_group_exchange_sha256|dh_group16_sha512)(?: (?:dh_group_exchange_sha256|dh_group16_sha512))*)','S19'),
 Rule('ssh_publickey','root',r'ssh server publickey (?P<algorithms>rsa_sha2_(?:256|512)(?: rsa_sha2_(?:256|512))*)','S19'),
 Rule('ssh_acl','root',r'ssh server acl (?P<id>[0-9]{1,5})','S19'),
 Rule('ssh_source_all_positive','root',r'ssh server-source all-interface','S19'),
 Rule('ssh_user','root',fr'ssh user (?P<name>{NAME})','S19'),
 Rule('ssh_user_auth','root',fr'ssh user (?P<name>{NAME}) authentication-type (?P<mode>rsa|password)','S19'),
 Rule('ssh_user_service','root',fr'ssh user (?P<name>{NAME}) service-type (?P<service>stelnet|sftp)','S19'),
 Rule('sftp_enable','root',r'sftp server enable','S19'),
 # S20: exact-release IP Services guide, CLI examples (not include-default captures).
 Rule('ospf','root',r'ospf (?P<id>[0-9]{1,10})','S20',candidate_only=True),
 Rule('ospf_area','ospf',r'area (?P<area>[0-9.]{1,15})','S20',candidate_only=True),
 Rule('ospf_network','ospf_area',fr'network (?P<address>{IP}) (?P<wildcard>{IP})','S20',candidate_only=True),
 # S19 MPLS sample; no inference about operational status or defaults.
 Rule('mpls','root',r'mpls','S19',candidate_only=True),
 Rule('mpls_te','mpls',r'mpls te','S19',candidate_only=True),
 Rule('mpls_rsvp','mpls',r'mpls rsvp-te','S19',candidate_only=True),
 Rule('mpls_ldp','root',r'mpls ldp','S19',candidate_only=True),
)
# S21: Basic Configuration R023, factory example and command-group section.
# S22: Interface and Data Link R023, selected CLI procedures.
# S23: NE9000 R023 IP Routing; candidate only for target models.
# S24: NE40E R024 VPN; candidate only for R023.
RULES += (
 Rule('auth_scheme','aaa',fr'authentication-scheme (?P<name>{NAME})','S21'),
 Rule('authz_scheme','aaa',fr'authorization-scheme (?P<name>{NAME})','S21'),
 Rule('acct_scheme','aaa',fr'accounting-scheme (?P<name>{NAME})','S21'),
 Rule('aaa_domain','aaa',fr'domain (?P<name>{NAME})','S21'),
 Rule('aaa_auth_modes','auth_scheme',r'authentication-mode (?P<modes>(?:local|radius|hwtacacs|none)(?: (?:local|radius|hwtacacs|none))*)','S21'),
 Rule('domain_auth','aaa_domain',fr'authentication-scheme (?P<name>{NAME})','S21',candidate_only=True),
 Rule('domain_authz','aaa_domain',fr'authorization-scheme (?P<name>{NAME})','S21',candidate_only=True),
 Rule('domain_acct','aaa_domain',fr'accounting-scheme (?P<name>{NAME})','S21',candidate_only=True),
 Rule('domain_radius','aaa_domain',fr'radius-server group (?P<name>{NAME})','S21',candidate_only=True),
 Rule('domain_tacacs','aaa_domain',fr'hwtacacs-server (?P<name>{NAME})','S21',candidate_only=True),
 Rule('radius_group','root',fr'radius-server group (?P<name>{NAME})','S21',candidate_only=True),
 Rule('radius_auth','radius_group',fr'radius-server authentication (?P<address>{IP}) (?P<port>[0-9]{{1,5}})','S21',candidate_only=True),
 Rule('radius_acct','radius_group',fr'radius-server accounting (?P<address>{IP}) (?P<port>[0-9]{{1,5}})','S21',candidate_only=True),
 Rule('radius_secret','radius_group',r'radius-server shared-key .+','S21',sensitive=True,candidate_only=True),
 Rule('tacacs_template','root',fr'hwtacacs-server template (?P<name>{NAME})','S21',candidate_only=True),
 Rule('tacacs_auth','tacacs_template',fr'hwtacacs-server authentication (?P<address>{IP})','S21',candidate_only=True),
 Rule('tacacs_authz','tacacs_template',fr'hwtacacs-server authorization (?P<address>{IP})','S21',candidate_only=True),
 Rule('tacacs_acct','tacacs_template',fr'hwtacacs-server accounting (?P<address>{IP})','S21',candidate_only=True),
 Rule('tacacs_secret','tacacs_template',r'hwtacacs-server shared-key .+','S21',sensitive=True,candidate_only=True),
 Rule('command_group','root',fr'command group (?P<name>{NAME})','S21'),
 Rule('apply_group_root','root',fr'apply-command-group (?P<groups>{NAME}(?: {NAME}){{0,7}})','S21'),
 Rule('apply_group_interface','interface',fr'apply-command-group (?P<groups>{NAME}(?: {NAME}){{0,7}})','S21'),
 Rule('ipv6_enable','interface',r'ipv6 enable','S21'),
 Rule('portswitch_undo','interface',r'undo portswitch','S21'),
 Rule('speed_auto','interface',r'speed auto','S21'),
 Rule('duplex_auto','interface',r'duplex auto','S21'),
 Rule('shutdown','interface',r'shutdown','S21',candidate_only=True),
 Rule('eth_trunk','interface',r'eth-trunk (?P<id>[0-9]{1,5})','S22',candidate_only=True),
 Rule('isis_enable','interface',r'isis enable (?P<id>[0-9]{1,10})','S22'),
 Rule('isis_p2p','interface',r'isis circuit-type p2p','S22'),
 Rule('isis','root',r'isis (?P<id>[0-9]{1,10})','S23',candidate_only=True),
 Rule('isis_net','isis',r'network-entity (?P<net>[0-9a-fA-F.]{4,80})','S23',candidate_only=True),
 Rule('isis_level','isis',r'is-level (?P<level_name>level-1|level-2|level-1-2)','S23',candidate_only=True),
 Rule('bgp_family','bgp',r'ipv4-family (?P<family>unicast|vpnv4)','S23',candidate_only=True),
 Rule('bgp_router_id','bgp',fr'router-id (?P<address>{IP})','S23',candidate_only=True),
 Rule('bgp_peer_enable','bgp_family',fr'peer (?P<address>{IP}) enable','S23',candidate_only=True),
 Rule('bgp_peer_policy','bgp_family',fr'peer (?P<address>{IP}) route-policy (?P<name>{NAME}) (?P<direction>import|export)','S23',candidate_only=True),
 Rule('route_policy','root',fr'route-policy (?P<name>{NAME}) (?P<action>permit|deny) node (?P<id>[0-9]{{1,10}})','S23',candidate_only=True),
 Rule('policy_prefix','route_policy',fr'if-match ip-prefix (?P<name>{NAME})','S23',candidate_only=True),
 Rule('policy_local_pref','route_policy',r'apply local-preference (?P<count>[0-9]{1,10})','S23',candidate_only=True),
 Rule('policy_cost','route_policy',r'apply cost (?P<count>[0-9]{1,10})','S23',candidate_only=True),
 Rule('ospf_router_id','ospf',fr'router-id (?P<address>{IP})','S23',candidate_only=True),
 Rule('vpn_rd','vpn_family',r'route-distinguisher (?P<rd>[0-9.]{1,15}:[0-9]{1,10})','S24',candidate_only=True),
 Rule('vpn_target','vpn_family',r'vpn-target (?P<rt>[0-9.]{1,15}:[0-9]{1,10}) (?P<direction>import-extcommunity|export-extcommunity|both)','S24',candidate_only=True),
 Rule('vpn_import_ospf','bgp_vpn',fr'import-route ospf (?P<id>[0-9]{{1,10}}) route-policy (?P<name>{NAME})','S24',candidate_only=True),
 Rule('mpls_l2vpn','root',r'mpls l2vpn','S21'),
 Rule('mpls_hello','mpls',r'mpls rsvp-te hello','S21'),
 Rule('mpls_hello_gr','mpls',r'mpls rsvp-te hello support-peer-gr','S21'),
 Rule('mpls_cspf','mpls',r'mpls te cspf','S21'),
 Rule('mpls_oam','mpls',r'mpls oam based-itu','S21'),
 Rule('snmp_versions','root',r'snmp-agent sys-info version (?P<versions>v1|v2c|v3|all)','S11',candidate_only=True),
 Rule('snmp_community','root',r'snmp-agent community (?P<access>read|write) .+','S6',sensitive=True,candidate_only=True),
 Rule('syslog_host','root',fr'info-center loghost (?P<address>{IP})','S6',candidate_only=True),
)

# S25: IP Services R023, DHCP/VRRP configuration files, pp.421–423.
# S26: IP Multicast R023, interface configuration procedure p.75.
RULES += (
 Rule('portswitch','interface',r'portswitch','S25'),
 Rule('switchport_mode','interface',r'port link-type (?P<mode>access|trunk)','S25'),
 Rule('access_vlan','interface',r'port default vlan (?P<id>[0-9]{1,4})','S25'),
 Rule('trunk_vlan_single','interface',r'port trunk allow-pass vlan (?P<id>[0-9]{1,4})','S25'),
 Rule('vrrp_ip','interface',fr'vrrp vrid (?P<id>[0-9]{{1,3}}) virtual-ip (?P<address>{IP})','S25'),
 Rule('vrrp_priority','interface',r'vrrp vrid (?P<id>[0-9]{1,3}) priority (?P<count>[0-9]{1,3})','S25'),
 Rule('vrrp_preempt','interface',r'vrrp vrid (?P<id>[0-9]{1,3}) preempt-mode timer delay (?P<seconds>[0-9]{1,8})','S25'),
 Rule('vrrp_recover','interface',r'vrrp recover-delay (?P<delay>[0-9]{1,8})','S25'),
 Rule('dhcp_server','interface',r'dhcp server enable','S25'),
 Rule('dhcp_pool','root',fr'ip pool (?P<name>{NAME}) server','S25'),
 Rule('dhcp_gateway','dhcp_pool',fr'gateway (?P<address>{IP}) (?P<mask>{MASK})','S25'),
 Rule('dhcp_range','dhcp_pool',fr'section (?P<id>[0-9]{{1,9}}) (?P<start>{IP}) (?P<end>{IP})','S25'),
 Rule('dhcp_server_id','dhcp_pool',fr'server identifier ip (?P<address>{IP})','S25'),
 Rule('backup_service','root',fr'remote-backup-service (?P<name>{NAME})','S25'),
 Rule('backup_peer','backup_service',fr'peer (?P<address>{IP}) source (?P<source_address>{IP}) port (?P<port>[0-9]{{1,5}})','S25'),
 Rule('backup_profile','root',fr'remote-backup-profile (?P<name>{NAME})','S25'),
 Rule('backup_service_type','backup_profile',r'service-type dhcp-server','S25'),
 Rule('backup_id','backup_profile',fr'backup-id (?P<id>[0-9]{{1,10}}) remote-backup-service (?P<name>{NAME})','S25'),
 Rule('backup_profile_ref','dhcp_pool',fr'remote-backup-profile (?P<name>{NAME})','S25'),
 Rule('backup_hot','backup_profile',r'peer-backup hot','S25'),
 Rule('pim_sm','interface',r'pim sm','S26'),
 Rule('igmp_enable','interface',r'igmp enable','S26'),
 Rule('session_log','root',r'undo info-center session log disable','S21'),
)

# S27-S29: Huawei NE troubleshooting, exact release unverified.
RULES += (
 Rule('traffic_policy','root',fr'traffic policy (?P<name>{NAME})','S27',candidate_only=True),
 Rule('traffic_behavior','root',fr'traffic behavior (?P<name>{NAME})','S27',candidate_only=True),
 Rule('traffic_share_undo','traffic_policy',r'undo share-mode','S27',candidate_only=True),
 Rule('traffic_statistics','traffic_policy',r'statistics enable','S27',candidate_only=True),
 Rule('traffic_classifier_binding','traffic_policy',fr'classifier (?P<classifier>{NAME}) behavior (?P<name>{NAME})','S27',candidate_only=True),
 Rule('traffic_remark','traffic_behavior',r'remark dscp (?P<dscp>ef)','S27',candidate_only=True),
 Rule('nat_instance','root',fr'nat instance (?P<name>{NAME}) id (?P<id>[0-9]{{1,10}})','S28',candidate_only=True),
 Rule('nat_port_range','nat_instance',r'port-range (?P<count>[0-9]{1,10})','S28',candidate_only=True),
 Rule('nat_service_group','nat_instance',r'service-instance-group (?P<id>[0-9]{1,10})','S28',candidate_only=True),
 Rule('nat_address_group','nat_instance',fr'nat address-group (?P<name>{NAME}) group-id (?P<id>[0-9]{{1,10}})','S28',candidate_only=True),
 Rule('nat_section','nat_address_group',fr'section (?P<id>[0-9]{{1,10}}) (?P<address>{IP}) mask (?P<mask>[0-9]{{1,2}})','S28',candidate_only=True),
 Rule('nat_outbound_any','nat_instance',fr'nat outbound any address-group (?P<name>{NAME})','S28',candidate_only=True),
 Rule('bfd_default_peer','root',fr'bfd (?P<name>{NAME}) bind peer-ip default-ip interface (?P<interface>{NAME} {NAME})','S29',candidate_only=True),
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
