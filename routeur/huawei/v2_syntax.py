"""Additional bounded TTP forms for the autonomous NetEngine profile."""
import re
from ipaddress import IPv6Address, ip_network

FORMS = """
group_link command_group interface {selector:link_selector}
dcn_global_off root undo dcn
dcn_global root dcn
nd_miss root ipv6 nd miss anti-attack rate-limit {count:n}
arp_static root arp static {address} {mac:mac}
snmp_off root undo snmp-agent
snmp_port root snmp-agent udp-port {port:n}
snmp_group_acl root snmp-agent group v3 {name} {security:privacy|authentication|noauthentication} acl {id:n}
snmp_group_acl root snmp-agent group v3 {name} {security:privacy|authentication|noauthentication} read-view {read_view} acl {id:n}
snmp_local root snmp-agent local-user v3 {name} authentication-mode {auth:usm_auth} privacy-mode {privacy:usm_privacy}
snmp_local root snmp-agent local-user v3 {name} authentication-mode {auth:usm_auth} cipher {discard_secret} privacy-mode {privacy:usm_privacy} cipher {discard_privacy}
snmp_local_service aaa local-user {name} service-type snmp
services aaa local-user {name} service-type {service:services}
acl_label acl description {text:label}
acl_terminal acl rule {action:permit|deny}
acl_named root acl name {name} number {id:n}
acl_ssh_name root ssh server acl name {name}
acl_vty_name vty acl name {name} inbound
vty_off vty undo shell
vty_on vty shell
vty_password vty set authentication password cipher {discard_secret}
snetconf_off root undo snetconf server enable
ssh_family root {service:stelnet|sftp} {family:ipv4|ipv6} server enable
ssh_family_off root undo {service:stelnet|sftp|snetconf} {family:ipv4|ipv6} server enable
netconf_off netconf_view undo protocol inbound ssh port {port:n}
netconf_off netconf_view undo protocol inbound ssh {family:ipv4|ipv6} port {port:n}
ntp_named root ntp-service access {mode:peer|query|server|synchronization|limited} acl-name {name}
ntp6_access root ntp-service access {mode:peer|query|server|synchronization|limited} ipv6 {id:n}
ntp6_access root ntp-service access {mode:peer|query|server|synchronization|limited} ipv6 acl6-name {name}
acl6_named root acl ipv6 name {name} number {id:n}
sftp_off root undo sftp server enable
ssh6_all root ssh ipv6 server-source all-interface
ssh6_source root ssh ipv6 server-source -i {name:interface}
ssh6_acl root ssh ipv6 server acl {id:n}
ssh_auth root ssh user {name} authentication-type {mode:all|ecc|dsa|password-rsa|password-ecc}
netconf_custom netconf_view protocol inbound ssh port {port:custom}
netconf_custom netconf_view protocol inbound ssh {family:ipv4|ipv6} port {port:custom}
client_cipher root ssh client cipher {algorithms:ciphers}
client_mac root ssh client hmac {algorithms:macs}
client_pub root ssh client publickey {algorithms:pubs}
client_kex root ssh client key-exchange {algorithms:kex}
log6 root info-center loghost ipv6 {host6}
log6 root info-center loghost ipv6 {host6} {options:extended_log}
log_dns root info-center loghost domain {domain:dns}
log_dns root info-center loghost domain {domain:dns} {options:extended_log}
ntp_vpn root ntp-service unicast-server vpn-instance {vpn_instance} {address}
ntp_vpn root ntp-service unicast-server vpn-instance {vpn_instance} {address} authentication-keyid {id:n}
ntp_peer root ntp-service unicast-peer {address}
ntp_peer root ntp-service unicast-peer {address} authentication-keyid {id:n}
ntp_all_off root undo ntp-service server source-interface all enable
bgp_peer_off bgp_family undo peer {address} enable
bgp_network bgp_family network {address} {mask}
bgp_static bgp_vpn import-route static
prefix root ip ip-prefix {name} index {index:n} {action:permit|deny} {address} {length:n}
prefix root ip ip-prefix {name} index {index:n} {action:permit|deny} {address} {length:n} greater-equal {ge:n}
prefix root ip ip-prefix {name} index {index:n} {action:permit|deny} {address} {length:n} less-equal {le:n}
prefix root ip ip-prefix {name} index {index:n} {action:permit|deny} {address} {length:n} greater-equal {ge:n} less-equal {le:n}
ospf_export_prefix ospf filter-policy ip-prefix {name} export
bgp_import_prefix bgp_family filter-policy ip-prefix {name} import
bgp_import bgp_family filter-policy acl {id:n} import
policy_acl route_policy if-match acl {id:n}
ospf_import ospf import-route {mode:direct|bgp|isis}
ospf_import_policy ospf import-route {mode:direct|static|bgp|isis} route-policy {name}
bgp_prefix bgp_family peer {address} ip-prefix {name} {direction:import|export}
bgp_export_prefix bgp_family filter-policy ip-prefix {name} export
vlan_desc vlan description {text:label}
route_vpn root ip route-static vpn-instance {vpn_instance} {address} {mask} {next_hop}
route_pref root ip route-static {address} {mask} {next_hop} preference {preference:n}
route6 root ipv6 route-static {host6} {length:n} {hop6}
route6 root ipv6 route-static {host6} {length:n} {hop6} preference {preference:n}
stp_global_off root stp disable
info_off root undo info-center enable
"""

# Management R023 supports a single access level with both ACL families.
for v4 in ('{id:n}', 'acl-name {name}'):
    for v6 in ('ipv6 {id6:n}', 'ipv6 acl6-name {name6}'):
        for pair in (v4+' '+v6,v6+' '+v4):
            FORMS += 'ntp_dual root ntp-service access {mode:peer|query|server|synchronization|limited} '+pair+'\n'

PATTERNS = {
    'link_selector': r'(?:[A-Za-z][A-Za-z0-9./:-]{0,127}|\x3c[A-Za-z][A-Za-z0-9./:-]{0,125}\x3e)',
    'label': r'[a-zA-Z0-9_.:/ -]{1,128}',
    'mac': r'[A-Fa-f0-9]{4}(?:-[A-Fa-f0-9]{4}){2}',
    'dns': r'[a-zA-Z0-9.-]{1,253}',
    'custom': r'(?!830 )[0-9]{1,5}',
    'services': r'(?:ftp|terminal|http|ppp|(?:ssh|ftp|terminal|telnet|snmp|http)(?: +(?:ssh|ftp|terminal|telnet|snmp|http)){1,5})',
}
CRYPTO = {
    'ciphers': r'aes(?:128|192|256)_(?:ctr|cbc)|aes(?:128|256)_gcm|3des_cbc|des_cbc|arcfour128|arcfour256|blowfish_cbc|sm4_cbc|sm4_gcm',
    'macs': r'sha2_(?:256|512)|md5|sha1|sha1_96|md5_96',
    'pubs': r'rsa_sha2_(?:256|512)|rsa|ecc|dsa',
    'kex': r'dh_group_exchange_sha(?:256|1)|dh_group16_sha512|dh_group14_sha(?:1|256)|dh_group1_sha1|ecdh_sha2_nistp(?:256|384|521)',
}
for key, pattern in CRYPTO.items():
    PATTERNS[key] = f'(?:{pattern})(?:[ ]+(?:{pattern})){{0,15}}'


def management_template(source):
    """Use the extended lexical vocabulary only in the V2 transaction."""
    for number, field in enumerate(('ciphers', 'macs', 'kex', 'pubs'), 19):
        source = re.sub(rf'(?m)^R_{number} = .*$', f'R_{number} = "{PATTERNS[field]}"', source)
    return source


def typed_extra(key, args):
    from .catalog import loghost_options, prefix_length
    from ipaddress import IPv4Address
    if 'id6' in args:
        args['id6'] = int(args['id6'])
    if key in ('v1_log6', 'v1_log_dns'):
        if 'options' in args:
            args.update(loghost_options(args.pop('options'), ipv6=key == 'v1_log6'))
        if key == 'v1_log6':
            args['address'] = str(IPv6Address(args.pop('host6')))
        else:
            if 'source_ip' in args:
                raise ValueError('DNS_SOURCE_IP')
            args['domain'] = args['domain'].lower().rstrip('.')
    if 'mask' in args:
        args['length'] = prefix_length(args.pop('mask'))
    if key in ('v1_route_pref', 'v1_route_vpn', 'v1_prefix', 'v1_bgp_network'):
        ip_network(f"{args['address']}/{args['length']}", strict=True)
        if 'next_hop' in args:
            args['next_hop'] = str(IPv4Address(args['next_hop']))
    if key == 'v1_prefix':
        for field in ('ge','le'):
            if field in args:
                args[field] = int(args[field])
        if not args['length'] <= args.get('ge',args['length']) <= args.get('le',32) <= 32:
            raise ValueError('PREFIX_RANGE')
    if key == 'v1_route6':
        ip_network(f"{args['host6']}/{args['length']}", strict=True)
        args['hop6'] = str(IPv6Address(args['hop6']))
    if key == 'v1_ra_hops' and args['count'] > 255:
        raise ValueError('HOP_LIMIT')
    if key == 'v1_ipv4_reassembly' and not 5 <= args['count'] <= 120:
        raise ValueError('REASSEMBLY_DOMAIN')
    if key.startswith('v1_ntp_') and 'id' in args and not 1 <= args['id'] <= 4294967295:
        raise ValueError('KEY_ID')
