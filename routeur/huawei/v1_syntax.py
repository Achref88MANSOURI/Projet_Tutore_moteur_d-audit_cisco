"""Explicit VRP forms added for the V1 audit path.

These groups use the same physical-row and ancestry checks as the base templates.
Only bounded tokens are captured. Secret slots are removed in ttp_engine.
"""
from collections import defaultdict
from functools import lru_cache
import re

from .catalog import Rule
from . import v2_syntax

# One entry per typed declaration. Multiple rows in a group are alternate forms.
FORMS = """
weak_disable root crypto weak-algorithm disable
weak_enable root undo crypto weak-algorithm disable
telnet6_enable root telnet ipv6 server enable
console_auth console authentication-mode {mode:aaa|password}
console_off console shutdown
console_on console undo shutdown
ftp_disable root undo ftp server
ftp6_enable root ftp ipv6 server enable
ftp6_disable root undo ftp ipv6 server
usm_inline root snmp-agent usm-user v3 {name} {group} authentication-mode {auth:usm_auth} {discard_secret}
usm_inline root snmp-agent usm-user v3 {name} {group} authentication-mode {auth:usm_auth} {discard_secret} privacy-mode {privacy:usm_privacy} {discard_privacy}
ssl_policy root ssl policy {name}
loghost_tls root info-center loghost {address} transport tcp ssl-policy {name}
loghost_udp root info-center loghost {address} transport udp
loghost_options root info-center loghost {address} {options:log_options}
loghost_source root info-center loghost source {name:interface}
loghost_source_port root info-center loghost source-port {port:n}
log_channel root info-center channel {id:channel_id} name {name}
log_selector root info-center source {name} channel {channel} log level {severity:emergency|alert|critical|error|warning|notification|informational|debugging}
log_selector root info-center source {name} channel {channel} log state {state:on|off}
log_selector root info-center source {name} channel {channel} log state {state:on|off} level {severity:emergency|alert|critical|error|warning|notification|informational|debugging}
log_selector root info-center source {name} channel {channel} log level {severity:emergency|alert|critical|error|warning|notification|informational|debugging} state {state:on|off}
snmp_mib_view root snmp-agent mib-view {mode:included|excluded} {name} {subtree}
snmp_listen_all root snmp-agent protocol source-status all-interface
ntp_key_extra root ntp-service authentication-keyid {id:n} authentication-mode {algorithm:md5|aes-128-cmac|aes-256-cmac} {discard_secret}
ntp_key_extra root ntp-service authentication-keyid {id:n} authentication-mode {algorithm:md5|aes-128-cmac|aes-256-cmac} cipher {discard_secret}
ntp_listen_all root ntp-service server source-interface all enable
ntp_auth_off root undo ntp-service authentication enable
ntp_peer_acl root ntp-service access peer {id:n}
ntp_aux_acl root ntp-service access {mode:query|server|synchronization|limited} {id:n}
ntp_discard root ntp-service discard min-interval {minimum:n} avg-interval {average:n}
ntp_discard root ntp-service discard avg-interval {average:n} min-interval {minimum:n}
ntp_discard root ntp-service discard min-interval {minimum:n}
ntp_discard root ntp-service discard avg-interval {average:n}
ntp_kod root ntp-service kod-enable
usm_block_on root undo snmp-agent blacklist user-block disable
usm_block_off root snmp-agent blacklist user-block disable
usm_failures root snmp-agent blacklist user-block failed-times {count:n} period {window:n}
usm_lock root snmp-agent blacklist user-block reactive {count:n}
usm_password_min root snmp-agent password min-length {count:n}
netconf_ssh root snetconf {family:ipv4|ipv6} server enable
netconf_view root netconf
netconf_port netconf_view protocol inbound ssh port 830
netconf_port netconf_view protocol inbound ssh {family:ipv4|ipv6} port 830
bgp_multicast bgp ipv4-family multicast
mbgp_limit bgp_family peer {address} route-limit {count:n}
mbgp_limit bgp_family peer {address} route-limit {count:n} {percent:n}
mbgp_limit bgp_family peer {address} route-limit {count:n} {mode:alert-only|idle-forever}
mbgp_limit bgp_family peer {address} route-limit {count:n} {percent:n} {mode:alert-only|idle-forever}
mbgp_limit bgp_family peer {address} route-limit {count:n} idle-timeout {minutes:n}
mbgp_limit bgp_family peer {address} route-limit {count:n} {percent:n} idle-timeout {minutes:n}
mbgp_import bgp_family peer {address} filter-policy {id:n} import
mbgp_export bgp_family peer {address} filter-policy {id:n} export
dcn interface dcn
dcn_off interface undo dcn
dcn_auth interface dcn ospf authentication-mode {mode:null|md5|hmac-md5|hmac-sha256|simple}
dcn_auth interface dcn ospf authentication-mode {mode:md5|hmac-md5|hmac-sha256} {id:n} {discard_secret}
dcn_auth interface dcn ospf authentication-mode {mode:md5|hmac-md5|hmac-sha256} {id:n} {encoding:plain|cipher} {discard_secret}
dcn_auth interface dcn ospf authentication-mode {mode:simple} {discard_secret}
dcn_auth interface dcn ospf authentication-mode {mode:simple} {encoding:plain|cipher} {discard_secret}
pim_neighbor interface pim neighbor-policy {id:n}
pim_join interface pim join-policy {id:n}
pim_view root pim
pim_rp pim_view static-rp {address}
pim_rp pim_view static-rp {address} {id:n}
pim_rp pim_view static-rp {address} {preference:preferred}
pim_rp pim_view static-rp {address} {id:n} {preference:preferred}
pim_rp pim_view static-rp {address} acl-name {name}
pim_rp pim_view static-rp {address} acl-name {name} {preference:preferred}
pim_register pim_view register-policy {id:n}
msdp_view root msdp
msdp_peer msdp_view peer {address} connect-interface {name:interface}
msdp_import msdp_view peer {address} sa-policy import acl {id:n}
msdp_export msdp_view peer {address} sa-policy export acl {id:n}
msdp_limit msdp_view peer {address} sa-cache-maximum {count:n}
igmp_policy interface igmp group-policy {id:n}
mld_on interface mld enable
mld_policy interface mld group-policy {id:n}
acl6 root acl ipv6 {id:n}
acl6 root acl ipv6 number {id:n}
acl6_rule acl6 rule {action:permit|deny}
acl6_rule acl6 rule {id:n} {action:permit|deny}
acl6_rule acl6 rule {action:permit|deny} source {source6} {length:n}
acl6_rule acl6 rule {id:n} {action:permit|deny} source {source6} {length:n}
acl_advanced_source acl rule {id:n} {action:permit|deny} ip source {address} {wildcard}
acl_advanced_any acl rule {id:n} {action:permit|deny} ip source any
acl_advanced_any acl rule {id:n} {action:permit|deny} ip
acl_advanced_any acl rule {action:permit|deny} ip
acl_advanced_any acl rule {action:permit|deny} ip source any
acl_advanced_pair acl rule {id:n} permit ip source {address} {wildcard} destination {destination4} {destination_mask}
ospf_export ospf filter-policy acl {id:n} export
bgp_export bgp_family filter-policy acl {id:n} export
cpu_policy root cpu-defend policy {name}
cpu_white cpu_policy whitelist acl {id:n}
cpu_black cpu_policy blacklist acl {id:n}
cpu_flow cpu_policy user-defined-flow {flow:n} acl {id:n}
traffic_in interface traffic-policy {name} inbound
traffic_shared root traffic policy {name} share-mode
traffic_share_on traffic_policy share-mode
traffic_pair traffic_policy classifier {classifier} behavior {name} precedence {precedence:n}
traffic_class root traffic classifier {name} operator {operator:and|or}
traffic_class_acl traffic_class if-match acl {id:n}
traffic_permit traffic_behavior permit
traffic_deny traffic_behavior deny
arp_cap root arp broadcast-send maximum {count:n}
arp_cap_local interface arp broadcast-send maximum {count:n}
arp_age interface arp expire-time {count:n}
arp_proxy_on interface arp-proxy enable
arp_proxy_off interface undo arp-proxy enable
ospf_static_import ospf import-route static
stp_guard interface stp {guard:root-protection|loop-protection}
stp_off interface stp disable
stp_global_on root stp enable
vlan_batch root vlan batch {vlans:vlan_list}
vsi_static root vsi {name} static
vsi_limit vsi_static mac-limit maximum {count:n} rate {rate:n}
ra_hops root ipv6 nd hop-limit {count:n}
ra_on interface undo ipv6 nd ra halt
ra_off interface ipv6 nd ra halt
ra_interval interface ipv6 nd ra {kind:min-interval|max-interval|router-lifetime} {count:n}
ra_prefix_default interface ipv6 nd ra prefix default no-advertise
ra_prefix interface ipv6 nd ra prefix {source6} {length:n} {valid:n} {preferred:n}
ra_prefix interface ipv6 nd ra prefix {source6} {length:n} {valid:n} {preferred:n} {flag:no-autoconfig|off-link}
ra_prefix interface ipv6 nd ra prefix {source6} {length:n} {valid:n} {preferred:n} {flags:ra_flags}
dad_attempts interface ipv6 nd dad attempts {count:n}
send_on interface ipv6 nd security strict
send_off interface undo ipv6 nd security strict
ipv4_reassembly root ipv4 reassembling timeout {count:n}
tcp_min root tcp min-mss {count:n}
tcp_max root tcp max-mss {count:n}
nd_neighbors interface ipv6 nd neighbor-limit {count:n}
nd_rate interface ipv6 nd {kind:na|ns|ra|rs} anti-attack rate-limit {count:n}
nd_rate_global root ipv6 nd {kind:na|ns|ra|rs} anti-attack rate-limit {count:n}
dad_rate root ipv6 nd dad detect rate-limit {count:n}
dad_off root ipv6 nd dad detect disable
route_header root ipv6 extension-header routing routing-type {code:code} {action:permit|deny}
route_header_local interface ipv6 extension-header routing routing-type {code:code} {action:permit|deny}
hop_header root ipv6 extension-header hop-by-hop option-code {code:code} {action:permit|deny}
hop_header_local interface ipv6 extension-header hop-by-hop option-code {code:code} {action:permit|deny}
dest_header root ipv6 extension-header destination option-code {code:code} {action:permit|deny}
dest_header_local interface ipv6 extension-header destination option-code {code:code} {action:permit|deny}
send_key interface ipv6 nd security key-length minimum {minimum:n}
send_key interface ipv6 nd security key-length maximum {maximum:n}
send_key interface ipv6 nd security key-length minimum {minimum:n} maximum {maximum:n}
send_key interface ipv6 nd security key-length maximum {maximum:n} minimum {minimum:n}
"""

TOKEN = re.compile(r'\{(\w+)(?::([^}]+))?\}')
PATTERNS = {'n': r'[0-9]{1,10}', 'channel_id': r'[0-9]',
            'interface': r'[A-Za-z][A-Za-z-]*(?: )?[0-9][A-Za-z0-9./:-]*',
            'ra_flags': r'no-autoconfig +off-link',
            'code': r'(?:all|[0-9]{1,3})',
            'vlan_list': r'[0-9]{1,4}(?: +to +[0-9]{1,4})?(?: +[0-9]{1,4}(?: +to +[0-9]{1,4})?){0,9}',
            'usm_auth': r'(?:md5|sha|sha2-224|sha2-256|sha2-384|sha2-512)',
            'usm_privacy': r'(?:des56|3des168|aes128|aes192|aes256)'}
NAME = r'[A-Za-z0-9_.:/@-]{1,128}'
SECRET_FIELDS = {'discard_secret', 'discard_privacy'}
LOG_OPTIONS = {
    'channel': NAME, 'vpn-instance': NAME, 'source-ip': r'[0-9.]{7,15}',
    'facility': r'local[0-7]', 'level': r'[0-7]', 'port': r'[0-9]{1,5}',
    'transport': r'(?:udp|tcp)', 'ssl-policy': NAME, 'version': 'rfc6587',
    'verify-dns-name': r'[A-Za-z0-9.-]{1,253}',
    'local-time': None, 'utc': None, 'public-net': None, 'security': None,
}
_LOG_OPTION = '(?:' + '|'.join(key + (' +' + pattern if pattern else '')
                               for key, pattern in LOG_OPTIONS.items()) + ')'
PATTERNS['log_options'] = (
    rf'(?!(?:transport +udp|transport +tcp +ssl-policy +{NAME})(?: +VRPEND|$))'
    + _LOG_OPTION + '(?: +' + _LOG_OPTION + '){0,11}'
)


PATTERNS.update(v2_syntax.PATTERNS)
PATTERNS['extended_log'] = (_LOG_OPTION + '(?: +' + _LOG_OPTION + '){0,11}').replace(
    r'[0-9.]{7,15}', r'[0-9A-Fa-f.:]{2,45}')


def field_pattern(field, domain):
    if domain:
        return PATTERNS.get(domain, '(?:' + '|'.join(map(re.escape, domain.split('|'))) + ')')
    if field in SECRET_FIELDS:
        return r'[^ ]+'
    if field in {'address', 'source6', 'destination4', 'destination_mask', 'wildcard'}:
        return r'[0-9A-Fa-f.:]{1,45}'
    return NAME


@lru_cache(maxsize=1)
def capture_domains():
    domains = defaultdict(list)
    for row in (FORMS + v2_syntax.FORMS.lstrip()).strip().splitlines():
        name, _, form = row.split(' ', 2)
        domains['v1_' + name].append({
            field: re.compile(field_pattern(field, domain))
            for field, domain in TOKEN.findall(form) if field not in SECRET_FIELDS
        })
    return domains


def validate_captures(command, captures):
    """Validate fields already extracted by TTP. Never match a CLI line here."""
    if not any(set(captures) == set(form) and all(form[key].fullmatch(value)
               for key, value in captures.items()) for form in capture_domains()[command]):
        raise ValueError('CAPTURE_DOMAIN')


@lru_cache(maxsize=2)
def audit_template(v2=False):
    groups = defaultdict(list)
    rules, dispatch, variables = {}, defaultdict(set), {}
    forms = FORMS + v2_syntax.FORMS.lstrip() if v2 else FORMS
    for row in forms.strip().splitlines():
        key, context, form = row.split(' ', 2)
        key = 'v1_' + key
        context = 'v1_' + context if context in {
            'netconf_view', 'pim_view', 'msdp_view', 'acl6', 'cpu_policy',
            'traffic_class', 'vsi_static',
        } else context
        rules[key] = Rule(key, context, 'Huawei NetEngine V2' if v2 else 'Huawei Audit Control Catalog V1.0')
        first = form.split()[0]
        enumeration = TOKEN.fullmatch(first)
        if enumeration and enumeration.group(2) and '|' in enumeration.group(2):
            for literal in enumeration.group(2).split('|'):
                dispatch[literal].add(context)
        else:
            dispatch[first].add(context)

        def capture(match):
            field, pattern = match.groups()
            pattern = field_pattern(field, pattern)
            name = variables.setdefault(pattern, f'V1_PATTERN_{len(variables)}')
            return '{{ ' + field + ' | re("' + name + '") }}'

        def render(token):
            if TOKEN.fullmatch(token):
                return TOKEN.sub(capture, token)
            if any(char.isdecimal() for char in token):
                # TTP 0.10 generalizes digits in template literals. Make
                # these tokens uncaptured patterns with exact spelling.
                pattern = re.escape(token)
                name = variables.setdefault(pattern, f'V1_PATTERN_{len(variables)}')
                return '{{ ignore("' + name + '") }}'
            return token

        groups[key].append(' '.join((
            'VRPROW', render(context), '{{ row_id | re("[0-9]+") }}',
            *(render(token) for token in form.split()), 'VRPEND',
        )))
    source = '\n'.join(
        f'<group name="{key}*" method="table">\n' + '\n'.join(rows) + '\n</group>'
        for key, rows in groups.items()
    )
    definitions = '\n'.join(f'{name} = {pattern!r}' for pattern, name in variables.items())
    return rules, dispatch, f'<vars>\n{definitions}\n</vars>\n{source}'
