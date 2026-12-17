"""Verified SR OS 25.7 defaults used by the configuration audit."""

MD_CLI = 'https://documentation.nokia.com/sr/25-7/7750-sr/books/md-cli-command-reference/'
BGP_YANG = ('https://github.com/nokia-steward/7x50_YangModels/blob/master/'
            'latest_sros_25.7/nokia-submodule/nokia-conf-router-bgp.yang')
SYSTEM = MD_CLI + 'system-system_0.html'
ROUTER = MD_CLI + 'router-router_0.html'
SECURITY = 'system/security/'
PASSWORD = SECURITY + 'user-params/local-user/password/'
LOG = MD_CLI + 'log-log_0.html'

# Entries are keyed by schema path. Callers establish keyed list entries and
# presence contexts before invoking the corresponding default.
DEFAULTS = {
    'system/login-control/ssh/inbound-max-sessions': (5, SYSTEM + '#inbound-max-sessions-number'),
    'system/login-control/ssh/outbound-max-sessions': (5, SYSTEM + '#outbound-max-sessions-number'),
    'system/login-control/idle-timeout': ('30', SYSTEM + '#idle-timeout-keyword-number'),
    SECURITY + 'user-params/attempts/lockout': (10, SYSTEM),
    SECURITY + 'user-params/attempts/count': (3, SYSTEM),
    SECURITY + 'user-params/authentication-order/order': (('radius', 'tacplus', 'ldap', 'local'), SYSTEM),
    PASSWORD + 'complexity-rules/minimum-length': (6, SYSTEM + '#minimum-length-number'),
    PASSWORD + 'minimum-change': (5, SYSTEM + '#minimum-change-number'),
    PASSWORD + 'hashing': ('bcrypt', SYSTEM + '#hashing-keyword'),
    SECURITY + 'telnet-server': (False, SYSTEM + '#telnet-server-boolean'),
    SECURITY + 'telnet6-server': (False, SYSTEM + '#telnet6-server-boolean'),
    SECURITY + 'ftp-server': (False, SYSTEM + '#ftp-server-boolean'),
    'system/time/ntp/admin-state': ('disable', SYSTEM),
    'log/log-id/admin-state': ('enable', LOG),
    'log/log-id/time-format': ('utc', LOG),
    'system/security/cpm-filter/default-action': ('accept', SYSTEM),
    'system/security/cpm-filter/ip-filter/admin-state': ('disable', SYSTEM),
    'router/interface/ipv4/allow-directed-broadcasts': (False, ROUTER),
    'service/vprn/interface/ipv4/allow-directed-broadcasts': (False, MD_CLI + 'service-service_0.html'),
    'router/bgp/enforce-first-as': (False, BGP_YANG),
    'router/bgp/family/ipv4': (True, BGP_YANG),
    'router/bgp/family/ipv6': (False, BGP_YANG),
    **{f'router/bgp/{level}/family/{family}': (False, BGP_YANG)
       for level in ('group','neighbor') for family in ('ipv4','ipv6')},
    'router/bgp/group/prefix-limit/log-only': (False, BGP_YANG),
    'router/bgp/neighbor/prefix-limit/log-only': (False, BGP_YANG),
    'router/rsvp/msg-pacing/max-burst': (650, ROUTER),
    'router/rsvp/msg-pacing/period': (100, ROUTER),
    'router/ipv6/router-advertisement/interface/current-hop-limit': (64, ROUTER),
    'router/ldp/interface-parameters/ipv4/transport-address': ('system', ROUTER),
    'router/ldp/interface-parameters/ipv6/transport-address': ('system', ROUTER),
    **{f'router/{protocol}/shortcut-{direction}-ttl-propagate': (True, ROUTER)
       for protocol in ('mpls', 'ldp') for direction in ('local', 'transit')},
}

# Management defaults qualified in the SR OS 25.7 MD-CLI reference.
DEFAULTS.update({
    SECURITY + 'ssh/server-admin-state': ('enable', SYSTEM + '#server-admin-state-keyword'),
    SECURITY + 'ssh/permit-empty-passwords': (True, SYSTEM + '#permit-empty-passwords-boolean'),
    SECURITY + 'ssh/listening-port': (22, SYSTEM + '#listening-port-number_2'),
    **{SECURITY + f'management-access-filter/{family}/{leaf}': (value, SYSTEM)
       for family in ('ip-filter', 'ipv6-filter') for leaf, value in
       (('admin-state', 'enable'), ('default-action', 'ignore-match'), ('entry/action', 'ignore-match'))},
    SECURITY + 'user-params/local-user/user/restricted-to-home': (True, SYSTEM + '#restricted-to-home-boolean'),
    **{SECURITY + f'user-params/local-user/user/access/{mode}': (False, SYSTEM)
       for mode in ('console', 'console-port-cli', 'ssh-cli', 'telnet-cli', 'ftp', 'scp-sftp',
                    'bluetooth', 'grpc', 'netconf')},
    **{SECURITY + f'aaa/remote-servers/{method}/admin-state': ('enable', SYSTEM)
       for method in ('radius', 'tacplus', 'ldap')},
    **{SECURITY + f'aaa/remote-servers/{method}/interactive-authentication': (False, SYSTEM)
       for method in ('radius', 'tacplus')},
    SECURITY + 'aaa/remote-servers/radius/accounting': (False, SYSTEM),
    SECURITY + 'aaa/remote-servers/radius/authorization': (False, SYSTEM),
    SECURITY + 'aaa/remote-servers/tacplus/accounting/record-type': ('stop-only', SYSTEM),
    SECURITY + 'aaa/remote-servers/tacplus/authorization/use-priv-lvl': (False, SYSTEM),
    'service/vprn/admin-state': ('disable', MD_CLI + 'service-service_0.html'),
    **{f'service/vprn/{kind}/admin-state': ('enable', MD_CLI + 'service-service_0.html')
       for kind in ('interface', 'interface/sap', 'network-interface')},
    'service/vprn/bgp-ipvpn/mpls/admin-state': ('disable', MD_CLI + 'service-service_0.html'),
    'service/vprn/log/log-id/admin-state': ('enable', MD_CLI + 'service-service_0.html'),
    SECURITY + 'tls/client-tls-profile/admin-state': ('disable', SYSTEM),
    SECURITY + 'pki/ca-profile/admin-state': ('disable', SYSTEM),
    'system/management-interface/snmp/admin-state': ('enable', SYSTEM),
    'service/vprn/snmp/access': (False, MD_CLI + 'service-service_0.html'),
    SECURITY + 'snmp/community/version': ('both', SYSTEM),
    SECURITY + 'user-params/local-user/user/access/snmp': (False, SYSTEM),
    'service/vprn/snmp/community/version': ('both', MD_CLI + 'service-service_0.html'),
    'router/ldp/admin-state': ('enable', ROUTER),
    'router/ldp/interface-parameters/interface/admin-state': ('enable', ROUTER),
    **{f'router/ldp/interface-parameters/interface/{family}/admin-state': ('enable', ROUTER)
       for family in ('ipv4', 'ipv6')},
    **{f'router/{protocol}/{leaf}': (value, ROUTER)
       for protocol in ('ospf', 'ospf3', 'isis') for leaf, value in (('admin-state', 'disable'), ('ldp-sync', True))},
    'router/ospf/area/interface/admin-state': ('enable', ROUTER),
    'router/ospf3/area/interface/admin-state': ('enable', ROUTER),
    'router/isis/interface/admin-state': ('enable', ROUTER),
    'router/isis/interface/passive': (False, ROUTER),
    **{f'{scope}/bgp/{child}/ebgp-default-reject-policy/{direction}': (True, source)
       for scope, source in (('router', BGP_YANG), ('service/vprn', MD_CLI + 'service-service_0.html'))
       for child in ('group', 'neighbor') for direction in ('import', 'export')},
    'service/vpls/admin-state': ('disable', MD_CLI + 'service-service_0.html'),
    **{f'service/vpls/{kind}/admin-state': ('enable', MD_CLI + 'service-service_0.html')
       for kind in ('mesh-sdp', 'spoke-sdp', 'sap')},
})
