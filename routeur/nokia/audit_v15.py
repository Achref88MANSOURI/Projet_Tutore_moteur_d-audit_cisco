"""V1.5 predicates and their configuration dependencies."""
from . import (dcp_resolution, igp_ldp_resolution, management_filter_resolution, qos_broadcast_resolution,
               routing_auth_resolution, snmp_resolution, syslog_resolution, vpls_resolution, vprn_resolution)

SYSLOG_TLS = 'NOK-HARD-SYSLOG-TLS'
STIG_RULES = {
    762: ('management', 'Effective SSH management filtering',
          'Demonstrate a denied SSH source region in a configured management access filter', 'system-security-management-access-filter'),
    842: ('control', 'Configured DCP protection', dcp_resolution.EXPECTED, 'system-security; router; svc-vpls; svc-vprn'),
    844: ('control', 'Route targets on MPLS IP-VPNs', 'Qualify import and export route targets on enabled MPLS IP-VPNs',
          'svc-vprn; policy-options'),
    869: ('control', 'IGP/LDP synchronization configuration',
          'Configure synchronization and its link timer on common active Base links', 'router; router-ospf; router-isis; router-ldp'),
    885: ('control', 'Configured BGP key rollover intervals', routing_auth_resolution.ROLLOVER, 'router-bgp; system-security'),
    909: ('data', 'VPLS mesh SDP configuration',
          'Use mesh SDP bindings for active conventional VPLS pseudowires', 'svc-vpls'),
    910: ('data', 'VPLS broadcast rate limiting', qos_broadcast_resolution.EXPECTED, 'svc-vpls; qos'),
    912: ('control', 'Routing message authentication', routing_auth_resolution.EXPECTED, 'router; svc-vprn; system-security'),
}
LOCAL_RULES = {
    snmp_resolution.AUTH_PRIV: ('management', 'SNMPv3 authentication and privacy',
                                'Require authPriv for configured local SNMPv3 user access', 'system-security-snmp; system-security-user-parameters'),
    snmp_resolution.LEGACY: ('management', 'No configured legacy SNMP communities',
                             'Disallow configured SNMPv1/v2c communities for an enabled agent', 'system-security-snmp; svc-vprn'),
    snmp_resolution.READ_ONLY: ('management', 'SNMP community read-only permissions',
                               'Grant read-only permissions to configured communities', 'system-security-snmp; svc-vprn'),
    snmp_resolution.SOURCES: ('management', 'SNMP community source hosts',
                             'Bind configured communities to populated source host allow-lists', 'system-security-snmp; svc-vprn'),
    SYSLOG_TLS: ('management', 'Syslog TLS with configured trust',
                 'Use an enabled TLS client profile with configured trust for each enabled event Syslog binding',
                 'log; svc-vprn; system-security-tls; system-security-pki'),
}
LOCAL_REMEDIATION = {
    snmp_resolution.AUTH_PRIV: 'Require the privacy level in each VACM context and configure authentication and privacy credentials.',
    snmp_resolution.LEGACY: 'Remove legacy SNMP communities and migrate management clients to authenticated SNMPv3.',
    snmp_resolution.READ_ONLY: 'Grant read-only permissions to the community and remove any writable view.',
    snmp_resolution.SOURCES: 'Bind the community to a source access list containing approved management hosts.',
    SYSLOG_TLS: 'Associate each event Syslog destination with an enabled TLS client profile and an enabled CA trust chain.',
}
DEPENDENCIES = {
    762: ('system/security/management-access-filter', 'system/security/cpm-filter',
          'system/security/ssh/server-admin-state', 'system/security/ssh/listening-port'),
    844: ('service/vprn/admin-state', 'service/vprn/bgp-ipvpn/mpls', 'policy-options/policy-statement',
          'policy-options/community'),
    842: ('router/interface', 'service/vpls/admin-state', 'service/vpls/sap', 'service/vprn/admin-state',
          'service/vprn/interface', 'service/vprn/network-interface', 'system/security/dist-cpu-protection'),
    869: ('router/router-name', 'router/interface', 'router/ldp', 'router/ospf', 'router/ospf3', 'router/isis'),
    885: (routing_auth_resolution.KEYCHAINS, 'router/bgp', 'service/vprn/bgp', 'service/vprn/admin-state'),
    909: ('service/vpls', 'service/sdp'),
    910: ('service/vpls/admin-state', 'service/vpls/sap', 'qos/sap-ingress'),
    912: routing_auth_resolution.DEPENDENCIES,
    SYSLOG_TLS: ('log/log-id', 'log/syslog', 'service/vprn/log/log-id', 'service/vprn/log/syslog',
                 'system/security/tls', 'system/security/pki/ca-profile'),
}
for key in snmp_resolution.RULES:
    DEPENDENCIES[key] = ('system/management-interface/snmp', 'system/security/snmp/community',
                         'system/security/snmp/usm-community', 'service/vprn/snmp')
DEPENDENCIES[snmp_resolution.SOURCES] += ('system/security/snmp/source-access-list',)
DEPENDENCIES[snmp_resolution.READ_ONLY] += ('system/security/snmp/access', 'system/security/snmp/view')
DEPENDENCIES[snmp_resolution.AUTH_PRIV] = ('system/management-interface/snmp', 'system/security/snmp/access',
                                          'system/security/snmp/view', 'system/security/user-params/local-user/user')
CONDITIONAL = {
    snmp_resolution.AUTH_PRIV: 'No configured applicable local SNMPv3 user access',
    844: 'No enabled MPLS IP-VPN VPRN',
    842: 'No qualified Base routed link, VPLS SAP or VPRN attachment requiring DCP assessment',
    869: 'No applicable link jointly configured for IGP and LDP in Base',
    885: 'No configured BGP target using a keychain',
    909: 'No active conventional VPLS SDP binding',
    910: 'No active VPLS SAP',
    912: 'No configured target for a qualified routing authentication mechanism',
    SYSLOG_TLS: 'No enabled event log with a Syslog destination',
    snmp_resolution.READ_ONLY: 'No configured SNMP communities in the applicable scope',
    snmp_resolution.SOURCES: 'No configured SNMP communities in the applicable scope',
}


def evaluate(root, path, findings, redacted, keychains):
    findings[762].extend(management_filter_resolution.evaluate(root, path))
    findings[844].extend(vprn_resolution.evaluate(root, path))
    findings[842].extend(dcp_resolution.evaluate(root, path))
    findings[869].extend(igp_ldp_resolution.evaluate(root, path))
    findings[909].extend(vpls_resolution.evaluate(root, path))
    findings[910].extend(qos_broadcast_resolution.evaluate(root, path))
    findings[912].extend(routing_auth_resolution.evaluate(root, path, redacted, keychains))
    findings[SYSLOG_TLS].extend(syslog_resolution.evaluate(root, path))
    snmp_resolution.evaluate(root, path, findings)
