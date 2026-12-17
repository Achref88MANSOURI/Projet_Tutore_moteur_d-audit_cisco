"""Dependencies of the static predicates and impact of structural anomalies."""

from . import audit_v14, audit_v15

DEPENDENCIES = {
    760: ('system/login-control/ssh',),
    763: ('system/security/user-params/attempts',),
    764: ('system/login-control/pre-login-message',),
    765: ('log/log-id',),
    768: ('system/security/telnet-server', 'system/security/telnet6-server', 'system/security/ftp-server'),
    769: ('system/security/user-params/local-user/user',),
    770: ('system/security/user-params/local-user/password/complexity-rules/minimum-length',),
    771: ('system/security/user-params/local-user/password/complexity-rules/required',),
    772: ('system/security/user-params/local-user/password/minimum-change',),
    773: ('system/security/user-params/local-user/password/hashing',),
    775: ('system/login-control/idle-timeout',),
    778: ('log/log-id',),
    779: ('log/syslog',),
    780: ('system/security/user-params/local-user/user',),
    781: ('system/time/ntp', 'system/security/keychains'),
    782: ('system/security/ssh/server-mac-list-v2', 'system/security/ssh/client-mac-list-v2'),
    784: ('log/log-id', 'log/syslog'),
    785: ('system/security/user-params/authentication-order', 'system/security/aaa/remote-servers'),
    788: ('log/log-id', 'log/syslog'),
    791: ('system/transmission-profile', 'system/security/pki/ca-profile'),
    794: ('system/time/ntp',),
    825: ('service/vpls',),
    827: ('router/bgp', 'router/autonomous-system', 'router/confederation',
          'service/vprn/bgp', 'service/vprn/autonomous-system', 'service/vprn/confederation'),
    831: ('router/msdp', 'router/interface', 'service/vprn/msdp', 'service/vprn/interface',
          'service/vprn/network-interface'),
    832: ('router/ldp', 'router/interface', 'service/vprn/ldp', 'service/vprn/interface', 'service/vpls', 'service/sdp'),
    834: ('router/msdp', 'router/router-name'),
    841: ('system/security/cpm-filter',),
    849: ('router/ipv6/router-advertisement', 'router/router-name'),
    854: ('router/mpls', 'service/vprn/mpls', 'router/ldp', 'service/vprn/ldp'),
    857: ('router/igmp', 'router/mld'),
    858: ('router/pim',),
    860: ('router/rsvp', 'service/vprn/rsvp'),
    874: ('router/msdp', 'service/vprn/msdp'),
    878: ('router/ldp', 'service/vprn/ldp', 'system/security/keychains', 'service/vpls', 'service/sdp'),
    882: ('service/vpls',),
    891: ('system/security/cpm-filter/ip-filter',),
    898: ('filter', 'router/interface', 'service/vprn/interface', 'service/vprn/network-interface',
          'service/vpls/sap', 'service/epipe/sap', 'service/ies/interface'),
    899: ('router/interface', 'service/vprn/interface', 'service/vprn/network-interface'),
    902: ('router/interface', 'router/router-name', 'service/vprn/interface', 'service/vprn/network-interface'),
}
DEPENDENCIES[830] = DEPENDENCIES[827] + ('router/interface', 'service/vprn/interface', 'service/vprn/network-interface')
DEPENDENCIES[856] = DEPENDENCIES[890] = DEPENDENCIES[827]
DEPENDENCIES.update(audit_v14.DEPENDENCIES)
DEPENDENCIES.update(audit_v15.DEPENDENCIES)

# Scope of the existing static predicates. Mandatory targets remain applicable
# when absent. Operational and topology-dependent branches may still require review.
MANDATORY_TARGET = {
    765: 'At least one enabled audit stream with a configured destination is required',
    769: 'A local last-resort account candidate is required',
    781: 'Required NTP authentication configuration is absent',
    785: 'Two distinct primary authentication servers are required',
    794: 'The mandatory NTP configuration is absent',
    841: 'The mandatory receive-path protection is absent',
    891: 'The mandatory fragmented ICMP receive-path protection is absent',
}
# Absence of these objects establishes inapplicability of the static subset.
CONDITIONAL_TARGET = {
    778: 'No configured log policy in the timestamp subset',
    779: 'No configured Syslog destination in the timestamp subset',
    780: 'No configured SNMP user in the audited local account inventory',
    791: 'No CA profile in the audited PKI inventory',
    825: 'No VPLS bridge domain',
    827: 'No applicable eBGP peer in the qualified inventory',
    830: 'No applicable iBGP peer in the qualified inventory',
    831: 'No configured MSDP peer',
    832: 'No configured LDP instance',
    834: 'No configured Base MSDP peer',
    849: 'No configured IPv6 Router Advertisement interface in Base',
    854: 'No configured MPLS or LDP shortcut scope',
    856: 'No applicable eBGP peer in the qualified inventory',
    857: 'No configured IGMP or MLD routed interface',
    858: 'No configured PIM instance',
    860: 'No configured RSVP instance',
    874: 'No configured MSDP peer',
    878: 'No configured targeted LDP PE scope in the audited inventory',
    882: 'No VPLS bridge domain',
    890: 'No applicable eBGP peer in the qualified inventory',
    898: 'No explicit drop entry or unresolved applied filter in the audited scope',
    899: 'No configured IPv6 interface address in the audited inventory',
    902: 'No applicable IP interface in the audited inventory',
}

BLOCKING_CODES = {'GROUP_INHERITANCE_UNRESOLVED', 'AMBIGUOUS_NAMESPACE_ALIAS', 'AMBIGUOUS_MEMBER',
                  'DUPLICATE_LIST_IDENTITY', 'EXPECTED_LIST_SHAPE', 'EXPECTED_LIST_ENTRY_OBJECT',
                  'EXPECTED_CONTAINER_SHAPE', 'INVALID_LIST_IDENTITY'}
CONDITIONAL_TARGET.update(audit_v14.CONDITIONAL)
CONDITIONAL_TARGET.update(audit_v15.CONDITIONAL)

# A sibling at one of these boundaries cannot change the target's result.
# Malformed shared definitions still block the checks that depend on them.
LOCAL_TARGETS = {
    766: (('system', 'security', 'user-params', 'local-user', 'user'),),
    779: (('log', 'syslog'),),
    780: (('system', 'security', 'user-params', 'local-user', 'user'),),
    825: (('service', 'vpls'),),
    842: (('service', 'vpls'), ('service', 'vpls', 'sap'), ('router', 'interface'),
          ('service', 'vprn'), ('service', 'vprn', 'interface'), ('service', 'vprn', 'interface', 'sap'),
          ('service', 'vprn', 'network-interface')),
    901: (('service', 'vprn'),),
    910: (('service', 'vpls'), ('service', 'vpls', 'sap')),
}


def pointer_parts(path):
    return tuple(part.replace('~1', '/').replace('~0', '~').removeprefix('nokia-conf:')
                 for part in path.split('/')[2:])


def impacted_rules(diagnostics):
    impacts = {}
    for diagnostic in diagnostics:
        code = diagnostic['code']
        if code not in BLOCKING_CODES:
            continue
        for path in diagnostic['paths']:
            parts = tuple(part for part in pointer_parts(path) if not part.isdecimal())
            for rule, dependencies in DEPENDENCIES.items():
                if any(overlaps(parts, tuple(dependency.split('/'))) for dependency in dependencies):
                    impacts.setdefault(rule, []).append({'code': code, 'path': path})
    return impacts


def apply_blockers(rule, checks, blockers):
    if not blockers:
        return checks
    target_paths = LOCAL_TARGETS.get(rule, ())
    covered = set()
    result = []
    reason = 'Structural ambiguity or unresolved inheritance in a dependency'
    for item in checks:
        scope = item.get('resolution', {}).get('scope', item.get('scope'))
        target = pointer_parts(scope) if scope else ()
        affected = []
        for index, blocker in enumerate(blockers):
            branch = pointer_parts(blocker['path'])
            sibling = independent_sibling(target, branch, target_paths)
            if not sibling:
                affected.append(blocker)
                covered.add(index)
        result.append(dict(item, status='NEEDS_REVIEW', candidate_status=item['status'],
                           blockers=affected, reason=reason, decision_category='TECHNICAL_BLOCKER')
                      if affected else item)
    unrepresented = [item for index, item in enumerate(blockers) if index not in covered]
    if unrepresented:
        result.append(dict(status='NEEDS_REVIEW', evidence=[item['path'] for item in unrepresented],
                           blockers=unrepresented, reason=reason, decision_category='TECHNICAL_BLOCKER'))
    return result


def independent_sibling(target, branch, boundaries):
    for index, (left, right) in enumerate(zip(target, branch)):
        if left == right:
            continue
        if not (left.isdecimal() and right.isdecimal()):
            return False
        parent = tuple(part for part in target[:index] if not part.isdecimal())
        return parent in boundaries
    return False


def overlaps(left, right):
    length = min(len(left), len(right))
    return left[:length] == right[:length]
