"""Classify routing inventory gaps at the parser boundary, without raw output."""

import re
from ipaddress import ip_address

from normalizer.common.addresses import asn

# Full commands only. Unknown suffixes and unknown BGP submodes stay relevant.
# A listen limit caps the number of dynamic peers; listen range creates peers.
_BGP_POLICY = re.compile(
    r'(?:no )?(?:bgp (?:fast-external-fallover|route-map-cache|asnotation dot|consistency-checker|'
    r'client-to-client reflection(?: intra-cluster cluster-id any)?|transport path-mtu-discovery|'
    r'dynamic-med-interval [0-9]+|listen limit [0-9]+|update-delay [0-9]+|refresh (?:stalepath-time|max-eor-time) [0-9]+|'
    r'regexp deterministic|default (?:ipv6-nexthop|local-preference [0-9]+|route-target filter)|'
    r'aggregate-timer [0-9]+|update-group split as-override|nexthop trigger (?:enable|delay [0-9]+)|scan-time [0-9]+)|'
    r'timers bgp [0-9]+ [0-9]+(?: [0-9]+)?|distance bgp [0-9]+ [0-9]+ [0-9]+)'
)

_NAME = r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}'
_BGP_AF = re.compile(r'address-family (?:ipv4|ipv6|vpnv4|vpnv6)(?: '
                     r'(?:unicast|multicast|labeled-unicast|vpn-unicast|mdt|flowspec)| vrf ' + _NAME + r')?')
_BGP_NEIGHBOR_POLICY = re.compile(
    r'neighbor (\S+) (?:prefix-list (' + _NAME + r') (in|out)|'
    r'maximum-prefix ([0-9]{1,10}) ([0-9]{1,3}) restart ([0-9]{1,5}))')


def _peer_identity(value):
    try:
        return str(ip_address(value)) if '%' not in value else None
    except ValueError:
        return value if re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.-]{0,63}', value) else None


def _neighbor_policy_independent(node, nodes):
    """Exact policy suffixes on an already identified neighbor/group only."""
    match = _BGP_NEIGHBOR_POLICY.fullmatch(node.text)
    if not match:
        return False
    peer = _peer_identity(match[1])
    if peer is None:
        return False
    if match[4] is not None and not (1 <= int(match[4]) <= 2147483647 and
            1 <= int(match[5]) <= 100 and 1 <= int(match[6]) <= 65535):
        return False
    root = nodes[node.root]
    header = re.fullmatch(r'router bgp ([0-9]+(?:\.[0-9]+)?)', root.text)
    if root.parent is not None or not header:
        return False
    try:
        asn(header[1])
    except ValueError:
        return False
    parent = nodes[node.parent]
    if parent.line != node.root and (parent.parent != node.root or not _BGP_AF.fullmatch(parent.text)):
        return False
    # A policy-only reference must not silently introduce an unnormalized peer.
    for item in nodes.values():
        if item.root != node.root or item.parent not in (node.root, node.parent):
            continue
        declaration = re.fullmatch(r'neighbor (\S+) (?:remote-as ([0-9]+(?:\.[0-9]+)?)|(peer-group))', item.text)
        if declaration and _peer_identity(declaration[1]) == peer:
            if declaration[3]:
                return bool(re.fullmatch(_NAME, declaration[1]) and item.parent == node.root)
            try:
                asn(declaration[2])
                return True
            except ValueError:
                continue
    return False


def bgp_password_independent(node, nodes, protocol):
    # Native TCP-MD5 on an addressed BGP neighbor resolves from the process,
    # address family, peer-group and peer-session chain. Interface posture and
    # standalone key contents cannot create such an association.
    if protocol == 'key_chain' or protocol == 'interface' and node.family == 'interfaces':
        return True
    if protocol != 'bgp' or node.parent is None:
        return False
    parent = nodes[node.parent]
    return (parent.line == node.root or parent.parent == node.root and parent.text.startswith('address-family ')) and bool(
        _BGP_POLICY.fullmatch(node.text) or _neighbor_policy_independent(node, nodes))


def routing_auth_independent(node, nodes, protocol, reason):
    """Classify only exact, direct interface commands with independent effects.

    An unknown suffix, nested mode, failed mapping or old contract must not
    inherit this qualification. The diagnostic itself is retained.
    """
    if (protocol != 'interface' or reason != 'UNRECOGNIZED' or
            node.family != 'interfaces' or node.parent != node.root):
        return False
    text = node.text.lower()
    if text in ('ip unreachables', 'no ip unreachables', 'default ip unreachables'):
        return True
    match = re.fullmatch(r'load-interval ([0-9]+)', text)
    if match:
        seconds = int(match.group(1))
        return 30 <= seconds <= 600 and seconds % 30 == 0
    match = re.fullmatch(r'carrier-delay ([0-9]+)', text)
    return bool(match and int(match.group(1)) <= 60)


def key_chain_owner(node, engine, protocol):
    """Identify a nested chain only from a recognized and valid root header."""
    if protocol != 'key_chain' or node.line == node.root:
        return None
    root = engine.nodes[node.root]
    match = re.fullmatch(r'key chain ([A-Za-z0-9_.-]{1,64})', root.text)
    if not match or node.root not in engine.records or not engine.validation[node.root]['valid']:
        return None
    return match.group(1)


def domain(node, nodes):
    root = nodes[node.root]
    text = node.text.lower()
    if node.family in ('eigrp', 'ospf', 'bgp'):
        return node.family
    for protocol in ('eigrp', 'ospf', 'bgp'):
        if node.text.startswith(('no router ' + protocol + ' ', 'no ipv6 router ' + protocol + ' ')):
            return protocol
    if root.text == 'router rip' or node.text == 'no router rip':
        return 'rip'
    if root.text.startswith('key chain ') or node.text.startswith('no key chain '):
        return 'key_chain'
    if node.family == 'interfaces':
        # Interface authentication gaps affect only their routing protocol.
        # Known posture-only commands such as Proxy ARP are independent of
        # routing authentication and must not poison every R2 scope.
        if text.startswith(('ip ospf ', 'no ip ospf ', 'default ip ospf ')):
            return 'ospf'
        if text.startswith(('ip rip ', 'no ip rip ', 'default ip rip ')):
            return 'rip'
        if (text.startswith(('ip authentication ', 'no ip authentication ',
                             'default ip authentication ')) and ' eigrp ' in ' ' + text + ' '):
            return 'eigrp'
        if text in ('ip proxy-arp', 'no ip proxy-arp', 'default ip proxy-arp'):
            return None
        return 'interface'
    if node.text.startswith(('no interface ', 'default interface ', 'no vrf definition ', 'no ip vrf ')):
        return 'interface'
    return None


def issues(engine):
    from schemas.router_contract_v1 import RoutingIntegrityIssue
    result = []
    for line, node in engine.nodes.items():
        protocol = domain(node, engine.nodes)
        if not protocol or line in engine.retired or node.kind != 'command':
            continue
        reason = None
        if line not in engine.records:
            reason = 'UNRECOGNIZED'
        elif not engine.validation[line]['valid']:
            reason = 'INVALID'
        elif line in engine.failed or line in engine.uncertain or line in engine.ambiguous:
            reason = 'UNMAPPED'
        elif line in engine.lifecycle_events and engine.lifecycle_events[line][0] in ('unsupported', 'platform_dependent'):
            reason = 'UNSUPPORTED_OPERATION'
        elif (not engine.is_complete(line) and line not in engine.completed_history
              and line not in engine.structural and line not in engine.lifecycle_events):
            reason = 'UNMAPPED'
        if reason:
            interface_independent = routing_auth_independent(node, engine.nodes, protocol, reason)
            bgp_independent = bgp_password_independent(node, engine.nodes, protocol)
            outside_scope = interface_independent or (
                reason == 'UNRECOGNIZED' and protocol == 'bgp' and bgp_independent
                and node.text in ('bgp fast-external-fallover', 'no bgp fast-external-fallover'))
            result.append(RoutingIntegrityIssue(protocol=protocol, source_line=line, reason=reason,
                bgp_password_independent=bgp_independent or None,
                routing_auth_independent=interface_independent or None,
                classification='OUTSIDE_NORMALIZED_SCOPE' if outside_scope else None,
                key_chain_owner=key_chain_owner(node, engine, protocol)))
    return result or None
