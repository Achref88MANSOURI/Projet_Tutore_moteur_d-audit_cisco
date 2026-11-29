"""Literal ACL operands, ordered entries and port constraints."""
from ipaddress import ip_address, ip_network, IPv4Address
import re
from normalizer.common.collections import collection, owned_entries, publish_entries
from schemas import router_contract_v1 as s


def acl_operand(value):
    tokens = value.split()
    if tokens[0] in ('any', 'any4', 'any6'):
        result = {'kind': 'any'}
        if tokens[0] != 'any':
            result['address_family'] = 'ipv4' if tokens[0] == 'any4' else 'ipv6'
        return result
    if tokens[0] == 'host':
        return {'kind': 'host', 'address': str(ip_address(tokens[1]))}
    if tokens[0] == 'object-group':
        return {'kind': 'object_group', 'name': tokens[1]}
    if len(tokens) == 2:
        return {'kind': 'wildcard', 'address': str(IPv4Address(tokens[0])), 'wildcard_mask': str(IPv4Address(tokens[1]))}
    if '/' in value:
        return {'kind': 'prefix', 'prefix': str(ip_network(value, strict=False))}
    return {'kind': 'host', 'address': str(ip_address(value))}


def port(value, protocol=None):
    if not value:
        return None
    tokens = value.split()
    aliases = {'ssh': 22, 'telnet': 23, 'www': 80, 'http': 80, 'https': 443, 'domain': 53, 'bgp': 179, 'snmp': 161, 'snmptrap': 162, 'ntp': 123,
               'bootpc': 68, 'bootps': 67}
    if not tokens or tokens[0] not in ('eq', 'neq', 'lt', 'gt', 'range') or len(tokens) != (3 if tokens[0] == 'range' else 2):
        raise ValueError('Invalid port operator or operands')
    if protocol is not None and protocol not in ('tcp', 'udp', '6', '17'):
        raise ValueError('Ports require TCP or UDP')
    def number(token):
        if token in ('bootpc', 'bootps') and protocol is not None and protocol not in ('udp', '17'):
            raise ValueError('BOOTP port names require UDP')
        if re.fullmatch(r'[0-9]+', token):
            return int(token)
        if token not in aliases:
            raise ValueError('Unknown port name')
        return aliases[token]
    return s.PortMatch(operator=tokens[0], start=number(tokens[1]), end=number(tokens[2]) if tokens[0] == 'range' else None)


# Cisco IOS access-list (IP extended) names; ICMPv4 numeric values from IANA.
# A type-only keyword never invents a code, including echo-reply.
_ICMP_MESSAGES = {
    'echo-reply': (0, None), 'unreachable': (3, None), 'source-quench': (4, None),
    'redirect': (5, None), 'alternate-address': (6, None), 'echo': (8, None),
    'router-advertisement': (9, None), 'router-solicitation': (10, None),
    'time-exceeded': (11, None), 'parameter-problem': (12, None),
    'timestamp-request': (13, None), 'timestamp-reply': (14, None),
    'information-request': (15, None), 'information-reply': (16, None),
    'mask-request': (17, None), 'mask-reply': (18, None), 'traceroute': (30, None),
    'conversion-error': (31, None), 'mobile-redirect': (32, None),
    'net-unreachable': (3, 0), 'host-unreachable': (3, 1), 'protocol-unreachable': (3, 2),
    'port-unreachable': (3, 3), 'packet-too-big': (3, 4), 'source-route-failed': (3, 5),
    'network-unknown': (3, 6), 'host-unknown': (3, 7), 'host-isolated': (3, 8),
    'dod-net-prohibited': (3, 9), 'dod-host-prohibited': (3, 10),
    'net-tos-unreachable': (3, 11), 'host-tos-unreachable': (3, 12),
    'administratively-prohibited': (3, 13), 'host-precedence-unreachable': (3, 14),
    'precedence-unreachable': (3, 15), 'net-redirect': (5, 0), 'host-redirect': (5, 1),
    'net-tos-redirect': (5, 2), 'host-tos-redirect': (5, 3),
    'ttl-exceeded': (11, 0), 'reassembly-timeout': (11, 1),
    'general-parameter-problem': (12, 0), 'option-missing': (12, 1), 'no-room-for-option': (12, 2),
}


def decode_options(options, protocol):
    """Decode the complete option suffix, or reject it without qualifying coverage."""
    tokens = options.split() if options else []
    icmp_type = icmp_code = None
    i = 0
    if tokens and (tokens[0] in _ICMP_MESSAGES or re.fullmatch(r'[0-9]+', tokens[0])):
        if protocol not in ('icmp', '1'):
            raise ValueError('ICMP selector requires ICMPv4')
        if tokens[0] in _ICMP_MESSAGES:
            icmp_type, icmp_code = _ICMP_MESSAGES[tokens[0]]
            i = 1
        else:
            icmp_type, i = int(tokens[0]), 1
            if len(tokens) > 1 and re.fullmatch(r'[0-9]+', tokens[1]):
                icmp_code, i = int(tokens[1]), 2
        if not 0 <= icmp_type <= 255 or icmp_code is not None and not 0 <= icmp_code <= 255:
            raise ValueError('ICMP type/code outside byte range')
    seen, time_range = set(), None
    while i < len(tokens):
        token = tokens[i]
        if token not in ('log', 'log-input', 'established', 'fragments', 'time-range') or token in seen:
            raise ValueError('Unknown or repeated ACL option')
        seen.add(token)
        i += 1
        if token == 'time-range':
            if i == len(tokens):
                raise ValueError('Missing time-range identity')
            time_range = tokens[i]
            i += 1
    if {'log', 'log-input'} <= seen:
        raise ValueError('Conflicting logging options')
    if 'established' in seen and protocol not in ('tcp', '6'):
        raise ValueError('Established requires TCP')
    if 'fragments' in seen and (icmp_type is not None or 'established' in seen):
        raise ValueError('Fragments cannot select transport/header fields')
    return dict(log=True if 'log' in seen else None, log_input=True if 'log-input' in seen else None,
                tcp_established=True if 'established' in seen else None,
                fragments=True if 'fragments' in seen else None, time_range=time_range,
                icmp_type=icmp_type, icmp_code=icmp_code)


def _entry(values):
    protocol = values.get('protocol')
    source_port = port(values.get('source_port'), protocol)
    destination_port = port(values.get('destination_port'), protocol)
    options = decode_options(values.get('options'), protocol)
    if options['fragments'] and (source_port or destination_port):
        raise ValueError('Fragments cannot select ports')
    return s.ACLEntry(sequence=values.get('sequence'), action=values['action'], protocol=protocol,
        source=acl_operand(values['source']), destination=acl_operand(values['destination']) if values.get('destination') else None,
        source_port=source_port, destination_port=destination_port, **options)


def handle(state, r):
    values, line = r['values'], r['source_line']
    root = state.root(r)
    name = values.get('name') or values.get('acl_name') or (root or {}).get('values', {}).get('name')
    if not name:
        return
    family = 'ipv6' if root and root['rule'] == 'acl_header_ipv6' else 'ipv4'
    if r['rule'] in ('acl_no_extended','services_acl_no_extended','acl_no_numbered','services_acl_no_numbered'):
        entries=[entry for entry in owned_entries(state,state.c.security,'acls','security/acls') if not (entry[0].name==name and entry[0].family==family)]
        publish_entries(state,state.c.security,'acls','security/acls',entries)
        return
    obj = next((a for a in (state.c.security.acls or []) if a.name == name and a.family == family), None)
    if obj is None:
        obj = s.ACLSet(name=name, family=family)
        collection(state.c.security, 'acls').append(obj)
    path = f'security/acls/{(state.c.security.acls or []).index(obj)}'
    state.bind(path + '/name', line)
    state.bind(path + '/family', line)
    rule = r['rule']
    if rule.startswith('acl_header'):
        return
    if rule in ('acl_remark', 'services_acl_remark', 'services_acl_remark_no_seq'):
        # Remark entries don't have action/protocol, store as description in a special entry
        # We store it as a special entry with action='remark'
        remark_entry = s.ACLEntry(
            sequence=values.get('sequence'),
            action='remark',
            description=values.get('text')
        )
        if remark_entry.sequence is not None and any(e.sequence == remark_entry.sequence for e in (obj.entries or [])):
            raise ValueError('Duplicate ACL sequence')
        collection(obj, 'entries').append(remark_entry)
        state.bind(path + f'/entries/{len((obj.entries or [])) - 1}', line)
        return
    if rule in ('acl_resequence', 'services_acl_resequence'):
        # Resequence is a metadata operation - store the parameters
        state.bind(path + '/resequence_start', line)
        state.bind(path + '/resequence_increment', line)
        return
    if rule in ('acl_no_seq', 'services_acl_no_seq'):
        # Remove ACE by sequence number
        seq = values.get('sequence')
        entries = obj.entries or []
        for i, e in enumerate(entries):
            if e.sequence == seq:
                del entries[i]
                state.unbind(f'{path}/entries/{i}')
                break
        return
    if rule in ('acl_no_ace', 'acl_no_ace_options', 'services_acl_no_ace', 'services_acl_no_ace_options'):
        # Match the full decoded predicate, including ICMP type/code and flags.
        candidate = _entry(values).model_dump(exclude={'sequence'})
        if 'options' in values:
            state.validation[line]['fields']['options'] = 'validated'
        entries = owned_entries(state, obj, 'entries', path + '/entries')
        for i, (entry, _) in enumerate(entries):
            if entry.model_dump(exclude={'sequence'}) == candidate:
                # Keep only already complete, actually removed ACEs as applied
                # history. Their live bindings disappear; unknown clauses still
                # block the ordered ACL through the unchanged publication gate.
                history = {owner for owner in entries[i][1].values()
                           if owner in state.completed_history and state.is_complete(owner)}
                publish_entries(state, obj, 'entries', path + '/entries', entries[:i] + entries[i + 1:])
                for owner in history:
                    state.consumed[owner].update(state.records[owner]['values'])
                break
        return
    if rule in ('acl_no_extended', 'services_acl_no_extended'):
        # Remove entire named extended ACL
        acls = state.c.security.acls or []
        for i, a in enumerate(acls):
            if a.name == name and a.family == family:
                del acls[i]
                state.unbind(f'{path}')
                break
        return
    if rule in ('acl_no_numbered', 'services_acl_no_numbered'):
        # Remove entire numbered ACL
        acls = state.c.security.acls or []
        for i, a in enumerate(acls):
            if a.name == name and a.family == family:
                del acls[i]
                state.unbind(f'{path}')
                break
        return
    entry = _entry(values)
    if 'options' in values:
        state.validation[line]['fields']['options'] = 'validated'
    if entry.sequence is not None and any(e.sequence == entry.sequence for e in (obj.entries or [])):
        raise ValueError('Duplicate ACL sequence')
    collection(obj, 'entries').append(entry)
    state.bind(path + f'/entries/{len((obj.entries or [])) - 1}', line)
