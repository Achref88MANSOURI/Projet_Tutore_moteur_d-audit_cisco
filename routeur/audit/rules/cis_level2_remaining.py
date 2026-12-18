"""Remaining CIS Level 2 predicates and the resolved SNMP user extension.

The evaluators consume RouterContractV1 facts and, for SNMP users, qualified
resolved observations. They neither parse CLI nor invent operational state.
A complete supplied configuration may prove a
missing command; SNMPv3 user visibility and external-interface classification
remain explicit source limitations.
"""
from audit.models import AuditStatus as S
from audit.resolvers.effective_configuration import effective_context


def section(value, *path):
    for key in path:
        value = dict.get(value, key) if isinstance(value, dict) else None
    return value


def _qualified(context, family=None):
    effective = effective_context(context)
    return bool(effective and effective.qualifies(family=family))


def _identity(name):
    """Compare native interface names without guessing Cisco abbreviations."""
    return ''.join(str(name or '').split()).casefold()


def _interfaces(raw):
    return section(raw, 'interfaces') or []


def _has_ipv4_address(interface):
    return bool(section(interface, 'ipv4', 'addresses'))


def _loopback_reference(raw, source, source_path):
    matches = [(i, interface) for i, interface in enumerate(_interfaces(raw))
               if _identity(interface.get('name')) == _identity(source)]
    if len(matches) != 1:
        return S.FAIL, [source_path], (
            'Configured source-interface does not resolve to exactly one declared interface')
    index, interface = matches[0]
    base = ['interfaces', str(index)]
    if interface.get('kind') != 'loopback':
        return S.FAIL, [source_path, base + ['kind']], (
            'Configured source-interface resolves to a non-Loopback interface')
    if not _has_ipv4_address(interface):
        return S.FAIL, [source_path, base + ['ipv4', 'addresses']], (
            'Configured Loopback source has no declared IPv4 address')
    return S.PASS, [source_path, base + ['name'], base + ['ipv4', 'addresses']], (
        'Configured source-interface resolves to a declared Loopback with an IPv4 address')


def _aaa_loopback_reference(raw, source, source_path, context):
    """Qualify absence and require an explicit usable IPv4 primary address."""
    from ipaddress import IPv4Address
    status, pointers, detail = _loopback_reference(raw, source, source_path)
    matches = [i for i in _interfaces(raw) if _identity(i.get('name')) == _identity(source)]
    if len(matches) > 1:
        return S.NEEDS_REVIEW, pointers, 'Source-interface identity is ambiguous'
    if matches and matches[0].get('vrf'):
        return S.NEEDS_REVIEW, pointers, 'Default AAA scope does not establish use of a VRF-bound interface'
    if status != S.PASS:
        if (not _qualified(context) or not _qualified(context, 'interface_addresses')) and (not matches or not _has_ipv4_address(matches[0])):
            return S.NEEDS_REVIEW, pointers, 'Source interface or address inventory is incomplete'
        return status, pointers, detail
    addresses = section(matches[0], 'ipv4', 'addresses') or []
    primary = [item for item in addresses if item.get('secondary') is False]
    if any(not (IPv4Address(item['address']).is_unspecified or IPv4Address(item['address']).is_multicast
                    or IPv4Address(item['address']).is_loopback or item['address'] == '255.255.255.255')
           for item in primary):
        return status, pointers, detail
    if any(item.get('secondary') is None for item in addresses) or not _qualified(context, 'interface_addresses'):
        return S.NEEDS_REVIEW, pointers, 'A usable primary IPv4 source address is not established'
    return S.FAIL, pointers, 'The configured Loopback has no usable primary IPv4 source address'


def snmpv3_user_aes(raw, context=None):
    """CIS 1.5.10 over resolved users, or the historical configuration predicate.

    Cisco does not fully expose persistent SNMPv3 users in running-config, so
    compliant visible users alone cannot establish the universal positive claim.
    An explicitly visible weak or absent privacy algorithm is still decisive.
    """
    effective = effective_context(context)
    if effective is not None and effective.snmp is not None:
        from .snmp import users
        return users(raw, effective)
    base = ['system', 'snmp', 'users']
    users = section(raw, *base) or []
    v3 = [(i, user) for i, user in enumerate(users) if user.get('version') == '3']
    weak = []
    unresolved = []
    accepted = {'aes128', 'aes192', 'aes256'}
    for index, user in v3:
        algorithm = str(user.get('privacy_algorithm') or '').lower().replace('-', '')
        path = base + [str(index), 'privacy_algorithm']
        if algorithm in accepted:
            continue
        if not algorithm or algorithm in {'des', '3des'}:
            weak.append(path)
        else:
            unresolved.append(path)
    if weak:
        return S.FAIL, weak, (
            'A visible SNMPv3 user declaration explicitly lacks AES-128-or-stronger privacy; '
            'credential values remain withheld')
    paths = [base + [str(i), 'privacy_algorithm'] for i, _ in v3]
    if unresolved:
        return S.NEEDS_REVIEW, unresolved, (
            'A visible SNMPv3 user uses a privacy algorithm outside the qualified AES domain')
    if v3:
        return S.NEEDS_REVIEW, paths, (
            'Visible SNMPv3 users use AES-128-or-stronger privacy, but Cisco does not fully '
            'expose persistent SNMPv3 user state in running-config; show snmp user is required '
            'for a universal positive claim')
    return S.NEEDS_REVIEW, base, (
        'No SNMPv3 user declaration is visible; Cisco does not fully expose persistent '
        'SNMPv3 user state in running-config, so absence and compliance are not proven')


def single_loopback(raw, context=None):
    """CIS 2.4.1: exactly one declared Loopback with an IPv4 address."""
    base = ['interfaces']
    loopbacks = [(i, interface) for i, interface in enumerate(_interfaces(raw))
                 if interface.get('kind') == 'loopback']
    if not loopbacks:
        if _qualified(context):
            return S.FAIL, base, 'No Loopback interface is declared in the complete interface inventory'
        return S.NEEDS_REVIEW, base, 'The complete interface inventory is not qualified'
    if len(loopbacks) != 1:
        return S.FAIL, [base + [str(i), 'name'] for i, _ in loopbacks], (
            'More than one Loopback interface is declared; the strict single-Loopback policy is not satisfied')
    index, interface = loopbacks[0]
    path = base + [str(index)]
    if not _has_ipv4_address(interface):
        return S.FAIL, [path + ['name'], path + ['ipv4', 'addresses']], (
            'The single declared Loopback has no configured IPv4 address')
    if not _qualified(context):
        return S.NEEDS_REVIEW, [path + ['name'], path + ['ipv4', 'addresses']], (
            'One addressed Loopback is observed, but the complete interface inventory is not qualified')
    return S.PASS, [path + ['name'], path + ['kind'], path + ['ipv4', 'addresses']], (
        'Exactly one Loopback interface with an IPv4 address is declared')


def _aaa_remote_contexts(raw):
    aaa = section(raw, 'system', 'aaa') or {}
    groups = list(enumerate(aaa.get('server_groups') or []))
    servers = list(enumerate(aaa.get('servers') or []))
    protocols = {item.get('protocol') for _, item in groups + servers
                 if item.get('protocol') in ('radius', 'tacacs')}
    unresolved = []
    for field in ('authentication_method_lists', 'authorization_method_lists', 'accounting_method_lists'):
        for li, method_list in enumerate(aaa.get(field) or []):
            for mi, method in enumerate(method_list.get('methods') or []):
                if method.get('method') != 'group':
                    continue
                if method.get('group_protocol') in ('radius', 'tacacs'):
                    protocols.add(method['group_protocol'])
                    continue
                reference = method.get('group_reference')
                matches = [(gi, group) for gi, group in groups if group.get('name') == reference]
                if len(matches) == 1:
                    protocols.add(matches[0][1]['protocol'])
                else:
                    unresolved.append(['system', 'aaa', field, str(li), 'methods', str(mi), 'group_reference'])
    if aaa.get('radius_source_interface') is not None:
        protocols.add('radius')
    if aaa.get('tacacs_source_interface') is not None:
        protocols.add('tacacs')

    contexts = []
    for protocol in sorted(protocols):
        global_field = protocol + '_source_interface'
        global_source = aaa.get(global_field)
        protocol_groups = [(i, item) for i, item in groups if item.get('protocol') == protocol]
        referenced = {reference.get('name') for _, group in protocol_groups
                      for reference in (group.get('servers') or [])}
        for index, group in protocol_groups:
            # This legacy predicate has no qualified per-VRF inheritance model.
            # Do not substitute a default-table Loopback for a scoped source.
            scope = next((k for k in ('vrf', 'ipv6_vrf') if group.get(k)), None)
            if scope:
                unresolved.append(['system', 'aaa', 'server_groups', str(index), scope])
                continue
            contexts.append((group.get('source_interface') or global_source,
                ['system', 'aaa', 'server_groups', str(index), 'source_interface']
                if group.get('source_interface') else ['system', 'aaa', global_field]))
            if not group.get('servers'):
                unresolved.append(['system', 'aaa', 'server_groups', str(index), 'servers'])
            for mi, ref in enumerate(group.get('servers') or []):
                matches = [(si, server) for si, server in servers if server.get('protocol') == protocol and
                           ((server.get('name') is None and server.get('address') == ref.get('name'))
                            if ref.get('reference_type') == 'address' else server.get('name') == ref.get('name'))]
                if len(matches) != 1:
                    unresolved.append(['system', 'aaa', 'server_groups', str(index), 'servers', str(mi)])
                elif not matches[0][1].get('address'):
                    unresolved.append(['system', 'aaa', 'servers', str(matches[0][0]), 'address'])
                else:
                    from ipaddress import ip_address
                    try:
                        address_family = ip_address(matches[0][1]['address']).version
                    except ValueError:
                        address_family = None
                    if address_family != 4:
                        # This resolver currently models ip tacacs/radius
                        # sources; an IPv6 or hostname target needs its own
                        # qualified source and address-family resolution.
                        unresolved.append(['system', 'aaa', 'servers', str(matches[0][0]), 'address'])
                if len(matches) == 1 and matches[0][1].get('source_interface') is not None:
                    # Per-server source syntax/priority varies by train and is
                    # not established by the group/global Cisco rules here.
                    unresolved.append(['system', 'aaa', 'servers', str(matches[0][0]), 'source_interface'])
        for index, server in servers:
            if server.get('protocol') != protocol:
                continue
            identity = server.get('name') or server.get('address')
            if identity in referenced:
                continue
            contexts.append((server.get('source_interface') or global_source,
                ['system', 'aaa', 'servers', str(index), 'source_interface']
                if server.get('source_interface') else ['system', 'aaa', global_field]))
        if not protocol_groups and not any(server.get('protocol') == protocol for _, server in servers):
            contexts.append((global_source, ['system', 'aaa', global_field]))
    return protocols, contexts, unresolved


def aaa_source_interfaces(raw, context=None):
    """CIS 2.4.2 over configured RADIUS/TACACS scopes and overrides."""
    protocols, contexts, unresolved = _aaa_remote_contexts(raw)
    base = ['system', 'aaa']
    if section(raw, 'system', 'aaa', 'scoped_source_interfaces'):
        return S.NEEDS_REVIEW, base, 'Scoped AAA source inheritance requires VRF-specific qualification'
    if not protocols:
        if _qualified(context, 'aaa_servers') and _qualified(context, 'aaa_source_interface'):
            return S.NOT_APPLICABLE, base, (
                'No RADIUS or TACACS configuration exists in the qualified complete AAA inventory')
        return S.NEEDS_REVIEW, base, 'Remote AAA applicability is not established'
    failures = []
    passes = []
    unknowns = list(unresolved)
    qualified = (_qualified(context, 'aaa_source_interface') and _qualified(context, 'aaa_members')
                 and _qualified(context, 'aaa_servers') and _qualified(context, 'interface_addresses'))
    for source, path in contexts:
        if source is None:
            (failures if qualified else unknowns).append(path)
            continue
        status, pointers, _ = _aaa_loopback_reference(raw, source, path, context)
        (passes if status == S.PASS else failures if status == S.FAIL else unknowns).extend(pointers)
    if failures:
        return S.FAIL, failures, (
            'At least one configured remote AAA scope lacks a valid addressed Loopback source-interface')
    if unknowns:
        return S.NEEDS_REVIEW, unknowns + passes, (
            'A remote AAA group/reference or source-interface cannot be resolved completely')
    if not qualified:
        return S.NEEDS_REVIEW, passes, (
            'Observed remote AAA source-interface settings are valid, but command coverage is not qualified')
    return S.PASS, passes, (
        'Every configured RADIUS/TACACS scope resolves through its local override or global fallback '
        'to a declared addressed Loopback')


def ntp_source_interface(raw, context=None):
    """CIS 2.4.3 with per-association source overriding the global source."""
    base = ['system', 'ntp']
    ntp = section(raw, *base) or {}
    associations = list(enumerate(ntp.get('servers') or []))
    configured = bool(associations or ntp.get('source_interface') is not None
                      or ntp.get('authentication_enabled') is not None
                      or ntp.get('authentication_keys') or ntp.get('trusted_keys')
                      or ntp.get('master') is not None)
    if not configured:
        if _qualified(context, 'ntp_servers') and _qualified(context, 'ntp_source'):
            return S.NOT_APPLICABLE, base, 'No NTP service configuration exists in the qualified complete inventory'
        return S.NEEDS_REVIEW, base, 'NTP applicability is not established'
    targets = [(server.get('source_interface') or ntp.get('source_interface'),
                base + ['servers', str(index), 'source_interface']
                if server.get('source_interface') else base + ['source_interface'])
               for index, server in associations]
    if not targets:
        targets = [(ntp.get('source_interface'), base + ['source_interface'])]
    qualified = _qualified(context, 'ntp_source')
    failures = []
    passes = []
    unknowns = []
    for source, path in targets:
        if source is None:
            (failures if qualified else unknowns).append(path)
            continue
        status, pointers, _ = _loopback_reference(raw, source, path)
        (passes if status == S.PASS else failures).extend(pointers)
    if failures:
        return S.FAIL, failures, (
            'At least one configured NTP scope uses no explicit source or a source that is not an addressed Loopback')
    if unknowns or not qualified:
        return S.NEEDS_REVIEW, unknowns + passes, (
            'NTP source-interface coverage is insufficient for a universal decision')
    return S.PASS, passes, (
        'Every configured NTP association resolves its local override or global source to an addressed Loopback')


def tftp_source_interface(raw, context=None):
    """CIS 2.4.4: the benchmark requires an explicit Loopback source."""
    path = ['system', 'file_transfer', 'tftp', 'source_interface']
    source = section(raw, *path)
    if source is None:
        if _qualified(context, 'tftp_source'):
            return S.FAIL, path, (
                'No explicit TFTP source-interface is configured; Cisco otherwise selects an outgoing interface address')
        return S.NEEDS_REVIEW, path, 'TFTP source-interface absence is not qualified'
    return _loopback_reference(raw, source, path)


def no_tunnel_interfaces(raw, context=None):
    """CIS 3.1.3 over configured Tunnel interface declarations only."""
    base = ['interfaces']
    tunnels = [(i, interface) for i, interface in enumerate(_interfaces(raw))
               if interface.get('kind') == 'tunnel']
    if tunnels:
        return S.FAIL, [base + [str(i), 'name'] for i, _ in tunnels], (
            'At least one Tunnel interface is declared; shutdown does not remove the declaration')
    if _qualified(context):
        return S.PASS, base, (
            'No Tunnel interface is declared in the complete configured-interface inventory; '
            'no claim is made about purely operational interfaces')
    return S.NEEDS_REVIEW, base, 'Absence of configured Tunnel interfaces is not qualified'


def outside_roles(raw):
    roles = (dict.get(dict.get(raw,'nat') or {},'interface_roles') or [])
    return [['nat','interface_roles',str(i),field] for i, role in enumerate(roles)
            if role['role'] == 'outside' for field in ('interface_name','role')]


def strict_urpf(raw, context=None):
    """Assess configured strict mode. Neither topology nor FIB is inferred."""
    from schemas.operational_evidence_v1 import EvidenceNeed
    from ..resolvers.urpf import ambiguous_address, ipv4_candidate
    from .ios_services import ServiceAssessment

    effective = effective_context(context)
    declared = effective.security_context if effective else None
    bound = declared if declared and declared.snapshot_id else None
    external = set(bound.external_interfaces or ()) if bound else set()
    risk = set(bound.high_risk_interfaces or ()) if bound else set()
    names = external | risk
    complete = bool(bound and bound.interface_classification_complete)
    interfaces = _interfaces(raw)
    targets = [(i, row) for i, row in enumerate(interfaces) if ipv4_candidate(row)]
    selected = [(i, row) for i, row in targets if row['name'] in names]
    paths = [['interfaces', str(i), 'urpf', 'mode'] for i, _ in targets]
    proof = [['interfaces', str(i), key] for i, _ in selected for key in ('name', 'ipv4')]
    proof.extend(['interfaces', str(i), 'urpf', 'mode'] for i, _ in selected)
    prefix = (f"Declared {'complete' if complete else 'partial'} classification: "
              f"{len(external)} external, {len(risk)} high-risk. IPv4 target count: {len(selected)}. "
              if names or complete else '')

    def review(detail, code, evidence=None, sources=(), *, classification=False):
        fields = ('external_interfaces', 'high_risk_interfaces', 'interface_classification_complete')
        need = EvidenceNeed(reason_code=code, controls=('3.1.4',),
                            required_fields=fields if code == 'CONTEXT_REQUIRED' else ())
        return ServiceAssessment((S.NEEDS_REVIEW, evidence or proof or paths or ['interfaces'], prefix + detail),
                                 sources, need, target_identified=bool(selected),
                                 additional_needs=(EvidenceNeed(reason_code='CONTEXT_REQUIRED',
                                     controls=('3.1.4',), required_fields=fields),) if classification else ())

    observed = effective.observed_platform if effective else None
    if observed and observed.conflict:
        sources = observed.sources
        classification = (bool(targets) and effective.qualifies(family='interface_addresses', platforms=('ios',))
                          and not any(ambiguous_address(row) for row in interfaces)
                          and (not complete or len(selected) != len(names)))
        return review('Conflicting platform or version evidence. Reconcile the configuration and capture.',
                      'SOURCE_CONFLICT', [['device', 'software_version'], *(proof or paths)], sources, classification=classification)
    if not effective or effective.platform_family != 'ios' or not (effective.software_version or '').startswith('15.'):
        return review('A configured IOS 15 release is required.', 'EVIDENCE_INSUFFICIENT',
                      [['device', 'software_version'], *(proof or paths), *outside_roles(raw)])
    if (not effective.qualifies(family='interface_addresses', platforms=('ios',)) or
            any(ambiguous_address(row) for row in interfaces)):
        return review('Configured IPv4 inventory or address coverage is incomplete.', 'INVENTORY_INCOMPLETE',
                      (proof or paths) + outside_roles(raw))
    if not targets:
        return review('No eligible configured IPv4 L3 interface establishes scope. Check the source inventory.',
                      'INVENTORY_INCOMPLETE')
    if len(selected) != len(names):
        return review('Selection includes an ineligible interface. Correct the classification.',
                      'CONTEXT_REQUIRED', [['interfaces', str(i), 'name'] for i, row in enumerate(interfaces)
                                           if row['name'] in names])
    if complete and not names:
        return S.NOT_APPLICABLE, paths, prefix + 'No external or high-risk interface declared.'
    if not effective.qualifies(family='interface_urpf'):
        return review('Interface uRPF command coverage is incomplete.', 'INVENTORY_INCOMPLETE')

    modes = [(row.get('urpf') or {}).get('mode') for _, row in selected]
    warning = ' Configured mode only. Check asymmetric routing before remediation.'
    if any(mode in (None, 'any') for mode in modes):
        return S.FAIL, proof, prefix + 'A confirmed target lacks strict rx (absent or loose).' + warning
    if complete and selected and all(mode == 'rx' for mode in modes):
        return S.PASS, proof, prefix + 'Strict rx configured on every confirmed target.' + warning
    if all((row.get('urpf') or {}).get('mode') == 'rx' for _, row in targets):
        if selected or not effective.operational_qualified:
            return S.PASS, paths, prefix + 'Strict rx covers the entire configured IPv4 superset.' + warning
        return review('All eligible interfaces have rx configured. Confirm whether any are external or high-risk.',
                      'CONTEXT_REQUIRED')
    if selected:
        return review('Classification or strict mode unresolved.',
                      'EVIDENCE_INSUFFICIENT' if complete else 'CONTEXT_REQUIRED')
    return review('A configured NAT outside role is a topology clue where present. Strict uRPF is not configured on every declared IPv4 L3 interface, while the running-config '
                  'does not identify which interfaces are external or high-risk; loose mode is not treated as strict mode',
                  'CONTEXT_REQUIRED', paths + outside_roles(raw))
