"""XE-only refinements over qualified, normalized configuration."""
from bisect import bisect_left, bisect_right
from collections import Counter
from dataclasses import replace
from ipaddress import ip_address
import re

from .xe17 import Decision, PropertyState, review, timeout_compliance, verdict
from normalizer.common.line_intervals import identity

NTP = ('system', 'ntp')
LINES = ('system', 'management', 'lines')
ABSENCE_STATES = (PropertyState.ABSENT, PropertyState.REMOVED)


def supports_required_absence(cid, facts):
    """Admit the negative witness only after a control-specific test."""
    if cid == '1.4.1':
        rows = facts.value(('system', 'aaa', 'enable_secrets')) or ()
        privileged = [row for row in rows if row.get('level') == 15]
        return (not any(row.get('secret_configured') is not False for row in privileged)
                and facts.property_state(None, 'enable_secret', removed=bool(privileged)) in ABSENCE_STATES)
    if cid in ('1.3.1', '1.3.2', '1.3.3'):
        kind = {'1.3.1': 'exec', '1.3.2': 'login', '1.3.3': 'motd'}[cid]
        return (not any(row.get('type') == kind for row in facts.value(('system', 'identity', 'banners')) or ())
                and facts.property_state(None, 'banner_' + kind) == PropertyState.ABSENT)
    if cid in ('1.1.6', '1.1.7', '1.1.8', '1.1.9', '1.1.10'):
        service = {'1.1.6': 'commands', '1.1.7': 'connection', '1.1.8': 'exec',
                   '1.1.9': 'network', '1.1.10': 'system'}[cid]
        level = 15 if service == 'commands' else None
        rows = facts.value(('system', 'aaa', 'accounting_method_lists')) or ()
        candidates = [row for row in rows if row.get('service') == service and row.get('privilege_level') == level]
        return (facts.observed('aaa_enabled_effective') and facts.value(('system', 'aaa', 'enabled')) is True
                and all(row.get('local_setting') == 'removed' for row in candidates)
                and not any(line.get('accounting_' + service) for line in facts.value(LINES) or ())
                and facts.property_state(None, 'aaa_accounting_' + service,
                                         'xe17_line_accounting_' + service) == PropertyState.ABSENT)
    targets = {
        '2.2.4': (('system', 'logging', 'destinations'), 'logging_destinations'),
        '2.3.1.1': (NTP + ('authentication_enabled',), 'ntp_authenticate_effective'),
    }
    if cid in targets:
        path, family = targets[cid]
        value = facts.value(path)
        return (value is None or value == []) and facts.property_state(None, family) == PropertyState.ABSENT
    return False


def console_timeout(facts):
    family = 'line_con_timeout'
    if not facts.no_gap(family, family + '_effective', 'line_absolute_timeout_effective'):
        return review('A relevant console timeout command is not covered.')
    rows = [(index, row) for index, row in enumerate(facts.value(LINES) or ())
            if identity(row['name']).kind == 'con' and identity(row['name']).first == 0]
    if len(rows) != 1:
        return review('A unique configured console 0 has not been qualified.')
    index, row = rows[0]
    path = LINES + (str(index), 'idle_timeout_seconds')
    absolute_present = any(identity(item['name']).kind == 'absolute' and item.get('idle_timeout_seconds') is not None
                           for item in facts.value(LINES) or ())
    if absolute_present or not facts.observed(family + '_subject:' + row['name']):
        return review('Console timeout is unresolved or an absolute line setting requires correlation.', path, applicable=True)
    status = timeout_compliance(row.get('idle_timeout_seconds'), threshold=600)
    if status is None:
        return review('Console timeout is not established.', path, applicable=True)
    return verdict(status, 'Console 0 idle EXEC timeout was compared with the CIS range of 1–600 seconds.', path)


def vty_timeout(facts):
    families = ('line_vty_timeout', 'line_vty_timeout_effective', 'line_absolute_timeout_effective')
    spans = [(i, identity(row['name']), row) for i, row in enumerate(facts.value(LINES) or ())]
    if not facts.no_gap(*families) or any(span.kind == 'absolute' and row.get('idle_timeout_seconds') is not None
                                        for _, span, row in spans):
        return review('A relevant VTY setting has incomplete coverage or uses an unresolved absolute line.')
    decisions = []
    for index, span, row in spans:
        if span.kind != 'vty':
            continue
        path = LINES + (str(index), 'idle_timeout_seconds')
        value = row.get('idle_timeout_seconds') if facts.observed('line_vty_timeout_subject:' + row['name']) else None
        compliant = timeout_compliance(value, threshold=600)
        decisions.append(verdict(compliant, 'Configured VTY idle EXEC timeout was compared with 1–600 seconds.', path)
                         if compliant is not None else review('The effective VTY idle timeout is unknown.', path, applicable=True))
    return _source_result(decisions) if decisions else review('VTY applicability is not established.')


def aux_applicability(_facts):
    return review('The availability and identity of auxiliary line 0 require a qualified terminal inventory.',
                  code='HARDWARE_APPLICABILITY_UNKNOWN')


def loopbacks(facts):
    families = ('xe17_interface_inventory', 'xe17_loopback_addressing')
    rows = [(index, row) for index, row in enumerate(facts.value(('interfaces',)) or ())
            if row['kind'] == 'loopback']
    if not facts.complete or not facts.no_gap(*families):
        return review('The network interface inventory is not qualified complete.', code='EVIDENCE_INSUFFICIENT')
    state = facts.property_state(None if not rows else rows, families[0])
    if state == PropertyState.ABSENT:
        return verdict(False, 'No loopback is present in the qualified complete interface inventory.')
    if state != PropertyState.PRESENT:
        return review('Loopback inventory coverage is unknown.', code='EVIDENCE_INSUFFICIENT')
    if len(rows) > 1:
        return review('Multiple loopbacks are configured. An approved design exception is unknown.', applicable=True)
    index, row = rows[0]
    address_paths = tuple(('interfaces', str(index), 'ipv4', 'addresses', str(i), 'address')
                          for i, _ in enumerate((row.get('ipv4') or {}).get('addresses') or ()))
    if not address_paths and (row.get('ipv6') or {}).get('addresses'):
        return review('The loopback has only a represented IPv6 address. Equivalence to the CIS IPv4 audit procedure is unqualified.',
                      ('interfaces', str(index), 'name'), applicable=True, code='NORMATIVE_AMBIGUITY')
    if not address_paths and (row.get('ipv4') or {}).get('assignment_method') in ('dhcp', 'unnumbered', 'other'):
        return review('Loopback addressing uses an indirect method whose effective address is unqualified.',
                      ('interfaces', str(index), 'name'), applicable=True, code='EVIDENCE_INSUFFICIENT')
    return verdict(bool(address_paths), 'The qualified interface inventory contains one loopback. Its IP address requirement was checked.',
                   ('interfaces', str(index), 'name'), *address_paths)


def ntp_keys(facts):
    families = ('ntp_authentication_keys',)
    rows = facts.value(NTP + ('authentication_keys',)) or ()
    state = facts.property_state(rows or None, *families)
    if state == PropertyState.ABSENT:
        return verdict(False, 'The qualified key inventory contains no NTP authentication key.')
    if state != PropertyState.PRESENT:
        return review('The NTP key inventory is not qualified.')
    keys = [(i, row) for i, row in enumerate(rows) if row.get('secret_configured') is True]
    paths = tuple(NTP + ('authentication_keys', str(i), field) for i, _ in keys
                  for field in ('identifier', 'algorithm', 'secret_configured'))
    if any(row['algorithm'] == 'md5' for _, row in keys):
        return verdict(True, 'An NTP authentication key with the CIS remediation algorithm and a secret witness is represented.', *paths)
    if keys:
        return review('Only non-MD5 keys are represented. Cisco support is established separately from equivalence to the CIS remediation.',
                      *paths, applicable=True, code='NORMATIVE_AMBIGUITY')
    return review('No NTP key with qualified secret presence is represented.', applicable=True)


def ntp_relationship(facts, *, association='server'):
    """Check local associations without expanding trusted ranges."""
    families = ('ntp_servers', 'ntp_authentication_keys', 'ntp_trusted_keys', 'ntp_authenticate_effective')
    servers = [(index, row) for index, row in enumerate(facts.value(NTP + ('servers',)) or ())
               if row.get('association_type') == association]
    authenticate = facts.value(NTP + ('authentication_enabled',))
    if not servers or not facts.observed('ntp_servers') or not facts.no_gap(*families):
        return review('Configured server associations or the NTP authentication command families are unqualified.')
    if facts.observed(families[-1]) and authenticate is False:
        return verdict(False, 'NTP server associations coexist with explicitly disabled authentication.',
                       NTP + ('authentication_enabled',))
    keys = {key['identifier']: (i, key) for i, key in enumerate(facts.value(NTP + ('authentication_keys',)) or ())}
    trusted = facts.value(NTP + ('trusted_keys',)) or ()
    starts, rightmost = [], []
    trusted_count = 0
    high = 0
    owner = None
    for start, end, i in sorted((row['identifier'], row.get('range_end') or row['identifier'], i)
                                for i, row in enumerate(trusted)):
        trusted_count += max(0, end - max(start - 1, high))
        if end > high:
            high, owner = end, i
        starts.append(start)
        rightmost.append((high, owner))
    paths = []
    missing = Counter()
    used = set()
    for i, server in servers:
        path = NTP + ('servers', str(i))
        paths.append(path + ('address',))
        key_id = server.get('key_id')
        if key_id is None:
            missing['key_reference'] += 1
            continue
        paths.append(path + ('key_id',))
        used.add(key_id)
        selected = keys.get(key_id)
        if selected is None or selected[1].get('secret_configured') is not True:
            missing['defined_key_with_secret'] += 1
        else:
            paths.extend(NTP + ('authentication_keys', str(selected[0]), field)
                         for field in ('identifier', 'secret_configured'))
        position = bisect_right(starts, key_id) - 1
        interval = rightmost[position][1] if position >= 0 and key_id <= rightmost[position][0] else None
        if interval is None:
            missing['trusted_key_membership'] += 1
        else:
            paths.append(NTP + ('trusted_keys', str(interval), 'identifier'))
    paths = tuple(dict.fromkeys(paths))
    if missing:
        reason = 'Local NTP server relationship has missing properties: ' + ', '.join(sorted(missing)) + '.'
        return verdict(False, reason, *paths) if facts.complete else review(reason, *paths, applicable=True)
    if not facts.complete or not facts.observed(families[-1]) or authenticate is not True:
        return review('The links are represented, but authentication activation or the full local inventory is unqualified.',
                      *paths, applicable=True)
    if association == 'server' and (len(used) != len(servers) or trusted_count != len(servers)):
        return review('Each server has a defined trusted key with a secret witness. Shared or additional trusted keys '
                      'require interpretation of the CIS cardinality text.', *paths, applicable=True, code='NORMATIVE_AMBIGUITY')
    return verdict(True, f'Each configured {association} has a defined trusted key with a secret witness. '
                   'Remote synchronization and authentication are unverified.', *paths)


def vty_bindings(facts, *, controls_policy=False, inventory=None, family='ipv4'):
    paths = []
    spans = [(i, identity(row['name']), row) for i, row in enumerate(facts.value(LINES) or ())]
    named = [(i, span, row) for i, span, row in spans if span.kind == 'vty']
    absolute = [(i, span, row) for i, span, row in spans if span.kind == 'absolute'
                and any(a['family'] == family for a in row.get('access_classes') or ())]
    if not facts.complete or not facts.no_gap('line_vty_acl', 'line_vty_acl_effective',
                                                            'line_absolute_acl_effective', 'acl_definitions'):
        return review('The configured VTY inventory or relevant ACL command coverage is incomplete.', code='EVIDENCE_INSUFFICIENT')
    if inventory is None and absolute:
        return review('An absolute line has an ACL setting whose VTY identity is not established.', code='EVIDENCE_INSUFFICIENT')
    if inventory is None:
        if not named:
            return review('The configured VTY inventory is unavailable.', code='EVIDENCE_INSUFFICIENT')
        rows = [[(i, row)] for i, _, row in named]
    else:
        observed = [row for row in inventory if row.line_type == 'VTY']
        relatives = sorted({row.relative_id for row in observed if row.relative_id is not None})
        if not observed or (named and len(relatives) != len(observed)):
            return review('The inventory does not establish the relative identities of the applicable VTY lines.')
        if any(bisect_right(relatives, span.last) - bisect_left(relatives, span.first) != span.last - span.first + 1
               for _, span, _ in named):
            return review('The complete inventory and the configured VTY interval identities differ.', code='SOURCE_CONFLICT')
        ranges = [sorted(items, key=lambda item: item[1].first) for items in (named, absolute)]
        starts = [[span.first for _, span, _ in items] for items in ranges]
        rows = []
        for item in observed:
            members = []
            for number, candidates, offsets in zip((item.relative_id, item.absolute_id), ranges, starts):
                position = bisect_right(offsets, number) - 1 if number is not None else -1
                if position >= 0:
                    i, span, row = candidates[position]
                    if number <= span.last:
                        members.append((i, row))
            rows.append(members)
    acls = {}
    for i, acl in enumerate(facts.value(('security', 'acls')) or ()):
        acls.setdefault((acl['family'], acl['name']), []).append(i)
    vrfs = {row['name'] for row in facts.value(('network_instances',)) or () if row['kind'] == 'L3VRF'}
    missing = dangling = ambiguous = 0
    for members in rows:
        bindings = {}
        for i, row in members:
            path = LINES + (str(i),)
            paths.append(path + ('name',))
            for n, acl in enumerate(row.get('access_classes') or ()):
                if acl['direction'] != 'in' or acl['family'] != family:
                    continue
                key = acl['family'], acl.get('vrf')
                if key in bindings and bindings[key][1] != acl:
                    return review('The absolute and relative forms of one VTY line contain conflicting inbound settings.',
                                  *paths, applicable=True, code='SOURCE_CONFLICT')
                bindings[key] = (path + ('access_classes', str(n)), acl)
        incoming = [(path, acl) for path, acl in bindings.values() if acl['setting'] == 'configured']
        if not incoming:
            missing += 1
        for binding, acl in incoming:
            paths.append(binding + ('name',))
            matches = acls.get((acl['family'], acl['name']), ())
            if len(matches) != 1:
                dangling += int(not matches)
                ambiguous += int(bool(matches))
            else:
                paths.append(('security', 'acls', str(matches[0]), 'name'))
            vrf = acl.get('vrf')
            if vrf is not None and (vrf not in vrfs or not facts.observed('xe17_vrf_inventory') or
                                   any(a['family'] == acl['family'] and a.get('vrf_also') for _, a in incoming)):
                ambiguous += 1
    if controls_policy:
        return review(f'Local VTY inspection found {missing} interval(s) without an inbound binding and {dangling} unresolved ACL reference(s). '
                      'Approved administration sources and effective filtering require manual review.', *paths, applicable=True,
                      code='CONTEXT_REQUIRED')
    if missing or dangling:
        return verdict(False, f'At least one configured VTY interval has no inbound {family} access-class or references an undefined ACL.', *paths)
    if ambiguous:
        return review('The relevant address family, VRF scope or ACL reference is ambiguous.', *paths, applicable=True)
    return verdict(True, f'Every configured VTY interval has a qualified inbound {family} access-class resolving to the corresponding ACL. '
                   'Authorized sources and filtering policy are assessed separately.', *paths)


def vty_ipv6_observation(facts, *, inventory=None):
    has_address = any((row.get('ipv6') or {}).get('addresses') for row in facts.value(('interfaces',)) or ())
    has_binding = any(a['family'] == 'ipv6' for row in facts.value(LINES) or ()
                      for a in row.get('access_classes') or ())
    if not (has_address or has_binding or not facts.no_gap('xe17_ipv6_management_addressing')):
        return None
    decision = vty_bindings(facts, inventory=inventory, family='ipv6')
    return 'Supplementary IPv6 VTY inspection. ' + decision.reason + ' Reachability over IPv6 is undetermined.'


def _source_interface(facts, name, path, vrf, families):
    identity = ''.join(name.split()).casefold()
    interfaces = facts.value(('interfaces',)) or ()
    matches = [(i, row) for i, row in enumerate(interfaces)
               if ''.join(row['name'].split()).casefold() == identity]
    if not matches:
        token = re.fullmatch(r'([a-z-]+)([0-9].*)', identity)
        if token and any(candidate[1].startswith(token[1]) and candidate[2] == token[2]
                         for row in interfaces
                         if (candidate := re.fullmatch(r'([a-z-]+)([0-9].*)', ''.join(row['name'].split()).casefold()))):
            return review('The source may use a native interface abbreviation whose identity is not qualified.', path, applicable=True)
        return verdict(False, 'The configured source does not resolve in the qualified complete interface inventory.', path)
    if len(matches) != 1:
        return review('The source interface identity is ambiguous.', path, applicable=True)
    i, row = matches[0]
    parent = ('interfaces', str(i))
    witnesses = (path, parent + ('name',), parent + ('kind',))
    if not facts.no_gap('xe17_source_addressing_subject:' + identity):
        return review('The selected interface has incomplete address or VRF command coverage.', *witnesses, applicable=True)
    if row.get('vrf') != vrf:
        if row.get('vrf') and vrf:
            return verdict(False, 'The source interface and the destination specify different VRFs.', *witnesses)
        return review('The source interface and service VRF association cannot be qualified.', *witnesses, applicable=True)
    if row['kind'] in ('unknown', 'other'):
        return review('The source interface type is not qualified.', *witnesses, applicable=True)
    if row['kind'] != 'loopback':
        if vrf:
            return review('The configured source resolves to a non-Loopback interface in the same configured VRF '
                          'as the service binding. Reachability and actual exchanges remain undetermined. '
                          'A local design exception requires review.', *witnesses,
                          applicable=True, code='CONTEXT_REQUIRED')
        return verdict(False, 'The configured source is not a Loopback interface.', *witnesses)
    available = {}
    for family in ('ipv4', 'ipv6'):
        for n, address in enumerate((row.get(family) or {}).get('addresses') or ()):
            value = ip_address(address['address'])
            if not (value.is_unspecified or value.is_multicast or value.is_loopback or value.is_link_local):
                available.setdefault(value.version, parent + (family, 'addresses', str(n), 'address'))
    if available and families <= available.keys():
        return verdict(True, 'The configured source resolves to an addressed Loopback in the represented routing scope. '
                       'Reachability and actual exchanges remain undetermined.', *witnesses, *available.values())
    if (row.get('ipv4') or {}).get('assignment_method') in ('dhcp', 'unnumbered', 'other') or len(families) == 2:
        return review('An indirect source address or a destination family is unresolved.', *witnesses, applicable=True)
    return verdict(False, 'The Loopback has no qualified usable address for the required family.', *witnesses)


def _destination_family(value):
    try:
        return {ip_address(value).version}
    except ValueError:
        return {4, 6}


def aaa_sources(facts):
    """Qualify named-group members and configured AAA sources for CIS 2.4.2."""
    from audit.rules.aaa_central import _server_hits, resolve_group
    from schemas.router_contract_v1 import AAA, AAAMethod

    base = ('system', 'aaa')
    if not facts.complete or not facts.no_gap('aaa_members', 'aaa_servers', 'aaa_source_interface',
                                             'xe17_aaa_vrf', 'xe17_vrf_inventory', 'xe17_interface_inventory'):
        return review('Complete AAA, VRF and interface configuration is needed.')
    aaa = AAA.model_validate(facts.value(base) or {})
    groups = aaa.server_groups or ()
    vrfs = {row['name'] for row in facts.value(('network_instances',)) or () if row['kind'] == 'L3VRF'}
    decisions = []
    for index, group in enumerate(groups):
        path = base + ('server_groups', str(index))
        target, reason = resolve_group(aaa, AAAMethod(method='group', group_reference=group.name))
        if target is None:
            decisions.append(review('AAA group membership is unresolved. ' + reason, path + ('name',)))
            continue
        if group.ipv6_vrf is not None:
            message = ('The IPv6 AAA group VRF is absent from the qualified inventory.'
                       if group.ipv6_vrf not in vrfs else 'IPv6 AAA source selection requires family-specific qualification.')
            decisions.append(review(message, path + ('ipv6_vrf',), applicable=True))
        if group.vrf is not None and group.vrf not in vrfs:
            decisions.append(verdict(False, 'The AAA group references a VRF absent from the qualified inventory.', path + ('vrf',)))
            continue
        source, source_path = group.source_interface, path + ('source_interface',)
        if source is None:
            choices = [(i, row) for i, row in enumerate(aaa.scoped_source_interfaces or ())
                       if row.protocol == group.protocol and row.vrf == group.vrf]
            if len(choices) > 1:
                decisions.append(review('Multiple global sources match the group VRF.', path + ('name',), applicable=True))
                continue
            if choices:
                i, row = choices[0]
                source, source_path = row.interface, base + ('scoped_source_interfaces', str(i), 'interface')
            elif group.vrf is None:
                source_path = base + (group.protocol + '_source_interface',)
                source = facts.value(source_path)
        if source is None:
            decisions.append(review('No explicit or qualified inherited AAA source is established for the group.',
                                    path + ('name',), applicable=True))
        else:
            servers = aaa.servers or ()
            families = set().union(*(_destination_family(servers[si].address)
                                   for ref in group.servers
                                   for si in _server_hits(servers, ref.name, group.protocol, ref.reference_type)))
            decisions.append(_source_interface(facts, source, source_path, group.vrf, families))
    if not groups:
        for protocol in ('radius', 'tacacs'):
            addresses = [s.address for s in aaa.servers or () if s.protocol == protocol and s.address]
            path = base + (protocol + '_source_interface',)
            if addresses and (source := facts.value(path)):
                decisions.append(_source_interface(facts, source, path, None,
                                                   set().union(*map(_destination_family, addresses))))
    if not decisions:
        return review('A named AAA group and its applicable source scope are not established.')
    return _source_result(decisions)


def _source_result(decisions):
    for status in ('FAIL', 'NEEDS_REVIEW', 'PASS'):
        selected = [decision for decision in decisions if decision.status == status]
        if selected:
            paths = tuple(dict.fromkeys(path for decision in selected for path in decision.paths))
            return replace(selected[0], paths=paths)


def syslog_source(facts):
    base = ('system', 'logging')
    if not facts.complete or not facts.no_gap('logging_source', 'logging_destinations', 'xe17_interface_inventory'):
        return review('Syslog source, destination or interface coverage is incomplete.')
    sources = {row.get('vrf'): (row['interface'], base + ('source_interfaces', str(i), 'interface'))
               for i, row in enumerate(facts.value(base + ('source_interfaces',)) or ())}
    if not sources and facts.property_state(None, 'logging_source') == PropertyState.ABSENT:
        return verdict(False, 'No explicit Syslog source interface is present in the qualified configuration.', base + ('source_interface_setting',))
    targets = {}
    for row in facts.value(base + ('destinations',)) or ():
        targets.setdefault(row.get('vrf'), set()).update(_destination_family(row['address']))
    decisions = []
    for vrf in sorted(targets.keys() | sources.keys(), key=lambda scope: (scope is not None, scope or '')):
        if vrf not in sources:
            decisions.append(review('A Syslog destination VRF lacks its own source binding; fallback is not qualified.', applicable=True))
        else:
            name, path = sources[vrf]
            decisions.append(_source_interface(facts, name, path, vrf, targets.get(vrf, set())))
    return _source_result(decisions) if decisions else review('The Syslog source setting is unresolved.')


def snmpv3_group_absence(facts):
    base = ('system', 'snmp')
    return (facts.complete and facts.no_gap('snmp_groups', 'snmp_hosts', 'snmp_users')
            and all(row.get('version') in ('v1', 'v2c') for row in facts.value(base + ('groups',)) or ())
            and not any(row.get('version') == '3' for field in ('hosts', 'users')
                        for row in facts.value(base + (field,)) or ()))


def ntp_server_targets(facts):
    """Separate configured external candidates from unresolved destinations."""
    base = ('system', 'ntp', 'servers')
    rows = facts.value(base) or ()
    families = ('ntp_servers', 'xe17_interface_inventory', 'xe17_source_addressing', 'xe17_vrf_inventory')
    if not facts.complete or not facts.no_gap(*families):
        return (), ()
    vrfs = {row['name'] for row in facts.value(('network_instances',)) or () if row['kind'] == 'L3VRF'}
    local = {(interface.get('vrf'), ip_address(entry['address']))
             for interface in facts.value(('interfaces',)) or ()
             for family in ('ipv4', 'ipv6') for entry in (interface.get(family) or {}).get('addresses') or ()}
    eligible, unresolved = [], []
    for i, row in enumerate(rows):
        if row.get('association_type') != 'server':
            continue
        path = base + (str(i), 'address')
        vrf = row.get('network_instance')
        try:
            address = ip_address(row['address'])
        except ValueError:
            unresolved.append(path)
            continue
        if (vrf is not None and vrf not in vrfs) or address.is_link_local:
            unresolved.append(path)
        elif (vrf, address) not in local and not (address.is_unspecified or address.is_loopback or address.is_multicast):
            eligible.append((path, vrf, address))
    return eligible, unresolved


def ntp_external_server(facts):
    targets, unresolved = ntp_server_targets(facts)
    if targets and facts.observed('ntp_servers'):
        path, vrf, _ = targets[0]
        paths = (path, path[:-1] + ('network_instance',)) if vrf else (path,)
        reason = ('At least one external NTP server IP is explicitly configured in a qualified routing scope. '
                  'Reachability, selection, synchronization and authentication require separate evidence.')
        if any(target_vrf is not None for _, target_vrf, _ in targets):
            reason += ' VRF observations remain unbound in the unscoped association format.'
        if unresolved:
            reason += ' Additional server destinations remain unresolved.'
        return verdict(True, reason, *paths)
    if unresolved:
        return review('An NTP server name, link-local address or VRF could not be qualified as an external server.',
                      *unresolved, applicable=True)
    if facts.complete and facts.no_gap('ntp_servers') and not any(
            row.get('association_type') == 'server' for row in facts.value(('system', 'ntp', 'servers')) or ()):
        return verdict(False, 'No NTP server declaration exists in the qualified complete configuration.')
    return review('No external server IP in a qualified routing scope is established.')


def tftp_source(facts):
    path = ('system', 'file_transfer', 'tftp', 'source_interface')
    source = facts.value(path)
    if source and facts.observed('tftp_source') and facts.complete and facts.no_gap(
            'xe17_interface_inventory', 'xe17_source_addressing'):
        return _source_interface(facts, source, path, None, {4})
    return review('A qualified TFTP source declaration and interface inventory are required.', path)


def ntp_source(facts):
    if not facts.complete or not facts.no_gap('ntp_source', 'ntp_servers', 'xe17_interface_inventory'):
        return review('NTP association, source or interface coverage is incomplete.')
    global_path = NTP + ('source_interface',)
    name = facts.value(global_path)
    rows = facts.value(NTP + ('servers',)) or ()
    decisions = []
    for i, row in enumerate(rows):
        vrf = row.get('network_instance')
        explicit = row.get('source_interface')
        source = explicit or name
        path = NTP + ('servers', str(i), 'source_interface') if explicit else global_path
        if source is None and facts.property_state(None, 'ntp_source') == PropertyState.ABSENT:
            decisions.append(review('NTP source is absent in a VRF with unresolved design constraints.', applicable=True,
                                    code='CONTEXT_REQUIRED') if vrf else
                             verdict(False, 'A configured NTP association has no explicit source binding.', NTP + ('servers', str(i), 'address')))
        elif source:
            decisions.append(_source_interface(facts, source, path, vrf, _destination_family(row['address'])))
    if decisions:
        return _source_result(decisions)
    if name:
        return _source_interface(facts, name, global_path, None, set())
    if facts.value(NTP + ('master',)) is True:
        return verdict(False, 'The configured NTP master has no explicit source interface.')
    return review('No applicable NTP source relationship is established locally.', code='CONTEXT_REQUIRED')


REFINEMENTS = {'1.2.3': aux_applicability, '1.2.5': vty_bindings, '1.2.6': aux_applicability,
               '1.2.7': console_timeout, '1.2.8': vty_timeout, '2.2.7': syslog_source,
               '2.3.1.2': ntp_keys, '2.3.1.3': ntp_relationship, '2.3.2': ntp_external_server,
               '2.4.1': loopbacks, '2.4.3': ntp_source}
