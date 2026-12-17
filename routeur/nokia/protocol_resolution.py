"""Shared protocol references used by the static audit predicates."""
import re
from dataclasses import replace

from .core import pointer
from .filter_resolution import ordered_decision
from .resolution import (Resolved, absence, address, check, effective, identity_index, inherited,
                         loopback_source, not_applicable, read, read_collection, reference_to, rows)

ROUTER_REFERENCE = 'https://documentation.nokia.com/sr/25-7/7750-sr/books/md-cli-command-reference/router-router_0.html'


def log_destinations(root, path):
    """Bind enabled, relevant logging policies to observed, unique Syslog identities."""
    logs = read_collection(root, path, ('log', 'log-id'))
    targets = read_collection(root, path, ('log', 'syslog'))
    if logs.status in ('INVALID', 'AMBIGUOUS'):
        yield logs.observation, ()
    for obj, target in logs.entries:
        admin = effective(read(obj, target, ('admin-state',),valid=lambda value:value in ('enable','disable')),
                          default='log/log-id/admin-state')
        streams = [read(obj, target, ('source', key),valid=lambda value:type(value) is bool)
                   for key in ('main', 'security', 'change')]
        if admin.status in ('INVALID','AMBIGUOUS') or any(stream.status in ('INVALID','AMBIGUOUS') for stream in streams):
            yield Resolved('log-id', pointer(target),'INVALID',paths=(target,),
                           reason='Log policy has invalid activation or source fields'), ()
            continue
        if admin.value != 'enable' or not all(stream.value is True for stream in streams):
            continue
        binding = read(obj, target, ('destination', 'syslog'))
        ref = reference_to(binding, targets, 'syslog-name')
        policy_paths = admin.paths + tuple(path for stream in streams for path in stream.paths)
        if ref.status != 'RESOLVED':
            yield ref, policy_paths
            continue
        target_address = read(*ref.value, ('address',), valid=lambda value: address(value) is not None)
        yield Resolved(ref.property, ref.scope, target_address.status, 'DERIVED',
                       str(address(target_address.value)) if target_address.status == 'RESOLVED' else None,
                       ref.paths + target_address.paths, target_address.reason), policy_paths


def msdp_peers(obj, path):
    protocol = read(obj, path, ('msdp',))
    if protocol.status != 'RESOLVED':
        return
    trunk = protocol.value, protocol.paths[0]
    for item in rows(*trunk, ('peer',)):
        yield [item, trunk]
    for group in rows(*trunk, ('group',)):
        for item in rows(*group, ('peer',)):
            yield [item, group, trunk]


def secret_check(result, redacted, expected='Nonempty configured credential'):
    if result.status != 'RESOLVED':
        return check(result, expected)
    value = result.value
    if (isinstance(value, dict) and value.get('$redacted') is True
            and type(value.get('nonempty_in_export')) is bool
            and pointer(result.paths[0]) in redacted):
        qualified = Resolved(result.property, result.scope, 'RESOLVED', result.origin,
                             value['nonempty_in_export'], result.paths, reference=result.reference)
        return check(qualified, expected, bool, observed=True)
    return check(Resolved(result.property, result.scope, 'INVALID', paths=result.paths,
                          reason='Credential marker is not backed by a redacted fact'), expected)


def ntp_authentication(root, path, ntp, ntp_path, redacted):
    keys = identity_index(rows(ntp, ntp_path, ('authentication-key',)), 'key-id')
    chains = identity_index(rows(root, path, ('system', 'security', 'keychains', 'keychain')), 'keychain-name')
    for server, target in rows(ntp, ntp_path, ('server',)):
        key = read(server, target, ('key-id',), valid=lambda v: type(v) is int and v >= 0)
        chain = read(server, target, ('authentication-keychain',))
        if key.status != 'UNKNOWN' and chain.status != 'UNKNOWN':
            yield check(Resolved('ntp/server/authentication', pointer(target), 'AMBIGUOUS',
                                 paths=key.paths + chain.paths, reason='Conflicting key selectors'),
                        'One qualified authentication selector')
        elif chain.status != 'UNKNOWN':
            yield keychain_check(reference_to(chain, chains), redacted, 'Qualified NTP keychain and sending key')
        else:
            if key.status == 'UNKNOWN' or key.value == 0:
                yield absence(target, 'key-id', 'An NTP authentication selector is required',
                              paths=key.paths or (target,), reason='NTP source has no authentication selector')
                continue
            ref = reference_to(key, keys)
            if ref.status != 'RESOLVED':
                yield check(confirmed_target(ref), 'Qualified NTP authentication-key reference')
                continue
            result = secret_check(effective(read(*ref.value, ('key',)), required=True), redacted)
            result['evidence'] = [pointer(p) for p in ref.paths] + result['evidence']
            yield result


def ldp_sources(obj, path, interfaces):
    """Resolve link LSR-ID override, per-link transport, then global transport."""
    if read(obj, path, ('admin-state',)).value == 'disable':
        yield not_applicable(path, 'LDP instance is explicitly disabled', paths=(path,))
        return
    for interface, target in rows(obj, path, ('interface-parameters', 'interface')):
        name = read(interface, target, ('ip-int-name',))
        state = read(interface, target, ('admin-state',), valid=lambda v: v in ('enable','disable'))
        if state.value == 'disable':
            yield not_applicable(target, 'LDP link is explicitly disabled', paths=state.paths)
            continue
        for version in (4, 6):
            family = f'ipv{version}'
            af = read(interface, target, (family,), valid=lambda v: isinstance(v,dict))
            if af.status == 'UNKNOWN':
                continue
            if af.status != 'RESOLVED' or state.status in ('INVALID','AMBIGUOUS'):
                yield check(af if af.status != 'RESOLVED' else state, 'Qualified LDP link configuration')
                continue
            family_state = read(af.value, af.paths[0], ('admin-state',), valid=lambda v: v in ('enable','disable'))
            if family_state.value == 'disable':
                yield not_applicable(target, f'LDP {family} link is explicitly disabled', paths=family_state.paths)
                continue
            if family_state.status in ('INVALID','AMBIGUOUS'):
                yield check(family_state, 'Qualified LDP family administrative state')
                continue
            source = read(af.value, af.paths[0], ('local-lsr-id', 'interface-name'),
                          valid=lambda v: isinstance(v,str) and bool(v))
            if source.status == 'UNKNOWN':
                selector = read(af.value,af.paths[0],('transport-address',),
                                valid=lambda v: v in ('interface','system'))
                # Global selectors are nested under interface-parameters/<AF>.
                if selector.status == 'UNKNOWN':
                    selector = read(obj,path,('interface-parameters',family,'transport-address'),
                                    origin='INHERITED',valid=lambda v: v in ('interface','system'))
                selector = effective(selector,default=f'router/ldp/interface-parameters/{family}/transport-address')
                source = selector
                if selector.value == 'interface':
                    source = replace(name, origin='DERIVED', paths=selector.paths+name.paths)
            result = loopback_source(replace(source, reference=ROUTER_REFERENCE), interfaces,
                                     version=version, allow_interface=True)
            result['evidence'] = list(dict.fromkeys(result['evidence']+[pointer(af.paths[0])]))
            yield result


def cpm_fragment_policy(cpm, path):
    """Evaluate ordered IPv4 rules for the universally quantified ICMP case."""
    filt = read(cpm,path,('ip-filter',),valid=lambda v:isinstance(v,dict))
    expected = 'All IPv4 ICMP fragments to the control plane are dropped'
    if filt.status != 'RESOLVED':
        return check(effective(filt,required=True),expected)
    target = filt.paths[0]
    state = effective(read(filt.value,target,('admin-state',),valid=lambda v:v in ('enable','disable')),
                      default='system/security/cpm-filter/ip-filter/admin-state')
    if state.value != 'enable':
        return check(state,expected,lambda _:False,observed=True)
    final = effective(read(cpm,path,('default-action',),valid=lambda v:v in ('accept','drop')),
                      default='system/security/cpm-filter/default-action')
    decision = ordered_decision(filt.value, target, icmp_fragment_match, cpm_action,
                                replace(final, paths=final.paths + (target,)))
    return check(decision, expected, lambda value: value == 'drop', observed=True)


def icmp_fragment_match(obj, path):
    match = read(obj, path, ('match',), valid=lambda value: isinstance(value, dict))
    if match.status not in ('RESOLVED', 'UNKNOWN'):
        return match
    criteria = match.value or {}
    target = match.paths[0] if match.paths else path
    protocol = read(criteria, target, ('protocol',))
    fragment = read(criteria, target, ('fragment',))
    for item in (protocol, fragment):
        if item.status not in ('RESOLVED', 'UNKNOWN'):
            return item
    proto, frag = protocol.value, fragment.value
    disjoint = (proto in ('tcp', 'udp', 'tcp-udp', 'igmp', 'ospf-igp', 'gre')
                or (type(proto) is int and 0 <= proto <= 255 and proto != 1)
                or frag is False or frag == 'false')
    keys = {key.removeprefix('nokia-conf:') for key in criteria}
    if not disjoint and (not keys <= {'protocol', 'fragment'}
                         or type(proto) is bool or proto not in (None, 'ip', 'icmp', 1, '1')
                         or (frag is not True and frag not in (None, 'true'))):
        return Resolved('cpm/filter/match', pointer(path), 'UNKNOWN', paths=(target,),
                        reason='An earlier CPM rule may overlap the fragment match')
    return Resolved('cpm/filter/match', pointer(path), 'RESOLVED', 'DERIVED', not disjoint, (target,))


def cpm_action(obj, path, default):
    action = read(obj, path, ('action',), valid=lambda value: isinstance(value, dict))
    if action.status == 'RESOLVED' and len(action.value) == 1:
        key, value = next(iter(action.value.items()))
        name = key.removeprefix('nokia-conf:')
        if value == [None] and name in ('drop', 'accept', 'default'):
            if name == 'default':
                return replace(default, paths=action.paths + default.paths)
            return replace(action, value=name)
    return replace(action, status='UNKNOWN', value=None, reason='Effective CPM action not qualified')


def confirmed_target(result):
    if result.status == 'UNKNOWN' and result.reason == 'Reference target not observed':
        return replace(result, status='ABSENT_CONFIRMED', reason='Referenced target absent in the complete input')
    return result


def keychain_check(ref, redacted, expected):
    """Qualify configured entries without selecting a runtime key or using a clock."""
    if ref.status != 'RESOLVED':
        return check(confirmed_target(ref),expected)
    candidates = []
    for direction in ('bidirectional','send','receive'):
        selected = read(*ref.value,(direction,'entry'),valid=lambda value:isinstance(value,list))
        if selected.status in ('INVALID','AMBIGUOUS'):
            return check(selected,expected)
        if isinstance(selected.value,list) and any(not isinstance(item,dict) for item in selected.value):
            return check(replace(selected,status='INVALID',reason='Malformed keychain entries'),expected)
        for entry,path in rows(*ref.value,(direction,'entry')):
            admin = read(entry,path,('admin-state',),valid=lambda v:v in ('enable','disable'))
            if admin.value == 'disable':
                continue
            algorithm = read(entry,path,('algorithm',),valid=lambda value:isinstance(value,str) and bool(value))
            since = read(entry,path,('begin-time',),valid=lambda value:isinstance(value,str) and bool(value))
            credential = secret_check(effective(read(entry,path,('authentication-key',)),required=True),redacted)
            candidates.append(dict(direction=direction,algorithm=algorithm.value,begin_time=since.value,
                                   credential_configured=credential['status']=='PASS',path=pointer(path)))
    if not candidates:
        return absence(ref.value[1],ref.property,expected,paths=ref.paths,
                       reason='Referenced keychain has no eligible configured entries')
    result = check(replace(ref,status='UNKNOWN', value=None,
                           reason='Keychain inventory resolved; active signing and receiving keys require operational time/state'),
                   expected)
    result['keychain_candidates'] = candidates
    return result


def authentication_choice(chain, redacted, keychains, *, keychain_precedence=False):
    """Resolve a mutually exclusive key/keychain choice before considering inheritance."""
    for index in range(len(chain)):
        scope = chain[index:index+1]
        key = inherited(scope, ('authentication-key',))
        name = inherited(scope, ('authentication-keychain',))
        if key.status == name.status == 'UNKNOWN':
            continue
        if key.status != 'UNKNOWN' and name.status != 'UNKNOWN' and not keychain_precedence:
            return check(Resolved('authentication', key.scope, 'AMBIGUOUS', paths=key.paths + name.paths,
                                  reason='Both credential forms are configured'), 'One qualified credential')
        if name.status != 'UNKNOWN':
            ref = reference_to(name, keychains, 'keychain-name')
            return keychain_check(ref, redacted, 'Qualified keychain credential')
        if index:
            key = Resolved(key.property, pointer(chain[0][1]), key.status, 'INHERITED',
                           key.value, key.paths, key.reason, ROUTER_REFERENCE)
        return secret_check(key, redacted)
    path = chain[0][1]
    return absence(path, 'authentication', 'A qualified authentication setting is required', paths=(path,))


def filter_attachments(root, path, family):
    """Observed IPv4/IPv6 filter references on routed interfaces."""
    attachments = {}
    leaf = 'ip' if family == 'ip-filter' else 'ipv6'
    scopes = rows(root, path, ('router',)) + rows(root, path, ('service', 'vprn'))
    endpoints = [row for scope in scopes for row in rows(*scope, ('interface',)) + rows(*scope, ('network-interface',))]
    endpoints += [sap for kind in ('vpls','epipe') for service in rows(root, path, ('service',kind))
                  for sap in rows(*service, ('sap',))]
    endpoints += [sap for kind in ('vprn','ies') for service in rows(root,path,('service',kind))
                  for interface in rows(*service,('interface',)) for sap in rows(*interface,('sap',))]
    for interface, target in endpoints:
        for direction in ('ingress', 'egress'):
            ref = read(interface, target, (direction, 'filter', leaf))
            if isinstance(ref.value, str) and ref.value:
                attachments.setdefault(ref.value, []).extend(ref.paths)
    return attachments


def infrastructure_references(root, path):
    """Explicit reference inventory, independent of service operational state."""
    customers = identity_index(rows(root, path, ('service', 'customer')), 'customer-name')
    sdps = identity_index(rows(root, path, ('service', 'sdp')), 'sdp-id')
    ports = identity_index(rows(root, path, ('port',)), 'port-id')
    lags = identity_index(rows(root, path, ('lag',)), 'lag-name')
    for service in rows(root, path, ('service', 'vpls')):
        ref = read(*service, ('customer',))
        if ref.status != 'UNKNOWN':
            yield reference_to(ref, customers).public()
        for kind in ('spoke-sdp', 'mesh-sdp'):
            for binding in rows(*service, (kind,)):
                ref = read(*binding, ('sdp-bind-id',))
                text = ref.value
                match = re.fullmatch(r'([0-9]{1,5}):([0-9]{1,10})', text) if isinstance(text, str) else None
                if match and 1 <= int(match[1]) <= 32767 and 1 <= int(match[2]) <= 4294967295:
                    result = reference_to(replace(ref, value=int(match[1])), sdps)
                elif ref.status == 'RESOLVED':
                    result = replace(ref, status='INVALID', value=None, reason='Invalid SDP binding identity')
                else:
                    result = ref
                yield result.public()
    for scope in rows(root, path, ('router',)):
        for interface in rows(*scope, ('interface',)):
            ref = read(*interface, ('port',))
            if ref.status == 'UNKNOWN':
                continue
            if isinstance(ref.value, str):
                # VLAN encapsulation remains on the interface reference.
                ref = replace(ref, value=ref.value.split(':', 1)[0])
                candidates = lags if ref.value.startswith('lag-') else ports
                ref = reference_to(ref, candidates)
            elif ref.status == 'RESOLVED':
                ref = replace(ref, status='INVALID', value=None, reason='Invalid port or LAG identifier')
            yield ref.public()


def vpls_targeted_peers(root, path):
    """Targets requested by enabled, LDP-signaled SDPs attached to a VPLS."""
    sdps = identity_index(rows(root,path,('service','sdp')),'sdp-id')
    used = set()
    for service in rows(root,path,('service','vpls')):
        if read(*service,('admin-state',)).value == 'disable':
            continue
        for kind in ('spoke-sdp','mesh-sdp'):
            for binding in rows(*service,(kind,)):
                ref = read(*binding,('sdp-bind-id',))
                if not isinstance(ref.value,str):
                    continue
                match = re.fullmatch(r'([0-9]{1,5}):[0-9]{1,10}',ref.value)
                if not match:
                    continue
                resolved = reference_to(replace(ref,value=int(match[1])),sdps)
                if resolved.status != 'RESOLVED':
                    continue
                sdp,target = resolved.value
                if target in used or read(sdp,target,('ldp',)).value is not True:
                    continue
                if read(sdp,target,('admin-state',)).value != 'enable':
                    continue
                used.add(target)
                far_end = read(sdp,target,('far-end','ip-address'),valid=lambda v:address(v) is not None)
                yield replace(far_end,paths=resolved.paths+far_end.paths)
