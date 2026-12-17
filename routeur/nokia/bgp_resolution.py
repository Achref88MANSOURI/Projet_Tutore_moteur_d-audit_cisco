"""BGP checks sharing one neighbor/group resolution per routing instance."""
from dataclasses import replace

from .audit_v14 import BGP_REJECT
from .resolution import (BGP_GUIDE, UNOBSERVED, Resolved, absence, address, check, effective, identity_index,
                         inherited, interface_sources, loopback_source, read, read_effective, reference_to, rows)
from .core import pointer, schema_path
from .routing_auth_resolution import bgp_credentials

BGP_RULES = (827, 830, 856, 890)


def uint(value, maximum=4294967295):
    return type(value) is int and 1 <= value <= maximum


def review(findings, rules, path, reason, evidence=()):
    for key in rules:
        item = Resolved('bgp/neighbor', pointer(path), 'UNKNOWN', paths=evidence, reason=reason)
        findings[key].append(check(item, 'Qualified BGP neighbor and AS relationship'))


def evaluate_bgp(scope, path, findings, redacted, keychains):
    bgp = read(scope, path, ('bgp',))
    if bgp.status != 'RESOLVED' or not isinstance(bgp.value, dict):
        if bgp.status in ('INVALID', 'AMBIGUOUS') or bgp.status == 'RESOLVED':
            review(findings, (912, 885), path, 'BGP instance shape is unqualified', bgp.paths)
        return
    bgp_obj, bgp_path = bgp.value, bgp.paths[0]
    groups = rows(bgp_obj, bgp_path, ('group',))
    group_index = identity_index(groups, 'group-name')
    interfaces = list(interface_sources(scope, path))
    confederations = [read(*target, ('confederation',)) for target in ((bgp_obj, bgp_path), (scope, path))]
    dynamics = [read(group, target, ('dynamic-neighbor',)) for group, target in groups]
    if any(item.status == 'RESOLVED' for item in confederations + dynamics):
        review(findings, BGP_RULES, bgp_path, 'Dynamic neighbors or confederation require qualification', (bgp_path,))
    reject_rules = (BGP_REJECT,)
    auth_rules = (912, 885)
    if schema_path(path) == 'service/vprn':
        service_state = effective(read(scope, path, ('admin-state',), valid=lambda v: v in ('enable', 'disable')),
                                  default='service/vprn/admin-state')
        if service_state.value == 'disable':
            findings[BGP_REJECT].append(inapplicable(path, service_state.paths, 'VPRN is administratively disabled'))
            reject_rules = ()
            auth_rules = ()
        elif service_state.status != 'RESOLVED':
            findings[BGP_REJECT].append(check(service_state, 'Qualified VPRN administrative state'))
            reject_rules = ()
            review(findings, auth_rules, path, 'Qualified VPRN administrative state', service_state.paths)
            auth_rules = ()
    if auth_rules and any(item.status != 'UNKNOWN' for item in dynamics):
        review(findings, auth_rules, bgp_path, 'Dynamic BGP session authentication is unqualified', (bgp_path,))
    confederation = any(item.status != 'UNKNOWN' for item in confederations)
    if reject_rules and (confederation or any(item.status != 'UNKNOWN' for item in dynamics)):
        review(findings, reject_rules, bgp_path, 'Dynamic neighbors or confederation require qualification', (bgp_path,))
        if confederation:
            reject_rules = ()
    applicable_rules = BGP_RULES + reject_rules
    for peer, target in rows(bgp_obj, bgp_path, ('neighbor',)):
        peer_identity = read(peer, target, ('ip-address',), valid=lambda value: address(value) is not None)
        if peer_identity.status != 'RESOLVED':
            review(findings, applicable_rules + auth_rules, target, 'BGP neighbor address not qualified', peer_identity.paths)
            continue
        group_ref = read(peer, target, ('group',))
        group = reference_to(group_ref, group_index)
        if group.status != 'RESOLVED':
            review(findings, applicable_rules + auth_rules, target, group.reason or 'BGP group not observed', group.paths)
            continue
        chain = [(peer, target), group.value, (bgp_obj, bgp_path)]
        admin = [read(obj, branch, ('admin-state',), valid=lambda v:v in ('enable','disable'))
                 for obj,branch in chain]
        admin_paths = tuple(path for item in admin for path in item.paths)
        if any(item.status in ('INVALID','AMBIGUOUS') for item in admin):
            review(findings, applicable_rules + auth_rules, target, 'BGP administrative state is invalid or ambiguous', admin_paths)
            continue
        if any(item.value == 'disable' for item in admin):
            for key in applicable_rules:
                findings[key].append(inapplicable(target, peer_identity.paths+group.paths+admin_paths,
                                                  'BGP session is administratively disabled in its hierarchy'))
            continue
        if auth_rules:
            bgp_credentials(chain, findings, redacted, keychains)
        remote = inherited(chain, ('peer-as',), valid=uint, reference=BGP_GUIDE)
        local = inherited(chain, ('local-as', 'as-number'), valid=uint, reference=BGP_GUIDE)
        if local.status == 'UNKNOWN':
            local = read(scope, path, ('autonomous-system',), origin='INHERITED', valid=uint)
        relationship_paths = peer_identity.paths + group.paths + remote.paths + local.paths + admin_paths
        if remote.status != 'RESOLVED' or local.status != 'RESOLVED':
            review(findings, applicable_rules, target, 'Local or remote AS not qualified', relationship_paths)
            continue
        kind = inherited(chain, ('type',), valid=lambda v: v in ('internal', 'external', 'no-type'),
                         reference=BGP_GUIDE)
        expected_type = 'internal' if remote.value == local.value else 'external'
        if kind.status in ('INVALID', 'AMBIGUOUS') or (
                kind.status == 'RESOLVED' and kind.value not in (expected_type, 'no-type')):
            review(findings, applicable_rules, target, 'Configured BGP type conflicts with AS relationship or is invalid',
                   relationship_paths + kind.paths)
            continue
        relationship_paths += kind.paths
        if remote.value == local.value:
            for key in (827, 856, 890) + reject_rules:
                findings[key].append(inapplicable(target, relationship_paths, 'Observed peer is iBGP'))
            peer_addr = address(peer_identity.value)
            source = inherited(chain[:2], ('local-address',), valid=lambda v: isinstance(v, str) and bool(v),
                               reference=BGP_GUIDE)
            if source.status == 'UNKNOWN':
                configured_global = read(bgp_obj, bgp_path, ('local-address',))
                if configured_global.status != 'UNKNOWN':
                    source = Resolved(source.property, source.scope, 'UNKNOWN', paths=configured_global.paths,
                                      reason='Global local-address syntax is not qualified for SR OS 25.7',
                                      reference=BGP_GUIDE)
            result = loopback_source(source, interfaces, version=peer_addr.version, allow_interface=True)
            if source.status == 'RESOLVED' and result['reason'] == 'Source address or interface target not observed in this routing instance':
                result = absence(target, 'local-address', 'Source must match a configured loopback in this instance',
                                 paths=source.paths, reason='Configured source has no matching interface address in this instance')
                result['resolution']['source_origin'] = source.origin
                result['observed'] = source.value
            findings[830].append(with_relationship(result, relationship_paths))
            continue
        findings[830].append(inapplicable(target, relationship_paths, 'Observed peer is eBGP'))
        for key, leaf, valid, predicate, criterion in (
            (827, 'enforce-first-as', lambda value: type(value) is bool, bool, 'Enforce First AS enabled'),
            (890, 'ttl-security', lambda value: uint(value, 255), bool, 'Configured GTSM TTL in 1–255'),
        ):
            value = inherited(chain, (leaf,), valid=valid, reference=BGP_GUIDE)
            value = effective(value, default='router/bgp/enforce-first-as' if key == 827 else None, required=True)
            findings[key].append(with_relationship(check(value, criterion, predicate, observed=True),
                                                   relationship_paths))
        evaluate_limits(chain, relationship_paths, findings[856])
        if reject_rules:
            findings[BGP_REJECT].extend(default_reject(chain, relationship_paths))


def default_reject(chain, relationship_paths):
    """Use the nearest configured context and qualify both directions."""
    criterion = 'Configured eBGP default rejection'
    for level, (obj, path) in enumerate(chain):
        context = read(obj, path, ('ebgp-default-reject-policy',), valid=lambda value: isinstance(value, dict))
        if context.reason == UNOBSERVED:
            continue
        if context.status != 'RESOLVED':
            yield with_relationship(check(context, criterion), relationship_paths)
            return
        for direction in ('import', 'export'):
            parts = ('ebgp-default-reject-policy', direction)
            if schema_path(path).endswith(('/group', '/neighbor')):
                value = read_effective(obj, path, parts, presence=parts[:1], valid=lambda item: type(item) is bool)
            else:
                value = read(obj, path, parts, valid=lambda item: type(item) is bool)
            if value.status == 'UNKNOWN':
                value = replace(value, paths=context.paths,
                                reason='Omitted direction depends on configuration origin and inheritance')
            origin = 'INHERITED' if level and value.origin == 'EXPLICIT' else value.origin
            value = replace(value, scope=pointer(chain[0][1]), origin=origin, reference=value.reference or BGP_GUIDE)
            yield with_relationship(check(value, criterion + ' for ' + direction, bool, observed=True),
                                    relationship_paths + context.paths)
        return
    value = Resolved('ebgp-default-reject-policy', pointer(chain[0][1]), 'UNKNOWN', reference=BGP_GUIDE,
                     reason='The SR OS default depends on configuration origin, mode and release history')
    yield with_relationship(check(value, criterion), relationship_paths)


def with_relationship(result, paths):
    result['evidence'] = list(dict.fromkeys(result['evidence'] + [pointer(p) for p in paths]))
    result['applicability'] = 'APPLICABLE'
    return result


def inapplicable(target, paths, reason):
    item = Resolved('bgp/neighbor', pointer(target), 'NOT_APPLICABLE', paths=paths, reason=reason)
    result = check(item, 'Peer AS relationship')
    return dict(result, status='NOT_APPLICABLE', applicability='NOT_APPLICABLE')


def evaluate_limits(chain, relationship_paths, checks):
    previous_count = len(checks)
    families = inherited(chain, ('family',), valid=lambda v: isinstance(v, dict), reference=BGP_GUIDE)
    if families.status not in ('RESOLVED', 'UNKNOWN'):
        checks.append(with_relationship(check(families, 'Explicit IPv4/IPv6 family configuration'),
                                        relationship_paths))
        return
    for family in ('ipv4', 'ipv6'):
        enabled = (read(families.value, families.paths[0], (family,), scope=families.scope,
                        origin=families.origin, valid=lambda v: type(v) is bool)
                   if families.status == 'RESOLVED' else families)
        level = ''
        if families.status == 'RESOLVED' and families.paths[0][:-1] != chain[-1][1]:
            level = 'neighbor/' if families.paths[0][:-1] == chain[0][1] else 'group/'
        enabled = effective(enabled, default=f'router/bgp/{level}family/{family}')
        if enabled.status != 'RESOLVED':
            checks.append(with_relationship(check(enabled, f'Explicit {family} family enablement'),
                                            relationship_paths))
            continue
        if not enabled.value:
            continue
        results = family_limit(chain, family)
        for result in results:
            result['family_resolution'] = enabled.public() | {'effective_value': enabled.value}
        checks.extend(with_relationship(result, relationship_paths + enabled.paths)
                      for result in results)
    if len(checks) == previous_count:
        # Both members may be false while another MP-BGP family is active.
        review({856: checks}, (856,), chain[0][1], 'No IPv4 or IPv6 unicast family qualified')


def family_limit(chain, family):
    scope = pointer(chain[0][1])
    for index, (obj, path) in enumerate(chain[:2]):
        limits = read(obj, path, ('prefix-limit',))
        if limits.status == 'UNKNOWN':
            continue
        if limits.status != 'RESOLVED':
            return [check(limits, f'Qualified {family} prefix-limit list')]
        matches = [(item, p) for item, p in rows(obj, path, ('prefix-limit',))
                   if read(item, p, ('family',)).value == family]
        if not isinstance(limits.value, list) or any(
            not isinstance(item, dict) or not isinstance(read(item, path, ('family',)).value, str)
            for item in limits.value
        ):
            return [check(Resolved('prefix-limit', scope, 'INVALID', paths=limits.paths,
                                   reason='Prefix-limit list or family key is invalid'), family)]
        if len(matches) > 1:
            return [check(Resolved('prefix-limit', scope, 'AMBIGUOUS', paths=tuple(p for _, p in matches),
                                   reason='Duplicate address-family limit'), family)]
        if matches:
            item, target = matches[0]
            origin = 'INHERITED' if index else 'EXPLICIT'
            maximum = effective(read(item, target, ('maximum',), scope=scope, origin=origin, valid=uint), required=True)
            log = read(item, target, ('log-only',), scope=scope, origin=origin, valid=lambda v: type(v) is bool)
            log = effective(log, default=f'router/bgp/{"group" if index else "neighbor"}/prefix-limit/log-only')
            return [check(maximum, f'{family} maximum prefixes is positive', bool, observed=True),
                    check(log, f'{family} limit enforces disconnection', lambda v: not v, observed=True)]
    missing = Resolved('prefix-limit/' + family, scope, 'ABSENT_CONFIRMED', reason='Required address-family limit absent')
    return [check(missing, f'{family} maximum prefixes and enforcement')]
