"""Static IGP/LDP synchronization on links in the Base routing instance."""
from dataclasses import replace

from .resolution import UNOBSERVED, address, check, effective, read, read_collection, read_effective, reference_to

GUIDE = 'https://documentation.nokia.com/sr/25-7/7750-sr/cli-books/classic-cli-command-reference/classic-l-commands-l2-1.html#ldp-sync-timer'


def admin(obj, path, parts=('admin-state',)):
    return read_effective(obj, path, parts, valid=lambda value: value in ('enable', 'disable'))


def review(result, reason):
    return replace(result, status='UNKNOWN', value=None, reason=reason)


def entries(obj, path, parts, key, issues):
    observed = read_collection(obj, path, parts, keys=(key,))
    if observed.status in ('INVALID', 'AMBIGUOUS'):
        issues.append(observed.observation)
    return observed.entries


def active_ldp(router, path, issues):
    ldp = read(router, path, ('ldp',), valid=lambda value: isinstance(value, dict))
    if ldp.status != 'RESOLVED':
        if ldp.reason != UNOBSERVED:
            issues.append(ldp)
        return {}
    state = admin(router, path, ('ldp', 'admin-state'))
    if state.value != 'enable':
        if state.status != 'RESOLVED':
            issues.append(state)
        return {}
    result = {}
    for obj, target in entries(router, path, ('ldp', 'interface-parameters', 'interface'), 'ip-int-name', issues):
        name = read(obj, target, ('ip-int-name',), valid=lambda value: isinstance(value, str) and bool(value))
        if name.status != 'RESOLVED':
            continue
        link = admin(obj, target)
        if link.value == 'disable':
            continue
        if link.status != 'RESOLVED':
            issues.append(link)
            continue
        families = {}
        for family in ('ipv4', 'ipv6'):
            presence = read(obj, target, (family,), valid=lambda value: isinstance(value, dict))
            if presence.reason == UNOBSERVED:
                continue
            if presence.status != 'RESOLVED':
                issues.append(presence)
                continue
            enabled = admin(obj, target, (family, 'admin-state'))
            if enabled.value == 'enable':
                families[family] = presence
            elif enabled.status != 'RESOLVED':
                issues.append(enabled)
        if families:
            result[name.value] = (name, families)
    return result


def configured_links(router, path, protocol, instance_key, issues):
    for instance, target in entries(router, path, (protocol,), instance_key, issues):
        state = admin(instance, target)
        if state.value == 'disable':
            continue
        if state.status != 'RESOLVED':
            issues.append(state)
            continue
        sync = read_effective(instance, target, ('ldp-sync',), valid=lambda value: type(value) is bool)
        scopes = (entries(instance, target, ('area',), 'area-id', issues) if protocol in ('ospf', 'ospf3')
                  else ((instance, target),))
        for scope, scope_path in scopes:
            for interface, link in entries(scope, scope_path, ('interface',), 'interface-name', issues):
                yield interface, link, sync


def base_results(router, path):
    issues = []
    ldp = active_ldp(router, path, issues)
    if not ldp:
        yield from issues
        return
    interfaces = read_collection(router, path, ('interface',), keys=('interface-name',))
    for protocol, key in (('ospf', 'ospf-instance'), ('ospf3', 'ospf-instance'), ('isis', 'isis-instance')):
        for obj, target, sync in configured_links(router, path, protocol, key, issues):
            name = read(obj, target, ('interface-name',), valid=lambda value: isinstance(value, str))
            if name.status != 'RESOLVED' or name.value not in ldp or name.value == 'system':
                continue
            ldp_name, families = ldp[name.value]
            if protocol == 'ospf' and 'ipv4' not in families:
                continue
            link = admin(obj, target)
            passive = (read_effective(obj, target, ('passive',), valid=lambda value: type(value) is bool)
                       if protocol == 'isis' else read(obj, target, ('passive',), valid=lambda value: type(value) is bool))
            if link.value == 'disable' or passive.value is True:
                continue
            unresolved = next((item for item in (link, passive) if item.status != 'RESOLVED'), None)
            if unresolved is not None and unresolved.reason != UNOBSERVED:
                yield unresolved
                continue
            if protocol == 'ospf3' and 'ipv6' not in families:
                yield review(name, 'OSPFv3 address-family participation on an IPv4-only LDP link is unqualified')
                continue
            interface = reference_to(name, interfaces, 'interface-name', complete=True)
            if interface.status != 'RESOLVED':
                yield review(interface, 'Participating routed interface could not be qualified')
                continue
            obj_if, path_if = interface.value
            active = read(obj_if, path_if, ('admin-state',), valid=lambda value: value in ('enable', 'disable'))
            if active.value == 'disable' or read(obj_if, path_if, ('flavor',)).value == 'pdn':
                continue
            if active.status != 'RESOLVED':
                yield active if active.reason != UNOBSERVED else review(
                    replace(active, paths=interface.paths), 'Base L3 interface administrative state is unobserved; '
                    'IGP and LDP administration does not establish the parent interface state')
                continue
            if passive.status != 'RESOLVED':
                yield review(replace(passive, paths=interface.paths),
                             'Effective passive state is unobserved on the qualified interface')
                continue
            if protocol == 'isis' and read(obj, target, ('level',)).reason != UNOBSERVED:
                yield review(name, 'IS-IS per-level passive settings require qualification')
                continue
            if protocol == 'ospf':
                ipv4 = read(obj_if, path_if, ('ipv4', 'primary', 'address'),
                            valid=lambda value: address(value) is not None and address(value).version == 4)
                if ipv4.status != 'RESOLVED':
                    yield review(ipv4, 'Numbered IPv4 interface required for the qualified OSPF/LDP subset')
                    continue
            paths = interface.paths + ldp_name.paths + tuple(p for item in families.values() for p in item.paths)
            yield replace(sync, paths=sync.paths + paths)
            timer = effective(read(obj_if, path_if, ('ldp-sync-timer', 'seconds'),
                                   valid=lambda value: type(value) is int and 1 <= value <= 1800), required=True)
            yield replace(timer, paths=timer.paths + paths)
    yield from issues


def evaluate(root, path):
    issues = []
    for router, target in entries(root, path, ('router',), 'router-name', issues):
        if read(router, target, ('router-name',)).value != 'Base':
            continue
        for result in base_results(router, target):
            yield check(replace(result, reference=GUIDE), 'Configured IGP/LDP synchronization and link timer',
                        lambda value: value is not False)
    for issue in issues:
        yield check(issue, 'Qualified Base router inventory')
