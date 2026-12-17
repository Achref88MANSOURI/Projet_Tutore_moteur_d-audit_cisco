"""Resolve configured DCP enforcement from the endpoint through its policer."""
from dataclasses import replace

from .core import pointer
from .resolution import Resolved, UNOBSERVED, check, read, read_collection, read_effective, reference_to

POLICIES = ('system', 'security', 'dist-cpu-protection', 'policy')
GUIDE = 'https://documentation.nokia.com/sr/25-7/7x50-shared/system-management/security-system-management.html'
EXPECTED = 'Configured DCP policy enforces a finite limit on at least one protocol class'


def text(value):
    return isinstance(value, str) and bool(value.strip())


def unclear(item, reason):
    return replace(item, status='UNKNOWN', value=None, reason=reason, reference=GUIDE)


def assess_rate(obj, path):
    rates = []
    for unit, lower, upper in (('packets', 0, 8000), ('kbps', 1, 20000000)):
        rate = read(obj, path, ('rate', unit, 'limit'), valid=lambda value: value == 'max' or (
            type(value) is int and lower <= value <= upper))
        if rate.reason != UNOBSERVED:
            rates.append(rate)
    anchor = read(obj, path, ('exceed-action', 'action'), valid=lambda value: value in ('discard', 'low-priority', 'none'))
    if len(rates) != 1:
        return unclear(anchor, 'No single packet or bit-rate limit is qualified')
    rate, = rates
    if rate.status != 'RESOLVED':
        return rate
    if rate.value == 'max':
        return replace(rate, value=False, reason='The configured DCP limit is max')
    if anchor.status != 'RESOLVED':
        return unclear(anchor, 'The action applied above the DCP limit is unobserved')
    return replace(rate, value=anchor.value in ('discard', 'low-priority'), paths=rate.paths + anchor.paths)


def policies_for_link(endpoint, path, policies, default=None):
    assigned = read(endpoint, path, ('dist-cpu-protection',), valid=text)
    if assigned.reason == UNOBSERVED and default:
        assigned = replace(assigned, status='RESOLVED', origin='DERIVED', value=default, paths=(path,), reference=GUIDE)
    if assigned.status != 'RESOLVED':
        yield unclear(assigned, 'Effective DCP attachment is unobserved for this endpoint')
        return
    builtin = assigned.value in ('_default-access-policy', '_default-network-policy', '_default-port-policy')
    reference = reference_to(assigned, policies, 'policy-name', complete=True)
    if reference.status != 'RESOLVED':
        if builtin and reference.status == 'ABSENT_CONFIRMED':
            yield unclear(assigned, 'The built-in policy may exist outside the observed policy definitions')
        else:
            yield reference
        return
    policy, target = reference.value
    protocols = read_collection(policy, target, ('protocol',), keys=('protocol-name',))
    static = read_collection(policy, target, ('static-policer',), keys=('policer-name',))
    if protocols.status in ('INVALID', 'AMBIGUOUS'):
        yield protocols.observation
        return
    results = []
    for protocol, location in protocols.entries:
        mechanisms = [read(protocol, location, ('enforcement', name)) for name in
                      ('static', 'dynamic', 'dynamic-local-mon-bypass', 'shared')]
        configured = [choice for choice in mechanisms if choice.reason != UNOBSERVED]
        if len(configured) > 1:
            results.append(unclear(replace(configured[0], paths=tuple(p for field in configured for p in field.paths)),
                                   'Conflicting DCP enforcement choices'))
            continue
        attachment = read(protocol, location, ('enforcement', 'static', 'policer-name'), valid=text)
        if attachment.reason == UNOBSERVED:
            results.append(dynamic_or_other(protocol, location, policy, target))
            continue
        policer = reference_to(attachment, static, 'policer-name', complete=True)
        if policer.status != 'RESOLVED':
            results.append(policer)
            continue
        rate = assess_rate(*policer.value)
        results.append(replace(rate, paths=reference.paths + policer.paths + rate.paths, reference=GUIDE))
    successful = next((item for item in results if item.status == 'RESOLVED' and item.value is True), None)
    if successful is not None:
        yield successful
    elif results:
        yield from results
    else:
        yield replace(assigned, status='ABSENT_CONFIRMED', value=None, paths=reference.paths,
                      reason='The observed DCP policy contains no configured protocol classes')


def dynamic_or_other(protocol, location, policy, path):
    monitor = read(protocol, location, ('enforcement', 'dynamic', 'mon-policer-name'), valid=text)
    if monitor.reason != UNOBSERVED:
        monitors = read_collection(policy, path, ('local-monitoring-policer',), keys=('policer-name',))
        reference = reference_to(monitor, monitors, 'policer-name', complete=True)
        if reference.status != 'RESOLVED':
            return reference
        return unclear(reference, 'Dynamic DCP depends on the endpoint forwarding-plane policer pool')
    shared = read(protocol, location, ('enforcement', 'shared', 'shared-policer-name'), valid=text)
    if shared.reason != UNOBSERVED:
        return unclear(shared, 'The shared DCP policer association and its effective rate require qualification')
    return Resolved('enforcement', monitor.scope, 'UNKNOWN', 'UNQUALIFIED', None, (location,),
                    'Default or explicit dynamic bypass still depends on dynamic policer parameters', GUIDE)


def evaluate(root, path):
    policies = read_collection(root, path, POLICIES, keys=('policy-name',))
    routers = read_collection(root, path, ('router',), keys=('router-name',))
    services = read_collection(root, path, ('service', 'vpls'), keys=('service-name',))
    for inventory in (routers, services):
        if inventory.status in ('INVALID', 'AMBIGUOUS'):
            yield check(inventory.observation, EXPECTED)
    for router, target in routers.entries:
        if read(router, target, ('router-name',)).value != 'Base':
            continue
        interfaces = read_collection(router, target, ('interface',), keys=('interface-name',))
        if interfaces.status in ('INVALID', 'AMBIGUOUS'):
            yield check(interfaces.observation, EXPECTED)
        for endpoint, location in interfaces.entries:
            if read(endpoint, location, ('interface-name',)).value == 'system' or read(endpoint, location, ('flavor',)).value == 'pdn':
                continue
            state = read(endpoint, location, ('admin-state',), valid=lambda value: value in ('enable', 'disable'))
            if state.value == 'disable':
                continue
            if state.status != 'RESOLVED':
                if any(read(endpoint, location, (name,)).reason != UNOBSERVED
                       for name in ('dist-cpu-protection', 'port')):
                    yield check(state, EXPECTED)
                continue
            for result in policies_for_link(endpoint, location, policies):
                yield check(replace(result, scope=pointer(location), paths=state.paths + result.paths), EXPECTED, bool)
    for service, target in services.entries:
        state = read_effective(service, target, ('admin-state',), valid=lambda value: value in ('enable', 'disable'))
        if state.value == 'disable':
            continue
        if state.status != 'RESOLVED':
            yield check(state, EXPECTED)
            continue
        yield from services_endpoints(service, target, 'sap', 'sap-id', policies, state.paths, '_default-access-policy')
    vprns = read_collection(root, path, ('service', 'vprn'), keys=('service-name',))
    if vprns.status in ('INVALID', 'AMBIGUOUS'):
        yield check(vprns.observation, EXPECTED)
    for service, target in vprns.entries:
        state = admin(service, target)
        if state.value == 'disable':
            continue
        if state.status != 'RESOLVED':
            yield check(state, EXPECTED)
            continue
        yield from services_endpoints(service, target, 'network-interface', 'interface-name', policies, state.paths)
        interfaces = read_collection(service, target, ('interface',), keys=('interface-name',))
        if interfaces.status in ('INVALID', 'AMBIGUOUS'):
            yield check(interfaces.observation, EXPECTED)
        for interface, location in interfaces.entries:
            state_if = admin(interface, location)
            if state_if.status != 'RESOLVED':
                yield check(state_if, EXPECTED)
            elif state_if.value == 'enable':
                yield from services_endpoints(interface, location, 'sap', 'sap-id', policies,
                                              state.paths + state_if.paths, '_default-access-policy')


def admin(obj, path):
    return read_effective(obj, path, ('admin-state',), valid=lambda value: value in ('enable', 'disable'))


def services_endpoints(obj, path, branch, key, policies, context_paths, default=None):
    links = read_collection(obj, path, (branch,), keys=(key,))
    if links.status in ('INVALID', 'AMBIGUOUS'):
        yield check(links.observation, EXPECTED)
    for endpoint, location in links.entries:
        state = admin(endpoint, location)
        if state.status != 'RESOLVED':
            yield check(state, EXPECTED)
        elif state.value == 'enable':
            for result in policies_for_link(endpoint, location, policies, default):
                yield check(replace(result, scope=pointer(location), paths=context_paths + state.paths + result.paths),
                            EXPECTED, bool)
