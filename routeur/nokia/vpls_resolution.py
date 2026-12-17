"""Configured VPLS pseudowire roles for the DISA mesh-SDP subset."""
import re
from dataclasses import replace

from .resolution import UNOBSERVED, check, read, read_collection, read_effective, reference_to

GUIDE = 'https://documentation.nokia.com/sr/25-7/7x50-shared/layer-2-services-evpn/virtual-private-lan-service.html'


def evaluate(root, path):
    services = read_collection(root, path, ('service', 'vpls'), keys=('service-name',))
    sdps = read_collection(root, path, ('service', 'sdp'), keys=('sdp-id',))
    expected = 'Active configured conventional VPLS SDP bindings use mesh forwarding'
    if services.status in ('INVALID', 'AMBIGUOUS'):
        yield check(services.observation, expected)
        return
    for service, target in services.entries:
        state = read_effective(service, target, ('admin-state',), valid=lambda value: value in ('enable', 'disable'))
        if state.value == 'disable':
            continue
        if state.status != 'RESOLVED':
            yield check(state, expected)
            continue
        special = [read(service, target, (name,)) for name in ('bgp-evpn', 'bgp-ad', 'pbb-type', 'pbb', 'etree', 'm-vpls')]
        if any(item.reason != UNOBSERVED and item.value is not False for item in special):
            alternatives = [item for item in special if item.reason != UNOBSERVED and item.value is not False]
            for alternative in alternatives:
                yield check(replace(alternative, status='UNKNOWN', value=None, reference=GUIDE,
                                    reason='Alternative VPLS forwarding topology requires qualification'), expected)
            continue
        for kind in ('mesh-sdp', 'spoke-sdp'):
            bindings = read_collection(service, target, (kind,), keys=('sdp-bind-id',))
            if bindings.status in ('INVALID', 'AMBIGUOUS'):
                yield check(bindings.observation, expected)
            for obj, binding in bindings.entries:
                result = binding_role(obj, binding, kind, sdps)
                if result is not None:
                    yield check(replace(result, paths=state.paths + result.paths, reference=GUIDE),
                                expected, lambda value: value == 'mesh-sdp')


def binding_role(obj, path, kind, sdps):
    state = read_effective(obj, path, ('admin-state',), valid=lambda value: value in ('enable', 'disable'))
    if state.value == 'disable':
        return None
    if state.status != 'RESOLVED':
        return state
    name = read(obj, path, ('sdp-bind-id',), valid=lambda value: (
        isinstance(value, str) and re.fullmatch(r'[0-9]{1,5}:[0-9]{1,10}', value) is not None))
    if name.status != 'RESOLVED':
        return name
    sdp, vc = map(int, name.value.split(':'))
    if not 1 <= sdp <= 32767 or not 1 <= vc <= 4294967295:
        return replace(name, status='INVALID', value=None, reason='SDP or VC identifier out of range')
    endpoint = reference_to(replace(name, value=sdp), sdps, 'sdp-id', complete=True)
    if endpoint.status != 'RESOLVED':
        return replace(endpoint, status='AMBIGUOUS' if endpoint.status == 'AMBIGUOUS' else 'UNKNOWN',
                       reason=endpoint.reason or 'SDP definition is unqualified')
    active = read(*endpoint.value, ('admin-state',), valid=lambda value: value in ('enable', 'disable'))
    if active.value == 'disable':
        return None
    if active.status != 'RESOLVED':
        return replace(active, paths=endpoint.paths + active.paths)
    return replace(endpoint, value=kind, paths=endpoint.paths + state.paths + active.paths)
