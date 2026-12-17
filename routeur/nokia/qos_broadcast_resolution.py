"""Qualify the configured PIR used by conventional VPLS ingress broadcast."""
from dataclasses import replace

from .core import pointer
from .resolution import Resolved, UNOBSERVED, check, read, read_collection, read_effective, reference_to

GUIDE = 'https://documentation.nokia.com/sr/25-7/7750-sr/books/qos/service-ingress-egress-qos-policies.html'
SAP_INGRESS = ('ingress', 'qos', 'sap-ingress')
EXPECTED = 'VPLS SAP broadcast selects a queue or policer with a finite configured administrative PIR'


def unclear(item, reason):
    return replace(item, status='UNKNOWN', value=None, reason=reason, reference=GUIDE)


def admin(obj, path):
    return read_effective(obj, path, ('admin-state',), valid=lambda value: value in ('enable', 'disable'))


def value_name(value):
    return isinstance(value, str) and bool(value)


def finite(value):
    return type(value) is int and 0 < value <= 4294967295


def pir(obj, path):
    return read(obj, path, ('rate', 'pir'), valid=lambda value: value == 'max' or finite(value))


def rate_at_sap(sap, path, policy, target, binding, kind):
    key = kind + '-id'
    definitions = read_collection(policy, target, (kind,), keys=(key,))
    device = reference_to(binding, definitions, key, complete=True)
    builtin_queue = kind == 'queue' and binding.value == 11 and device.status == 'ABSENT_CONFIRMED'
    if device.status != 'RESOLVED' and not builtin_queue:
        return device
    overrides = read_collection(sap, path, SAP_INGRESS + ('overrides', kind), keys=(key,))
    override = reference_to(binding, overrides, key, complete=True)
    if override.status not in ('RESOLVED', 'ABSENT_CONFIRMED'):
        return override
    selected = None
    if override.status == 'RESOLVED':
        if read(*override.value, ('percent-rate',)).reason != UNOBSERVED:
            return unclear(override, 'Percentage rate override depends on the qualified SAP capacity')
        selected = pir(*override.value)
    if selected is None or selected.reason == UNOBSERVED:
        if builtin_queue:
            selected = replace(binding, origin='DERIVED', value='max', reference=GUIDE)
        else:
            if read(*device.value, ('percent-rate',)).reason != UNOBSERVED:
                return unclear(device, 'Percentage rate depends on the qualified SAP capacity')
            if kind == 'queue' and binding.value != 11:
                multipoint = read(*device.value, ('multipoint',))
                if multipoint.value is not True:
                    return unclear(device, 'Broadcast queue is not qualified as multipoint')
            selected = pir(*device.value)
            if selected.reason == UNOBSERVED:
                selected = replace(selected, status='RESOLVED', origin='YANG_DEFAULT', value='max', reference=GUIDE)
    return replace(selected, paths=device.paths + override.paths + selected.paths, reference=GUIDE)


def broadcast_rate(sap, path, link, policies):
    if any(read(sap, path, branch).reason != UNOBSERVED for branch in (
        SAP_INGRESS + ('fp-redirect-group',), ('ingress', 'shared-policer'),
        SAP_INGRESS + ('overrides', 'ip-criteria'), SAP_INGRESS + ('overrides', 'ipv6-criteria'),
    )):
        return unclear(link, 'The SAP redirects, shares or overrides broadcast classification')
    target = reference_to(link, policies, 'sap-ingress-policy-name', complete=True)
    if target.status != 'RESOLVED':
        if target.status == 'ABSENT_CONFIRMED' and link.value == 'default':
            return replace(link, value='max', reference=GUIDE,
                           reason='Immutable default SAP ingress policy maps broadcast to an unlimited multipoint queue')
        return target
    policy, policy_path = target.value
    for criterion in ('ingress-classification-policy', 'mac-criteria', 'ip-criteria', 'ipv6-criteria'):
        field = read(policy, policy_path, (criterion,))
        if field.reason != UNOBSERVED and field.value != {}:
            return unclear(replace(target, paths=target.paths + field.paths),
                           'Broadcast class selection requires the configured classification policy')
    default = read(policy, policy_path, ('default-fc',), valid=value_name)
    if default.reason == UNOBSERVED:
        default = replace(default, status='RESOLVED', origin='YANG_DEFAULT', value='be', reference=GUIDE)
    classes = read_collection(policy, policy_path, ('fc',), keys=('fc-name',))
    selected = reference_to(default, classes, 'fc-name', complete=True)
    if selected.status == 'ABSENT_CONFIRMED':
        binding = replace(default, value=11, origin='DERIVED')
        kind = 'queue'
    elif selected.status != 'RESOLVED':
        return selected
    else:
        paths = selected.paths
        queue = read(*selected.value, ('broadcast-queue',), valid=lambda value: type(value) is int and value > 0)
        policer = read(*selected.value, ('broadcast-policer',), valid=lambda value: type(value) is int and value > 0)
        if (queue.reason != UNOBSERVED and policer.reason != UNOBSERVED) or any(
                read(*selected.value, (alternative,)).reason != UNOBSERVED
                for alternative in ('broadcast-queue-group-queue', 'fp-redirect-group-broadcast-policer')):
            return unclear(selected, 'Broadcast queue group or competing mappings require qualification')
        kind, binding = ('policer', policer) if policer.reason != UNOBSERVED else ('queue', queue)
        if binding.reason == UNOBSERVED:
            binding = replace(binding, status='RESOLVED', origin='DERIVED', value=11)
        binding = replace(binding, paths=paths + binding.paths)
    result = rate_at_sap(sap, path, policy, policy_path, binding, kind)
    return replace(result, paths=target.paths + result.paths)


def evaluate(root, path):
    services = read_collection(root, path, ('service', 'vpls'), keys=('service-name',))
    policies = read_collection(root, path, ('qos', 'sap-ingress'), keys=('sap-ingress-policy-name',))
    if services.status in ('INVALID', 'AMBIGUOUS'):
        yield check(services.observation, EXPECTED)
    for service, target in services.entries:
        state = admin(service, target)
        if state.value == 'disable':
            continue
        saps = read_collection(service, target, ('sap',), keys=('sap-id',))
        if saps.status in ('INVALID', 'AMBIGUOUS'):
            yield check(saps.observation, EXPECTED)
        if state.status != 'RESOLVED':
            yield check(state, EXPECTED)
            continue
        for sap, location in saps.entries:
            enabled = admin(sap, location)
            if enabled.value == 'disable':
                continue
            if enabled.status != 'RESOLVED':
                yield check(enabled, EXPECTED)
                continue
            link = read(sap, location, SAP_INGRESS + ('policy-name',), valid=value_name)
            if link.reason == UNOBSERVED:
                link = Resolved('/'.join(SAP_INGRESS), link.scope, 'RESOLVED', 'DERIVED', 'default', (location,),
                                'The platform applies the default SAP ingress policy', GUIDE)
            result = broadcast_rate(sap, location, link, policies)
            yield check(replace(result, scope=pointer(location), paths=state.paths + enabled.paths + result.paths,
                                reference=GUIDE),
                        EXPECTED, finite, observed=isinstance(result.value, (str, int)))
