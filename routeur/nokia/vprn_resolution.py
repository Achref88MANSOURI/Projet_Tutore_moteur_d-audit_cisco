"""Static MPLS IP-VPN activation and route-target configuration."""
from dataclasses import replace

from .audit_v14 import MPLS, VPRNS, valid_rd
from .resolution import UNOBSERVED, check, effective, not_applicable, read, read_collection, read_effective, reference_to

POLICY = ('policy-options', 'policy-statement')
GUIDE = 'https://documentation.nokia.com/sr/25-7/7750-sr/cli-books/classic-cli-command-reference/classic-v-commands.html'


def route_target(value):
    return (isinstance(value, str) and value.startswith('target:')
            and value != 'target:auto-rd' and valid_rd(value[7:]))


def evaluate(root, path):
    services = read_collection(root, path, VPRNS, keys=('service-name',))
    if services.status in ('INVALID', 'AMBIGUOUS'):
        yield check(services.observation, 'Qualified VPRN list')
        return
    for service, target in services.entries:
        states = [read_effective(service, target, branch + ('admin-state',),
                                 valid=lambda value: value in ('enable', 'disable')) for branch in ((), MPLS)]
        if any(state.value == 'disable' for state in states):
            yield not_applicable(target, 'VPRN or MPLS IP-VPN is administratively disabled',
                                 paths=tuple(p for state in states for p in state.paths))
            continue
        invalid = next((state for state in states if state.status != 'RESOLVED'), None)
        if invalid is not None:
            yield check(invalid, 'Qualified VPRN and MPLS administrative states')
            continue
        for result in targets(root, path, service, target):
            paths = result.paths + tuple(p for state in states for p in state.paths)
            yield check(replace(result, paths=paths, reference=GUIDE), 'Qualified route-target configuration', lambda _: True)


def targets(root, path, service, target):
    base = MPLS + ('vrf-target',)
    common = read(service, target, base + ('community',), valid=route_target)
    directional = [read(service, target, base + (direction + '-community',), valid=route_target)
                   for direction in ('import', 'export')]
    if common.reason != UNOBSERVED and any(item.reason != UNOBSERVED for item in directional):
        yield replace(common, status='AMBIGUOUS', value=None,
                      paths=common.paths + tuple(p for item in directional for p in item.paths),
                      reason='Mutually exclusive VRF target cases are configured')
        return
    for direction, specific in zip(('import', 'export'), directional, strict=True):
        branch = MPLS + ('vrf-' + direction,)
        presence = read(service, target, branch, valid=lambda value: isinstance(value, dict))
        if presence.reason == UNOBSERVED:
            yield effective(specific if common.reason == UNOBSERVED else common, required=True)
        elif presence.status != 'RESOLVED':
            yield presence
        else:
            yield from policy_targets(root, path, service, target, branch)


def policy_targets(root, path, service, target, branch):
    configured = read(service, target, branch + ('policy',), valid=lambda value: (
        isinstance(value, list) and 1 <= len(value) <= 15
        and all(isinstance(name, str) and bool(name.strip()) for name in value)))
    if configured.status != 'RESOLVED':
        yield replace(configured, reason='VRF policy requires an ordered nonempty policy chain')
        return
    definitions = read_collection(root, path, POLICY, keys=('name',))
    for index, name in enumerate(configured.value):
        item = replace(configured, value=name, paths=(configured.paths[0] + (index,),))
        # Expressions may include logic or parameter substitution.
        if any(char in name for char in '()[]{}&|!'):
            yield replace(item, status='UNKNOWN', value=None, reason='VRF policy expression requires qualification')
            continue
        ref = reference_to(item, definitions, 'name', complete=True)
        if ref.status == 'RESOLVED':
            if branch[-1] == 'vrf-export' and len(configured.value) == 1:
                export = simple_export(root, path, ref)
                if export is not None:
                    yield export
                    continue
            ref = replace(ref, status='UNKNOWN', value=None,
                          reason='Referenced policy must be evaluated for actual route-target match or modification')
        yield ref


def simple_export(root, path, reference):
    obj, target = reference.value
    for name in ('entry', 'named-entry'):
        entries = read(obj, target, (name,))
        if entries.reason != UNOBSERVED and entries.value != []:
            return None
    action = read(obj, target, ('default-action', 'action-type'), valid=lambda value: value in ('accept', 'reject'))
    if action.status != 'RESOLVED' or action.value != 'accept':
        return None
    branch = ('default-action', 'community')
    add = read(obj, target, branch + ('add',), valid=community_names)
    substitute = read(obj, target, branch + ('replace',), valid=community_names)
    remove = read(obj, target, branch + ('remove',))
    forms = [item for item in (add, substitute) if item.reason != UNOBSERVED]
    if len(forms) != 1 or remove.reason != UNOBSERVED:
        return None
    names, = forms
    if names.status != 'RESOLVED':
        return names
    definitions = read_collection(root, path, ('policy-options', 'community'), keys=('name',))
    paths = reference.paths + action.paths + names.paths
    targets = []
    for name in names.value:
        ref = reference_to(replace(names, value=name), definitions, 'name', complete=True)
        if ref.status != 'RESOLVED':
            return replace(ref, paths=paths + ref.paths)
        if read(*ref.value, ('expression',)).reason != UNOBSERVED:
            return None
        members = read_collection(*ref.value, ('member',), keys=('member',))
        if members.status != 'OBSERVED':
            return None
        for member, location in members.entries:
            value = read(member, location, ('member',), valid=route_target)
            if value.status != 'RESOLVED':
                return None
            targets.append(value.value)
            paths += value.paths
    return replace(names, origin='DERIVED', value=tuple(dict.fromkeys(targets)), paths=paths)


def community_names(value):
    return isinstance(value, list) and 1 <= len(value) <= 28 and all(
        isinstance(name, str) and bool(name.strip()) and not any(char in name for char in '$()[]{}&|!')
        for name in value)
