"""Configuration evidence for routing credentials and configured rollover intervals."""
from dataclasses import replace
from datetime import datetime, timedelta

from .protocol_resolution import authentication_choice, msdp_peers, secret_check
from .resolution import UNOBSERVED, check, effective, read, read_collection, read_effective, reference_to, rows

EXPECTED = 'Configure message authentication on applicable observed routing exchanges'
ROLLOVER = 'Consecutive explicit start times in one BGP keychain direction are at most 180 days apart'
PROTOCOLS = ('bgp', 'ospf', 'ospf3', 'isis', 'ldp', 'msdp', 'rsvp', 'rip', 'ripng', 'eigrp')
KEYCHAINS = 'system/security/keychains/keychain'
DEPENDENCIES = (KEYCHAINS, 'ipsec/static-sa') + tuple(
    f'{scope}/{protocol}' for scope in ('router', 'service/vprn') for protocol in PROTOCOLS)


def configured_name(value):
    return isinstance(value, str) and bool(value)


def unresolved(item, reason, expected=EXPECTED):
    return check(replace(item, status='UNKNOWN', value=None, reason=reason), expected)


def date_and_time(value):
    if not isinstance(value, str) or 'T' not in value or value.endswith('-00:00'):
        return False
    try:
        return datetime.fromisoformat(value).utcoffset() is not None
    except (ValueError, OverflowError):
        return False


def rollover(chain, path):
    for direction in ('bidirectional', 'send', 'receive'):
        sequence = read_collection(chain, path, (direction, 'entry'), keys=('keychain-entry-index',))
        if sequence.status in ('INVALID', 'AMBIGUOUS'):
            yield check(sequence.observation, ROLLOVER)
            continue
        dates = []
        for obj, entry in sequence.entries:
            index = read(obj, entry, ('keychain-entry-index',))
            state = read(obj, entry, ('admin-state',), valid=lambda value: value in ('enable', 'disable'))
            if state.value == 'disable' or index.value == 255:
                continue
            begin = read(obj, entry, ('begin-time',), valid=date_and_time)
            if begin.status != 'RESOLVED' or state.status == 'INVALID':
                yield unresolved(begin, 'At least one configured entry has no qualified start time or state', ROLLOVER)
                break
            dates.append((datetime.fromisoformat(begin.value), begin))
        else:
            dates.sort(key=lambda item: item[0])
            for (first, left), (second, right) in zip(dates, dates[1:]):
                try:
                    within_bound = second - first <= timedelta(days=180)
                except OverflowError:
                    yield unresolved(right, 'Calendar interval exceeds the supported representation', ROLLOVER)
                    continue
                yield check(replace(right, value=within_bound, origin='DERIVED', paths=left.paths + right.paths),
                            ROLLOVER, bool)


def bgp_credentials(chain, findings, redacted, keychains):
    findings[912].append(authentication_choice(chain, redacted, keychains))
    for node, path in chain:
        direct = read(node, path, ('authentication-key',))
        name = read(node, path, ('authentication-keychain',), valid=configured_name)
        if direct.reason == name.reason == UNOBSERVED:
            continue
        if name.reason == UNOBSERVED:
            return
        if direct.reason != UNOBSERVED:
            findings[885].append(unresolved(name, 'Conflicting BGP credential forms', ROLLOVER))
            return
        ref = reference_to(name, keychains, 'keychain-name', complete=True)
        if ref.status == 'RESOLVED':
            schedule = list(rollover(*ref.value))
            findings[885].extend(schedule or [unresolved(ref, 'No pair of qualified start times', ROLLOVER)])
        else:
            findings[885].append(unresolved(ref, 'BGP keychain schedule cannot be resolved', ROLLOVER))
        return


def ospf_targets(scope, path, protocol, redacted, keychains, associations):
    instances = read_collection(scope, path, (protocol,), keys=('ospf-instance',))
    if instances.status in ('INVALID', 'AMBIGUOUS'):
        yield check(instances.observation, EXPECTED)
    for instance, location in instances.entries:
        state = read_effective(instance, location, ('admin-state',), valid=lambda value: value in ('enable', 'disable'))
        if state.value == 'disable':
            continue
        if state.status != 'RESOLVED':
            yield check(state, EXPECTED)
            continue
        areas = read_collection(instance, location, ('area',), keys=('area-id',))
        if areas.status in ('INVALID', 'AMBIGUOUS'):
            yield check(areas.observation, EXPECTED)
        for area, target in areas.entries:
            links = read_collection(area, target, ('interface',), keys=('interface-name',))
            if links.status in ('INVALID', 'AMBIGUOUS'):
                yield check(links.observation, EXPECTED)
            for interface, link in links.entries:
                active = read_effective(interface, link, ('admin-state',), valid=lambda value: value in ('enable', 'disable'))
                passive = read(interface, link, ('passive',), valid=lambda value: type(value) is bool)
                if active.value == 'disable' or passive.value is True:
                    continue
                if active.status != 'RESOLVED' or passive.status in ('INVALID', 'AMBIGUOUS'):
                    yield unresolved(active, 'Interface activation or passive state is unqualified')
                    continue
                if protocol == 'ospf':
                    yield ospfv2(interface, link, passive, redacted, keychains)
                else:
                    yield from ospfv3(interface, link, passive, associations)
            virtual = read(area, target, ('virtual-link',))
            if virtual.reason != UNOBSERVED and virtual.value != []:
                yield unresolved(virtual, 'OSPF virtual-link authentication requires qualification')


def ospfv2(interface, path, passive, redacted, keychains):
    mode = read(interface, path, ('authentication-type',), valid=lambda value: value in ('none', 'password', 'message-digest'))
    if passive.reason == UNOBSERVED:
        return unresolved(passive, 'Effective OSPFv2 passive state is unobserved')
    if mode.reason == UNOBSERVED:
        return unresolved(mode, 'Effective native OSPFv2 authentication type is unobserved')
    if mode.status != 'RESOLVED':
        return check(mode, EXPECTED)
    if mode.value == 'none':
        return check(mode, EXPECTED, lambda _: False)
    if mode.value == 'message-digest':
        candidates = read_collection(interface, path, ('message-digest-key',), keys=('key-id',))
        if candidates.status in ('INVALID', 'AMBIGUOUS'):
            return check(candidates.observation, EXPECTED)
        chain = read(interface, path, ('authentication-keychain',))
        if chain.reason != UNOBSERVED:
            if candidates.entries:
                return unresolved(chain, 'OSPF keychain and message-digest keys coexist')
            return authentication_choice([(interface, path)], redacted, keychains)
        if not candidates.entries:
            return check(effective(read(interface, path, ('message-digest-key',)), required=True), EXPECTED,
                         lambda _: False)
        keys = [effective(read(obj, key_path, ('md5',)), required=True) for obj, key_path in candidates.entries]
        results = [secret_check(key, redacted) for key in keys]
        return next((item for item in results if item['status'] != 'PASS'), results[0])
    chain = read(interface, path, ('authentication-keychain',))
    if chain.reason != UNOBSERVED:
        return unresolved(chain, 'OSPF simple password mode has a keychain configured')
    return authentication_choice([(interface, path)], redacted, keychains)


def ospfv3(interface, path, passive, associations):
    authentication = read(interface, path, ('authentication',), valid=lambda value: isinstance(value, dict))
    if passive.reason == UNOBSERVED:
        yield unresolved(passive, 'Effective OSPFv3 passive state is unobserved')
    elif authentication.reason == UNOBSERVED:
        yield check(effective(authentication, required=True), EXPECTED)
    elif authentication.status != 'RESOLVED':
        yield check(authentication, EXPECTED)
    else:
        for direction in ('inbound', 'outbound'):
            name = effective(read(authentication.value, authentication.paths[0], (direction,), valid=configured_name),
                             required=True)
            association = reference_to(name, associations, 'name', complete=True)
            if association.status == 'RESOLVED':
                yield unresolved(association, 'Static IPsec SA is referenced; its integrity configuration is unqualified')
            else:
                yield check(association, EXPECTED)


def evaluate(root, path, redacted, keychains):
    associations = read_collection(root, path, ('ipsec', 'static-sa'), keys=('name',))
    for branch in (('router',), ('service', 'vprn')):
        for scope, target in rows(root, path, branch):
            if branch[0] == 'service':
                state = read_effective(scope, target, ('admin-state',), valid=lambda value: value in ('enable', 'disable'))
                if state.value == 'disable':
                    continue
                if state.status != 'RESOLVED':
                    yield check(state, EXPECTED)
                    continue
            if branch[0] == 'router':
                for protocol in ('ospf', 'ospf3'):
                    yield from ospf_targets(scope, target, protocol, redacted, keychains, associations)
            for protocol in PROTOCOLS[1:]:
                if branch[0] == 'router' and protocol in ('ospf', 'ospf3'):
                    continue
                field = read(scope, target, (protocol,))
                if field.reason == UNOBSERVED or field.value == []:
                    continue
                if isinstance(field.value, dict):
                    state = read(field.value, field.paths[0], ('admin-state',))
                    if state.value == 'disable':
                        continue
                if protocol == 'msdp' and branch[0] == 'router':
                    for chain in msdp_peers(scope, target):
                        yield authentication_choice(chain, redacted, keychains)
                yield unresolved(field, f'Effective {protocol} message authentication coverage requires qualification')
