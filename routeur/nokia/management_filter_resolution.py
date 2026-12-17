"""Prove a management access filter denies a region of SSH source addresses."""
from dataclasses import replace
from ipaddress import ip_network

from .resolution import Resolved, UNOBSERVED, check, not_applicable, read, read_collection, read_effective

MAF = ('system', 'security', 'management-access-filter')
CPM = ('system', 'security', 'cpm-filter')
SSH = ('system', 'security', 'ssh')
ACTIONS = ('accept', 'drop', 'reject', 'ignore-match')
GUIDE = 'https://documentation.nokia.com/sr/25-7/7x50-shared/system-management/security-system-management.html'
EXPECTED = 'A configured management access filter demonstrably denies SSH traffic for a source region'
IPV6_UNICAST = ('2000::/3', 'fc00::/7')


def intervals(version):
    if version == 4:
        return [(1 << 24, 127 << 24), (128 << 24, 224 << 24)]
    return [(int(net.network_address), int(net.broadcast_address) + 1)
            for net in map(ip_network, IPV6_UNICAST)]


def split(regions, bounds):
    inside, outside = [], []
    for start, end in regions:
        left, right = max(start, bounds[0]), min(end, bounds[1])
        if left >= right:
            outside.append((start, end))
            continue
        inside.append((left, right))
        if start < left:
            outside.append((start, left))
        if end > right:
            outside.append((right, end))
    return inside, outside


def source_network(value, version):
    try:
        net = ip_network(value, strict=False) if isinstance(value, str) else None
    except ValueError:
        return None
    return net if net is not None and net.version == version else None


def match(rule, path, version, port):
    source = read(rule, path, ('match',), valid=lambda value: isinstance(value, dict))
    all_sources = (0, 1 << (32 if version == 4 else 128))
    if source.reason == UNOBSERVED:
        return all_sources, True
    if source.status != 'RESOLVED':
        return all_sources, False
    obj, target = source.value, source.paths[0]
    protocol_key = 'protocol' if version == 4 else 'next-header'
    protocol = read(obj, target, (protocol_key,))
    if protocol.status == 'RESOLVED' and (protocol.value in ('udp', 'icmp', 'icmp6', 'gre', 'ospf-igp')
            or type(protocol.value) is int and 0 <= protocol.value <= 255 and protocol.value != 6):
        return (0, 0), True
    supported = protocol.reason == UNOBSERVED or (protocol.status == 'RESOLVED' and
                                                  protocol.value in ('tcp', 'tcp-udp', 'ip', 6, '6'))
    dst = read(obj, target, ('dst-port',), valid=lambda value: isinstance(value, dict))
    if dst.status == 'RESOLVED':
        number = read(obj, target, ('dst-port', 'port'), valid=lambda value: type(value) is int and 1 <= value <= 65535)
        mask = read(obj, target, ('dst-port', 'mask'), valid=lambda value: type(value) is int and 1 <= value <= 65535)
        if number.status == 'RESOLVED' and (mask.reason == UNOBSERVED or mask.status == 'RESOLVED'):
            bits = 65535 if mask.reason == UNOBSERVED else mask.value
            if port & bits != number.value & bits:
                return (0, 0), True
        else:
            supported = False
    elif dst.reason != UNOBSERVED:
        supported = False
    keys = [key.removeprefix('nokia-conf:') for key in obj]
    if len(set(keys)) != len(keys) or set(keys) - {protocol_key, 'dst-port', 'src-ip'}:
        supported = False
    src = read(obj, target, ('src-ip',), valid=lambda value: isinstance(value, dict))
    if src.reason == UNOBSERVED:
        return all_sources, supported
    if src.status != 'RESOLVED' or set(key.removeprefix('nokia-conf:') for key in src.value) != {'address'}:
        return all_sources, False
    addr = read(obj, target, ('src-ip', 'address'))
    net = source_network(addr.value, version) if addr.status == 'RESOLVED' else None
    return ((int(net.network_address), int(net.broadcast_address) + 1), supported) if net else (all_sources, False)


def denied_region(obj, path, version, port):
    regions, uncertain = intervals(version), []
    collection = read_collection(obj, path, ('entry',), keys=('entry-id',))
    if collection.status not in ('OBSERVED', 'ABSENT', 'EMPTY'):
        return collection.observation
    entries = {}
    for rule, target in collection.entries:
        key = read(rule, target, ('entry-id',), valid=lambda value: type(value) is int and 1 <= value <= 9999)
        if key.status != 'RESOLVED':
            return key
        if key.value in entries:
            return replace(key, status='AMBIGUOUS', value=None, reason='Duplicate management filter entry ID')
        entries[key.value] = rule, target
    examined = []
    for _, (rule, target) in sorted(entries.items()):
        if len(regions) > 1024:
            return Resolved('entry', collection.observation.scope, 'UNKNOWN', paths=(path, target),
                            reason='Management filter interval analysis exceeded its region limit', reference=GUIDE)
        bounds, qualified = match(rule, target, version, port)
        affected, remaining = split(regions, bounds)
        if not affected:
            continue
        examined.append(target)
        action = read_effective(rule, target, ('action',), valid=lambda value: value in ACTIONS)
        if not qualified or action.status != 'RESOLVED' or action.value == 'ignore-match':
            uncertain.append(target)
        elif action.value in ('drop', 'reject'):
            return replace(action, value=True, paths=tuple(examined) + action.paths, reference=GUIDE)
        regions = remaining
    default = read_effective(obj, path, ('default-action',), valid=lambda value: value in ACTIONS)
    if regions and default.value in ('drop', 'reject'):
        return replace(default, value=True, paths=(path, *examined, *default.paths), reference=GUIDE)
    if uncertain or (regions and default.status != 'RESOLVED'):
        return replace(default, status='UNKNOWN', value=None, paths=(path, *uncertain, *default.paths),
                       reason='Unqualified management access filter match or action overlaps the administrative flow')
    return replace(default, value=False, paths=(path, *examined, *default.paths), reference=GUIDE)


def evaluate(root, path):
    observations = []
    ssh = read_effective(root, path, SSH + ('server-admin-state',), valid=lambda value: value in ('enable', 'disable'))
    if ssh.value == 'disable':
        yield not_applicable(path, 'The global SSH service is administratively disabled', paths=ssh.paths)
        return
    if ssh.status != 'RESOLVED':
        yield check(ssh, EXPECTED)
        return
    port = read_effective(root, path, SSH + ('listening-port',), valid=lambda value: type(value) is int and
                          (value == 22 or 1024 <= value <= 49151))
    for version, family in ((4, 'ip-filter'), (6, 'ipv6-filter')):
        filt = read(root, path, MAF + (family,), valid=lambda value: isinstance(value, dict))
        if filt.reason == UNOBSERVED:
            continue
        if filt.status != 'RESOLVED':
            observations.append(filt)
            continue
        state = read_effective(root, path, MAF + (family, 'admin-state'), valid=lambda v: v in ('enable', 'disable'))
        if state.value == 'disable':
            continue
        if state.value != 'enable' or ssh.value != 'enable' or port.status != 'RESOLVED':
            observations.append(replace(filt, status='UNKNOWN', value=None,
                                        reason='Administrative service, listener or filter state is unqualified'))
            continue
        result = denied_region(filt.value, filt.paths[0], version, port.value)
        result = replace(result, paths=state.paths + ssh.paths + port.paths + result.paths)
        if result.value is True and result.status == 'RESOLVED':
            yield check(result, EXPECTED, bool)
            return
        observations.append(result)
    for parts in (CPM, MAF + ('mac-filter',)):
        alternative = read(root, path, parts, valid=lambda value: isinstance(value, dict))
        if alternative.reason != UNOBSERVED:
            observations.append(replace(alternative, status='UNKNOWN', value=None,
                                        reason='Alternative management-plane filter needs a qualified flow evaluation'))
    unresolved = [item for item in observations if item.status != 'RESOLVED']
    if unresolved:
        yield from (check(item, EXPECTED) for item in unresolved)
    else:
        from .core import pointer
        verdict = Resolved('management-access-filter', pointer(path), 'ABSENT_CONFIRMED', reference=GUIDE,
                           paths=tuple(p for item in observations for p in item.paths),
                           reason='No configured filter demonstrates a denied SSH source region in the qualified subset')
        yield check(verdict, EXPECTED)
