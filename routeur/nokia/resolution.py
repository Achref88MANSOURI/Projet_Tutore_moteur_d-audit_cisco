"""Qualified observations and references over sanitized native configuration."""
from dataclasses import dataclass, replace
from contextvars import ContextVar
from collections import defaultdict
from ipaddress import ip_address

from .core import pointer, schema_path

MISSING = object()
BGP_GUIDE = 'https://documentation.nokia.com/sr/25-7/7x50-shared/unicast-routing-protocols/bgp.html'
GROUP_GUIDE = 'https://documentation.nokia.com/sr/25-7/7x50-shared/md-cli-user/edit-configuration.html'
GROUP_SOURCE = ContextVar('nokia_config_group_sources', default=None)
UNOBSERVED = 'Property not observed'
UNOBSERVED_CHAIN = 'Property not observed at any supported level'


@dataclass(frozen=True)
class Resolved:
    property: str
    scope: str
    status: str
    origin: str = 'UNKNOWN'
    value: object = None
    paths: tuple = ()
    reason: str | None = None
    reference: str | None = None

    def public(self):
        # Values are exposed independently, only by predicates that qualify them.
        return {'property': self.property, 'scope': self.scope,
                'resolution_status': self.status, 'origin': self.origin,
                'source_paths': [pointer(p) for p in self.paths],
                'reason': self.reason, 'normative_reference': self.reference}


def members(obj, key):
    return [candidate for candidate in (key, 'nokia-conf:' + key)
            if isinstance(obj, dict) and candidate in obj]


def read(obj, path, parts, *, scope=None, origin='EXPLICIT', valid=None):
    """Resolve an observed leaf. A contradictory override cannot fall through."""
    property_name = '/'.join(parts)
    scope = pointer(path) if scope is None else scope
    qualified = tuple(key.removeprefix('nokia-conf:') if isinstance(key, str) else key
                      for key in path[1:]) + parts
    for key in parts:
        if not isinstance(obj, dict):
            return Resolved(property_name, scope, 'INVALID', paths=(path,), reason='Expected object')
        keys = members(obj, key)
        if len(keys) > 1:
            return Resolved(property_name, scope, 'AMBIGUOUS',
                            paths=tuple(path + (k,) for k in keys), reason='Conflicting namespace aliases')
        if not keys:
            candidate = (GROUP_SOURCE.get() or {}).get(qualified)
            if candidate is not None:
                value, sources = candidate
                if valid is not None and not valid(value):
                    return Resolved(property_name, scope, 'INVALID', 'GROUP_INHERITED', paths=sources,
                                    reason='Invalid inherited property value', reference=GROUP_GUIDE)
                return Resolved(property_name, scope, 'RESOLVED', 'GROUP_INHERITED', value, sources,
                                reference=GROUP_GUIDE)
            return Resolved(property_name, scope, 'UNKNOWN', reason=UNOBSERVED)
        path += (keys[0],)
        obj = obj[keys[0]]
    if valid is not None and not valid(obj):
        return Resolved(property_name, scope, 'INVALID', paths=(path,), reason='Invalid or unsupported property value')
    return Resolved(property_name, scope, 'RESOLVED', origin, obj, (path,))


def inherited(chain, parts, *, valid=None, reference=None):
    scope = pointer(chain[0][1])
    for index, (obj, path) in enumerate(chain):
        result = read(obj, path, parts, scope=scope, origin='INHERITED' if index else 'EXPLICIT', valid=valid)
        if result.status != 'UNKNOWN':
            return Resolved(result.property, scope, result.status, result.origin,
                            result.value, result.paths, result.reason, reference)
    return Resolved('/'.join(parts), scope, 'UNKNOWN', reason=UNOBSERVED_CHAIN,
                    reference=reference)


def effective(result, *, default=None, required=False):
    """Close omission only after the caller has exhausted qualified sources."""
    if result.status != 'UNKNOWN' or result.reason not in (UNOBSERVED, UNOBSERVED_CHAIN):
        return result
    if default is not None:
        from .defaults import DEFAULTS
        value, reference = DEFAULTS[default]
        return replace(result, status='RESOLVED', origin='YANG_DEFAULT', value=value,
                       reason='SR OS 25.7 default under the complete-input contract', reference=reference)
    if required:
        return replace(result, status='ABSENT_CONFIRMED',
                       reason='Required configuration absent under the complete-input contract')
    return result


def read_effective(obj, path, parts, *, valid, presence=None):
    """Apply a registered default after checking an optional presence context."""
    if presence is not None:
        parent = read(obj, path, presence, valid=lambda value: isinstance(value, dict))
        if parent.status != 'RESOLVED':
            return parent
    from .defaults import DEFAULTS
    name = schema_path(path + parts)
    return effective(read(obj, path, parts, valid=valid), default=name if name in DEFAULTS else None)


def absence(scope, property_name, expected, *, paths=(), reason=None):
    """A mandatory witness or configured target is absent from this scope."""
    return check(Resolved(property_name, pointer(scope), 'ABSENT_CONFIRMED', paths=paths,
                          reason=reason or 'Required configuration absent under the complete-input contract'),
                 expected)


def not_applicable(scope, reason, *, paths=()):
    return {'status': 'NOT_APPLICABLE', 'applicability': 'NOT_APPLICABLE',
            'evidence': [pointer(p) for p in paths], 'reason': reason, 'scope': pointer(scope)}


def identity_marker(values):
    if not values or values == ('',) or any(type(value) not in (str, int) for value in values):
        return None
    return tuple((type(value), value) for value in values)


def identity_index(entries, key):
    keys = (key,) if isinstance(key, str) else tuple(key)
    index = defaultdict(list)
    for obj, path in entries:
        marker = identity_marker(tuple(read(obj, path, (name,)).value for name in keys))
        if marker is not None:
            index[marker[0] if len(keys) == 1 else marker].append((obj, path))
    return index


def reference_to(ref, entries, key=None, *, complete=False):
    """Resolve an exact typed identity within a caller-qualified collection."""
    if ref.status != 'RESOLVED':
        return ref
    marker = identity_marker(ref.value if isinstance(ref.value, tuple) else (ref.value,))
    if marker is None:
        return Resolved(ref.property, ref.scope, 'INVALID', paths=ref.paths, reason='Invalid reference key')
    if isinstance(entries, Collection):
        if entries.status not in ('OBSERVED', 'EMPTY', 'ABSENT'):
            return replace(ref, status=entries.observation.status, value=None,
                           paths=ref.paths + entries.observation.paths, reason=entries.observation.reason)
        entries = entries.entries
    index = identity_index(entries, key) if key is not None else entries
    matches = index.get(marker[0] if len(marker) == 1 else marker, ())
    if len(matches) == 1:
        return Resolved(ref.property, ref.scope, 'RESOLVED', 'DERIVED', matches[0],
                        ref.paths + (matches[0][1],))
    return Resolved(ref.property, ref.scope, 'AMBIGUOUS' if matches else 'ABSENT_CONFIRMED' if complete else 'UNKNOWN',
                    paths=ref.paths + tuple(p for _, p in matches),
                    reason=('Duplicate reference targets' if matches else
                            'Reference target absent from the qualified collection' if complete else 'Reference target not observed'))


@dataclass(frozen=True)
class Collection:
    status: str
    observation: Resolved
    entries: tuple = ()


def read_collection(obj, path, parts, *, keys=()):
    collection = read(obj, path, parts, valid=lambda value: isinstance(value, list))
    if collection.status != 'RESOLVED':
        state = 'ABSENT' if collection.reason == UNOBSERVED else collection.status
        return Collection(state, collection)
    container = collection.paths[0]
    entries, invalid = [], []
    for index, value in enumerate(collection.value):
        target = container + (index,)
        if not isinstance(value, dict):
            invalid.append(target)
            continue
        entries.append((value, target))
        if keys and identity_marker(tuple(read(value, target, (key,)).value for key in keys)) is None:
            invalid.append(target)
    if invalid:
        observation = replace(collection, status='INVALID', value=None, paths=tuple(invalid),
                              reason='Configured collection contains an invalid list entry or identity')
        return Collection('INVALID', observation, tuple(entries))
    return Collection('OBSERVED' if entries else 'EMPTY', collection, tuple(entries))


def rows(obj, path, parts):
    """Compatibility view for historical callers with separate diagnostics."""
    return list(read_collection(obj, path, parts).entries)


def address(value):
    try:
        return ip_address(value) if isinstance(value, str) and '%' not in value else None
    except ValueError:
        return None


def check(result, expected, predicate=None, *, observed=False):
    status = 'FAIL' if result.status == 'ABSENT_CONFIRMED' else 'NEEDS_REVIEW'
    if result.status == 'RESOLVED':
        status = 'PASS' if predicate(result.value) else 'FAIL'
    reason = result.reason
    if status == 'FAIL' and reason is None:
        reason = 'Qualified value does not satisfy the configuration criterion'
    return {'status': status, 'expected': expected, 'evidence': [pointer(p) for p in result.paths],
            'observed': result.value if observed and result.status == 'RESOLVED' else None,
            'reason': reason, 'resolution': result.public()}


def interface_sources(scope, path):
    for interface, target in rows(scope, path, ('interface',)) + rows(scope, path, ('network-interface',)):
        name = read(interface, target, ('interface-name',)).value
        if not isinstance(name, str) or not name:
            continue
        loop = read(interface, target, ('loopback',))
        port = read(interface, target, ('port',))
        loopback = True if name == 'system' or loop.value == [None] else (
            False if loop.status == 'UNKNOWN' and isinstance(port.value, str) and port.value else None)
        values = [read(interface, target, ('ipv4', 'primary', 'address'))]
        values.extend(read(obj, item, ('ipv6-address',))
                      for obj, item in rows(interface, target, ('ipv6', 'address')))
        addresses = []
        for value in values:
            canonical = address(value.value)
            if canonical is not None:
                addresses.append((canonical, value.paths[0]))
        yield name, target, loopback, addresses


def loopback_source(source, interfaces, *, version=None, allow_interface=False):
    expected = 'Configured source resolves to a loopback in the same routing instance'
    if source.status != 'RESOLVED':
        return check(source, expected)
    requested = address(source.value)
    if requested is not None:
        matches = [(path, loop, addr, leaf) for _, path, loop, entries in interfaces
                   for addr, leaf in entries if addr == requested]
    elif allow_interface:
        matches = [(path, loop, addr, leaf) for name, path, loop, entries in interfaces
                   if name == source.value for addr, leaf in entries if addr.version == version]
    else:
        matches = []
    paths = source.paths + tuple(p for path, _, _, leaf in matches for p in (path, leaf))
    status = 'UNKNOWN'
    reason = 'Source address or interface target not observed in this routing instance'
    value = None
    if len(matches) > 1:
        status, reason = 'AMBIGUOUS', 'Several candidate source addresses or interfaces'
    elif matches and version is not None and matches[0][2].version != version:
        status, reason = 'INVALID', 'Source and peer address families differ'
    elif matches:
        value = matches[0][1]
        if value is not None:
            status, reason = 'RESOLVED', None
        else:
            reason = 'The observed interface role is unqualified'
    target = Resolved(source.property, source.scope, status, 'DERIVED' if status == 'RESOLVED' else 'UNKNOWN',
                      value, paths, reason, source.reference)
    result = check(target, expected, bool)
    result['observed'] = source.value
    result['resolution']['source_origin'] = source.origin
    return result
