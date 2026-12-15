"""Qualified observations and references over sanitized native configuration."""
from dataclasses import dataclass, replace
from contextvars import ContextVar
from collections import defaultdict
from ipaddress import ip_address

from .core import pointer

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


def absence(scope, property_name, expected, *, paths=(), reason=None):
    """A mandatory witness or configured target is absent from this scope."""
    return check(Resolved(property_name, pointer(scope), 'ABSENT_CONFIRMED', paths=paths,
                          reason=reason or 'Required configuration absent under the complete-input contract'),
                 expected)


def not_applicable(scope, reason, *, paths=()):
    return {'status': 'NOT_APPLICABLE', 'applicability': 'NOT_APPLICABLE',
            'evidence': [pointer(p) for p in paths], 'reason': reason, 'scope': pointer(scope)}


def identity_index(entries, key):
    index = defaultdict(list)
    for obj, path in entries:
        value = read(obj, path, (key,)).value
        if type(value) in (str, int) and value != '':
            index[type(value), value].append((obj, path))
    return index


def reference_to(ref, entries, key=None):
    """Resolve an exact typed identity within a caller-qualified collection."""
    if ref.status != 'RESOLVED':
        return ref
    if type(ref.value) not in (str, int) or ref.value == '':
        return Resolved(ref.property, ref.scope, 'INVALID', paths=ref.paths, reason='Invalid reference key')
    index = identity_index(entries, key) if key is not None else entries
    matches = index.get((type(ref.value), ref.value), ())
    if len(matches) == 1:
        return Resolved(ref.property, ref.scope, 'RESOLVED', 'DERIVED', matches[0],
                        ref.paths + (matches[0][1],))
    return Resolved(ref.property, ref.scope, 'AMBIGUOUS' if matches else 'UNKNOWN',
                    paths=ref.paths + tuple(p for _, p in matches),
                    reason='Duplicate reference targets' if matches else 'Reference target not observed')


def rows(obj, path, parts):
    collection = read(obj, path, parts)
    if collection.status != 'RESOLVED' or not isinstance(collection.value, list):
        return []
    return [(value, collection.paths[0] + (index,))
            for index, value in enumerate(collection.value) if isinstance(value, dict)]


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
