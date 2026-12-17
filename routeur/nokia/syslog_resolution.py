"""Configured Syslog transport and its TLS references in SR OS 25.7."""
from dataclasses import replace

from .resolution import UNOBSERVED, address, check, effective, read, read_collection, read_effective, reference_to

TLS = ('system', 'security', 'tls')
PKI_CA = ('system', 'security', 'pki', 'ca-profile')
GUIDE = 'https://documentation.nokia.com/sr/25-7/7x50-shared/system-management/event-account-logs.html'


def text_name(value):
    return isinstance(value, str) and bool(value.strip())


def admin_state(value):
    return value in ('enable', 'disable')


def qualified_reference(root, path, ref, parts, key):
    collection = read_collection(root, path, parts, keys=(key,))
    return reference_to(ref, collection, key, complete=True)


def linked(result, *links):
    paths = tuple(dict.fromkeys(path for item in (*links, result) for path in item.paths))
    return replace(result, paths=paths, reference=GUIDE)


def configured_syslog(root, path, scope, scope_path):
    logs = read_collection(scope, scope_path, ('log', 'log-id'), keys=('name',))
    if logs.status in ('INVALID', 'AMBIGUOUS'):
        yield logs.observation
        return
    for log, target in logs.entries:
        destination = read(log, target, ('destination', 'syslog'), valid=text_name)
        if destination.reason == UNOBSERVED:
            continue
        admin = read_effective(log, target, ('admin-state',), valid=admin_state)
        if admin.value == 'disable':
            continue
        if admin.status != 'RESOLVED':
            yield admin
            continue
        ref = qualified_reference(scope, scope_path, destination, ('log', 'syslog'), 'syslog-name')
        if ref.status != 'RESOLVED':
            yield linked(ref, admin)
            continue
        yield from tls_destination(root, path, ref, admin)


def tls_destination(root, path, target, log_state):
    destination, location = target.value
    feature = effective(read(destination, location, ('tls-client-profile',), valid=text_name), required=True)
    if feature.status != 'RESOLVED':
        yield linked(feature, log_state, target)
        return
    port = read(destination, location, ('port',))
    if port.reason != UNOBSERVED:
        incompatible = replace(port, status='INVALID', value=None, reason='Explicit UDP port conflicts with Syslog TLS')
        yield linked(incompatible, log_state, target, feature)
        return
    profile = qualified_reference(root, path, feature, TLS + ('client-tls-profile',), 'client-profile-name')
    if profile.status != 'RESOLVED':
        yield linked(profile, log_state, target)
        return
    obj, profile_path = profile.value
    active = read_effective(obj, profile_path, ('admin-state',), valid=admin_state)
    yield linked(active, log_state, target, profile)
    if active.value != 'enable':
        return
    endpoint = effective(read(destination, location, ('address',), valid=lambda value: address(value) is not None),
                         required=True)
    yield linked(endpoint, target, profile)
    trust = effective(read(obj, profile_path, ('trust-anchor-profile',), valid=text_name), required=True)
    anchor = qualified_reference(root, path, trust, TLS + ('trust-anchor-profile',), 'trust-anchor-profile-name')
    if anchor.status != 'RESOLVED':
        yield linked(anchor, target, profile)
        return
    entries = read_collection(*anchor.value, ('trust-anchor',), keys=('ca-profile-name',))
    if entries.status != 'OBSERVED':
        yield linked(effective(entries.observation, required=True) if entries.status != 'EMPTY'
                     else replace(entries.observation, status='ABSENT_CONFIRMED', reason='No trust anchor configured'),
                     target, profile, anchor)
        return
    for entry, entry_path in entries.entries:
        ca = qualified_reference(root, path, read(entry, entry_path, ('ca-profile-name',)), PKI_CA, 'ca-profile-name')
        if ca.status != 'RESOLVED':
            yield linked(ca, target, profile, anchor)
            continue
        state = read_effective(*ca.value, ('admin-state',), valid=admin_state)
        certificate = effective(read(*ca.value, ('cert-file',), valid=text_name), required=True)
        yield linked(state, target, profile, anchor, ca)
        yield linked(certificate, target, profile, anchor, ca)
    for leaf, collection, key in (
        ('cert-profile', 'cert-profile', 'cert-profile-name'),
        ('cipher-list', 'client-cipher-list', 'client-cipher-list-name'),
        ('group-list', 'client-group-list', 'client-group-list-name'),
        ('signature-list', 'client-signature-list', 'client-signature-list-name'),
    ):
        ref = read(obj, profile_path, (leaf,), valid=text_name)
        if ref.reason != UNOBSERVED:
            resolved_ref = qualified_reference(root, path, ref, TLS + (collection,), key)
            yield linked(resolved_ref, target, profile)


def evaluate(root, path):
    scopes = read_collection(root, path, ('service', 'vprn'), keys=('service-name',))
    if scopes.status in ('INVALID', 'AMBIGUOUS'):
        yield check(scopes.observation, 'Qualified VPRN inventory for Syslog')
    for scope, target in ((root, path), *scopes.entries):
        for observation in configured_syslog(root, path, scope, target):
            predicate = (lambda value: value == 'enable') if observation.property == 'admin-state' else (lambda _: True)
            yield check(observation, 'Active and configured Syslog TLS and referenced trust', predicate)
