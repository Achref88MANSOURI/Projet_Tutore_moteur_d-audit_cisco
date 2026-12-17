"""Legacy SNMP configuration and source allow-list resolution."""
from dataclasses import replace

from .resolution import UNOBSERVED, address, check, effective, not_applicable, read, read_collection, read_effective, reference_to
from . import vacm_resolution as vacm

CONFIG = ('system', 'security', 'snmp')
AGENT = ('system', 'management-interface', 'snmp', 'admin-state')
VPRNS = ('service', 'vprn')
ACL = CONFIG + ('source-access-list',)
GUIDE = 'https://documentation.nokia.com/sr/25-7/7x50-shared/system-management/snmp.html'
LEGACY = 'NOK-HARD-SNMP-V3-ONLY'
READ_ONLY = 'NOK-HARD-SNMP-NO-WRITE'
SOURCES = 'NOK-HARD-SNMP-COMMUNITY-SOURCES'
RULES = (LEGACY, READ_ONLY, SOURCES)
AUTH_PRIV = 'NOK-HARD-SNMP-AUTH-PRIV'
USERS = ('system', 'security', 'user-params', 'local-user', 'user')
PERMISSIONS = ('r', 'rw', 'rwa', 'mgmt', 'vpls-mgmt')


def nonempty(value):
    return isinstance(value, str) and bool(value.strip())


def record(item, expectation, predicate=None, *context):
    paths = tuple(dict.fromkeys(p for source in (item, *context) for p in source.paths))
    return check(replace(item, paths=paths, reference=GUIDE), expectation, predicate)


def evaluate(root, path, findings):
    state = read_effective(root, path, AGENT, valid=lambda value: value in ('enable', 'disable'))
    if state.status != 'RESOLVED':
        for key in (*RULES, AUTH_PRIV):
            findings[key].append(record(state, 'Qualified SNMP agent state'))
        return
    if state.value == 'disable':
        for key in (*RULES, AUTH_PRIV):
            findings[key].append(not_applicable(path, 'SNMP agent is administratively disabled', paths=state.paths))
        return
    acls = read_collection(root, path, ACL, keys=('list-name',))
    global_community = read_collection(root, path, CONFIG + ('community',))
    usm = read_collection(root, path, CONFIG + ('usm-community',))
    process(global_community, state, acls, findings, PERMISSIONS)
    access, views = vacm.read_rules(root, path), vacm.access_views(root, path)
    process(usm, state, acls, findings, (), (access, views))
    findings[AUTH_PRIV].extend(auth_priv(root, path, state, access, views))
    scopes = read_collection(root, path, VPRNS, keys=('service-name',))
    if scopes.status in ('INVALID', 'AMBIGUOUS'):
        for key in RULES:
            findings[key].append(record(scopes.observation, 'Qualified VPRN SNMP scope'))
    for scope, target in scopes.entries:
        enabled = read_effective(scope, target, ('snmp', 'access'), valid=lambda value: type(value) is bool)
        if enabled.status != 'RESOLVED':
            for key in RULES:
                findings[key].append(record(enabled, 'Qualified VPRN SNMP access', None, state))
            continue
        if enabled.value:
            process(read_collection(scope, target, ('snmp', 'community')), enabled, acls, findings, ('r', 'rw'))
    if not findings[LEGACY]:
        findings[LEGACY].append(record(state, 'Enabled agent has no configured legacy communities', lambda _: True))


def process(communities, state, acls, findings, permissions, vacm_inventory=None):
    if communities.status in ('INVALID', 'AMBIGUOUS'):
        for key in RULES:
            findings[key].append(record(communities.observation, 'Qualified SNMP community list'))
    for obj, target in communities.entries:
        credential = read(obj, target, ('community-string',), valid=lambda value: (
            isinstance(value, dict) and value.get('$redacted') is True and value.get('nonempty_in_export') is True))
        if credential.status != 'RESOLVED':
            for key in RULES:
                findings[key].append(record(credential, 'Qualified redacted community identity', None, state))
            continue
        if permissions:
            version = read_effective(obj, target, ('version',), valid=lambda value: value in ('v1', 'v2c', 'both'))
            access = read(obj, target, ('access-permissions',), valid=lambda value: value in permissions)
            findings[LEGACY].append(record(version, 'No configured SNMPv1/v2c community', lambda _: False,
                                           state, credential))
            findings[READ_ONLY].append(record(access, 'Community explicitly grants read-only access',
                                              lambda value: value == 'r', state, credential))
        else:
            group = read(obj, target, ('group',), valid=nonempty)
            findings[LEGACY].append(record(group, 'No configured legacy community mapped to a USM group',
                                           lambda _: False, state, credential))
            for permission in community_write(group, *vacm_inventory):
                findings[READ_ONLY].append(record(permission, 'Read-only permissions in the effective USM view',
                                                  lambda value: not value, state, credential))
        for result in source_hosts(obj, target, acls):
            findings[SOURCES].append(record(result, 'Community has a configured nonempty source host allow-list',
                                           lambda _: True, state, credential))


def community_write(group, access, views):
    if group.status != 'RESOLVED':
        yield group
        return
    for model in ('snmpv1', 'snmpv2c'):
        selected = vacm.select(access, group, '', model, vacm.LEVELS[0])
        if selected.status != 'RESOLVED':
            yield selected
            continue
        view = read(*selected.value, ('write',), valid=nonempty)
        result = vacm.view_has_objects(views, view)
        yield replace(result, paths=selected.paths + result.paths)
    if any(read(obj, path, ('group',)).value == group.value
           and read(obj, path, ('context',)).value not in ('', None) for obj, path in access.entries):
        yield replace(group, status='UNKNOWN', value=None, reason='Non-default USM community context binding is unqualified')


def auth_priv(root, path, agent, access, views):
    users = read_collection(root, path, USERS, keys=('user-name',))
    if users.status in ('INVALID', 'AMBIGUOUS'):
        yield record(users.observation, 'Qualified SNMPv3 user collection')
        return
    for obj, target in users.entries:
        active = read_effective(obj, target, ('access', 'snmp'), valid=lambda value: type(value) is bool)
        if active.value is False:
            continue
        if active.status != 'RESOLVED':
            yield record(active, 'Qualified local SNMP access')
            continue
        group = read(obj, target, ('snmp', 'group'), valid=nonempty)
        if group.status != 'RESOLVED':
            yield record(group, 'Qualified group for the enabled SNMPv3 user')
            continue
        contexts = {context for entry, location in access.entries
                    if read(entry, location, ('group',)).value == group.value
                    and isinstance(context := read(entry, location, ('context',)).value, str)}
        for context in sorted(contexts or {''}):
            yield from user_context(obj, target, context, group, access, views, active, agent)


def user_context(obj, target, context, group, access, views, active, agent):
    expected = 'SNMPv3 user access requires authentication and privacy'
    selected = vacm.select(access, group, context, 'usm', 'privacy')
    if selected.status != 'RESOLVED':
        yield record(selected, expected, None, active, agent)
        return
    for level in vacm.LEVELS[:2]:
        weaker = vacm.select(access, group, context, 'usm', level)
        if weaker.status != 'RESOLVED':
            if weaker.reason != 'No matching VACM row in the configured inventory':
                yield record(weaker, expected, None, active, agent)
            continue
        for operation in ('read', 'write', 'notify'):
            permission = vacm.view_has_objects(views, read(*weaker.value, (operation,), valid=nonempty))
            if permission.status != 'RESOLVED' or permission.value is True:
                yield record(permission, expected, lambda value: not value, weaker, active, agent)
    permitted = [vacm.view_has_objects(views, read(*selected.value, (operation,), valid=nonempty))
                 for operation in ('read', 'write', 'notify')]
    for item in permitted:
        if item.status != 'RESOLVED':
            yield record(item, expected, None, selected, active, agent)
    if not any(item.value is True for item in permitted):
        return
    auth = ('snmp', 'authentication')
    privacy = auth + ('privacy',)
    for branch, leaf, valid in (
        (auth, 'authentication-protocol', lambda value: value in (
            'hmac-md5-96', 'hmac-sha1-96', 'hmac-sha2-224', 'hmac-sha2-256', 'hmac-sha2-384', 'hmac-sha2-512')),
        (auth, 'authentication-key', redacted_key),
        (privacy, 'privacy-protocol', lambda value: value in (
            'cbc-des', 'cfb128-aes-128', 'cfb128-aes-192', 'cfb128-aes-256')),
        (privacy, 'privacy-key', redacted_key),
    ):
        requirement = effective(read(obj, target, branch + (leaf,), valid=valid), required=True)
        yield record(requirement, expected, lambda _: True, selected, active, agent, *permitted)


def redacted_key(value):
    return isinstance(value, dict) and value.get('$redacted') is True and value.get('nonempty_in_export') is True


def source_hosts(obj, target, acls):
    configured = effective(read(obj, target, ('source-access-list',), valid=nonempty), required=True)
    linked = reference_to(configured, acls, 'list-name', complete=True)
    if linked.status != 'RESOLVED':
        yield linked
        return
    hosts = read_collection(*linked.value, ('source-host',), keys=('host-name',))
    if hosts.status != 'OBSERVED':
        observation = hosts.observation
        if hosts.status == 'EMPTY' or observation.reason == UNOBSERVED:
            observation = replace(observation, status='ABSENT_CONFIRMED',
                                  reason='The configured allow-list has no verified source hosts')
        yield replace(observation, value=None, paths=linked.paths + observation.paths)
        return
    for host, path in hosts.entries:
        ip = read(host, path, ('address',), valid=lambda value: address(value) is not None
                  and not address(value).is_unspecified and not address(value).is_multicast)
        yield replace(ip, paths=linked.paths + ip.paths)
