"""XE-only refinements over qualified, normalized configuration."""
from bisect import bisect_right
from collections import Counter

from .xe17 import Decision, PropertyState, review, timeout_compliance, verdict
from normalizer.common.line_intervals import identity

NTP = ('system', 'ntp')
LINES = ('system', 'management', 'lines')
ABSENCE_STATES = (PropertyState.ABSENT, PropertyState.REMOVED)


def supports_required_absence(cid, facts):
    """Admit the negative witness only after a control-specific test."""
    if cid == '1.4.1':
        rows = facts.value(('system', 'aaa', 'enable_secrets')) or ()
        privileged = [row for row in rows if row.get('level') == 15]
        return (not any(row.get('secret_configured') is not False for row in privileged)
                and facts.property_state(None, 'enable_secret', removed=bool(privileged)) in ABSENCE_STATES)
    if cid in ('1.3.1', '1.3.2', '1.3.3'):
        kind = {'1.3.1': 'exec', '1.3.2': 'login', '1.3.3': 'motd'}[cid]
        return (not any(row.get('type') == kind for row in facts.value(('system', 'identity', 'banners')) or ())
                and facts.property_state(None, 'banner_' + kind) == PropertyState.ABSENT)
    if cid in ('1.1.6', '1.1.7', '1.1.8', '1.1.9', '1.1.10'):
        service = {'1.1.6': 'commands', '1.1.7': 'connection', '1.1.8': 'exec',
                   '1.1.9': 'network', '1.1.10': 'system'}[cid]
        level = 15 if service == 'commands' else None
        rows = facts.value(('system', 'aaa', 'accounting_method_lists')) or ()
        candidates = [row for row in rows if row.get('service') == service and row.get('privilege_level') == level]
        return (facts.observed('aaa_enabled_effective') and facts.value(('system', 'aaa', 'enabled')) is True
                and all(row.get('local_setting') == 'removed' for row in candidates)
                and not any(line.get('accounting_' + service) for line in facts.value(LINES) or ())
                and facts.property_state(None, 'aaa_accounting_' + service,
                                         'xe17_line_accounting_' + service) == PropertyState.ABSENT)
    targets = {
        '2.2.4': (('system', 'logging', 'destinations'), 'logging_destinations'),
        '2.3.1.1': (NTP + ('authentication_enabled',), 'ntp_authenticate_effective'),
    }
    if cid in targets:
        path, family = targets[cid]
        value = facts.value(path)
        return (value is None or value == []) and facts.property_state(None, family) == PropertyState.ABSENT
    return False


def console_timeout(facts):
    family = 'line_con_timeout'
    if not facts.no_gap(family, family + '_effective', 'line_absolute_timeout_effective'):
        return review('A relevant console timeout command is not covered.')
    rows = [(index, row) for index, row in enumerate(facts.value(LINES) or ())
            if identity(row['name']).kind == 'con' and identity(row['name']).first == 0]
    if len(rows) != 1:
        return review('A unique configured console 0 has not been qualified.')
    index, row = rows[0]
    path = LINES + (str(index), 'idle_timeout_seconds')
    absolute_present = any(identity(item['name']).kind == 'absolute' and item.get('idle_timeout_seconds') is not None
                           for item in facts.value(LINES) or ())
    if absolute_present or not facts.observed(family + '_subject:' + row['name']):
        return review('Console timeout is unresolved or an absolute line setting requires correlation.', path, applicable=True)
    status = timeout_compliance(row.get('idle_timeout_seconds'), threshold=600)
    if status is None:
        return review('Console timeout is not established.', path, applicable=True)
    return verdict(status, 'Console 0 idle EXEC timeout was compared with the CIS range of 1–600 seconds.', path)


def loopbacks(facts):
    families = ('xe17_interface_inventory', 'xe17_loopback_addressing')
    rows = [(index, row) for index, row in enumerate(facts.value(('interfaces',)) or ())
            if row['kind'] == 'loopback']
    if not facts.complete or not facts.no_gap(*families):
        return review('The network interface inventory is not qualified complete.', code='EVIDENCE_INSUFFICIENT')
    state = facts.property_state(None if not rows else rows, families[0])
    if state == PropertyState.ABSENT:
        return verdict(False, 'No loopback is present in the qualified complete interface inventory.')
    if state != PropertyState.PRESENT:
        return review('Loopback inventory coverage is unknown.', code='EVIDENCE_INSUFFICIENT')
    if len(rows) > 1:
        return review('Multiple loopbacks are configured. An approved design exception is unknown.', applicable=True)
    index, row = rows[0]
    address_paths = tuple(('interfaces', str(index), 'ipv4', 'addresses', str(i), 'address')
                          for i, _ in enumerate((row.get('ipv4') or {}).get('addresses') or ()))
    if not address_paths and (row.get('ipv6') or {}).get('addresses'):
        return review('The loopback has only a represented IPv6 address. Equivalence to the CIS IPv4 audit procedure is unqualified.',
                      ('interfaces', str(index), 'name'), applicable=True, code='NORMATIVE_AMBIGUITY')
    if not address_paths and (row.get('ipv4') or {}).get('assignment_method') in ('dhcp', 'unnumbered', 'other'):
        return review('Loopback addressing uses an indirect method whose effective address is unqualified.',
                      ('interfaces', str(index), 'name'), applicable=True, code='EVIDENCE_INSUFFICIENT')
    return verdict(bool(address_paths), 'The qualified interface inventory contains one loopback. Its IP address requirement was checked.',
                   ('interfaces', str(index), 'name'), *address_paths)


def ntp_keys(facts):
    families = ('ntp_authentication_keys',)
    rows = facts.value(NTP + ('authentication_keys',)) or ()
    state = facts.property_state(rows or None, *families)
    if state == PropertyState.ABSENT:
        return verdict(False, 'The qualified key inventory contains no NTP authentication key.')
    if state != PropertyState.PRESENT:
        return review('The NTP key inventory is not qualified.')
    keys = [(i, row) for i, row in enumerate(rows) if row.get('secret_configured') is True]
    paths = tuple(NTP + ('authentication_keys', str(i), field) for i, _ in keys
                  for field in ('identifier', 'algorithm', 'secret_configured'))
    if any(row['algorithm'] == 'md5' for _, row in keys):
        return verdict(True, 'An NTP authentication key with the CIS remediation algorithm and a secret witness is represented.', *paths)
    if keys:
        return review('Only non-MD5 keys are represented. Cisco support is established separately from equivalence to the CIS remediation.',
                      *paths, applicable=True, code='NORMATIVE_AMBIGUITY')
    return review('No NTP key with qualified secret presence is represented.', applicable=True)


def ntp_relationship(facts, *, association='server'):
    """Check local associations without expanding trusted ranges."""
    families = ('ntp_servers', 'ntp_authentication_keys', 'ntp_trusted_keys', 'ntp_authenticate_effective')
    servers = [(index, row) for index, row in enumerate(facts.value(NTP + ('servers',)) or ())
               if row.get('association_type') == association]
    authenticate = facts.value(NTP + ('authentication_enabled',))
    if not servers or not facts.observed('ntp_servers') or not facts.no_gap(*families):
        return review('Configured server associations or the NTP authentication command families are unqualified.')
    if facts.observed(families[-1]) and authenticate is False:
        return verdict(False, 'NTP server associations coexist with explicitly disabled authentication.',
                       NTP + ('authentication_enabled',))
    keys = {key['identifier']: (i, key) for i, key in enumerate(facts.value(NTP + ('authentication_keys',)) or ())}
    trusted = facts.value(NTP + ('trusted_keys',)) or ()
    starts, rightmost = [], []
    trusted_count = 0
    high = 0
    owner = None
    for start, end, i in sorted((row['identifier'], row.get('range_end') or row['identifier'], i)
                                for i, row in enumerate(trusted)):
        trusted_count += max(0, end - max(start - 1, high))
        if end > high:
            high, owner = end, i
        starts.append(start)
        rightmost.append((high, owner))
    paths = []
    missing = Counter()
    used = set()
    for i, server in servers:
        path = NTP + ('servers', str(i))
        paths.append(path + ('address',))
        key_id = server.get('key_id')
        if key_id is None:
            missing['key_reference'] += 1
            continue
        paths.append(path + ('key_id',))
        used.add(key_id)
        selected = keys.get(key_id)
        if selected is None or selected[1].get('secret_configured') is not True:
            missing['defined_key_with_secret'] += 1
        else:
            paths.extend(NTP + ('authentication_keys', str(selected[0]), field)
                         for field in ('identifier', 'secret_configured'))
        position = bisect_right(starts, key_id) - 1
        interval = rightmost[position][1] if position >= 0 and key_id <= rightmost[position][0] else None
        if interval is None:
            missing['trusted_key_membership'] += 1
        else:
            paths.append(NTP + ('trusted_keys', str(interval), 'identifier'))
    paths = tuple(dict.fromkeys(paths))
    if missing:
        reason = 'Local NTP server relationship has missing properties: ' + ', '.join(sorted(missing)) + '.'
        return verdict(False, reason, *paths) if facts.complete else review(reason, *paths, applicable=True)
    if not facts.complete or not facts.observed(families[-1]) or authenticate is not True:
        return review('The links are represented, but authentication activation or the full local inventory is unqualified.',
                      *paths, applicable=True)
    if association == 'server' and (len(used) != len(servers) or trusted_count != len(servers)):
        return review('Each server has a defined trusted key with a secret witness. Shared or additional trusted keys '
                      'require interpretation of the CIS cardinality text.', *paths, applicable=True, code='NORMATIVE_AMBIGUITY')
    return verdict(True, f'Each configured {association} has a defined trusted key with a secret witness. '
                   'Remote synchronization and authentication are unverified.', *paths)


REFINEMENTS = {'1.2.7': console_timeout, '2.3.1.2': ntp_keys, '2.3.1.3': ntp_relationship, '2.4.1': loopbacks}
