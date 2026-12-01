"""Decode operands after the community credential has been redacted."""
import re


_NAME = r'[a-z0-9_][a-z0-9_.:-]{0,63}'
_ACL = rf'(?!(?:ro|rw|view|ipv6)(?: |$)){_NAME}'
_OPTIONS = re.compile(
    rf'(?:view (?P<view>{_NAME})(?: |$))?'
    r'(?:(?P<access>ro|rw)(?: |$))?'
    rf'(?:ipv6 (?P<access_list_v6>{_ACL})(?: |$))?'
    rf'(?P<access_list>{_ACL})?', re.I)
_LEGACY_VIEW = re.compile(
    rf'(?P<access>ro|rw)(?: (?P<access_list>{_ACL}))? view (?P<view>{_NAME})', re.I)


def decode(rule, record):
    if rule == 'services_snmp_community_remove':
        return {'supported': True, 'removed': True}
    if '_remove_' in rule or '_default' in rule:
        return {'supported': False}
    options = ' '.join(record.get('operands', record.get('access', '')).split())
    match = _OPTIONS.fullmatch(options) or _LEGACY_VIEW.fullmatch(options)
    if match is None:
        return {'supported': False}
    values = {name: value for name, value in match.groupdict().items() if value is not None}
    ipv4, ipv6 = values.get('access_list'), values.get('access_list_v6')
    if ipv4 and ipv4.isdecimal():
        number = int(ipv4)
        if not (1 <= number <= 199 or 1300 <= number <= 2699):
            return {'supported': False}
        values['access_list'] = str(number)
    if ipv6 and ipv6.isdecimal():
        return {'supported': False}
    return {**values, 'access': values.get('access', 'ro').lower(), 'supported': True}
