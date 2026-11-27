"""Decode the bounded NTP association grammar after TTP capture."""
import re
from ipaddress import ip_address


def decode(values):
    result = {'supported': False}
    if values.get('association') not in ('server', 'peer'):
        return result
    words = values.get('arguments', '').split()
    if words[:1] == ['vrf']:
        if len(words) < 3 or not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', words[1]):
            return result
        result['vrf'] = words[1]
        words = words[2:]
    if not words:
        return result
    address = words.pop(0)
    try:
        ip_address(address)
    except ValueError:
        if not re.fullmatch(r'[A-Za-z][A-Za-z0-9.-]{0,252}', address):
            return result
    result['address'] = address
    seen = set()
    while words:
        option = words.pop(0)
        if option in seen or option not in ('key', 'source', 'version', 'prefer'):
            return {'supported': False}
        seen.add(option)
        if option == 'prefer':
            result['prefer'] = True
            continue
        if not words:
            return {'supported': False}
        value = words.pop(0)
        if option == 'source':
            if words and re.fullmatch(r'[A-Za-z][A-Za-z-]*', value) and re.fullmatch(r'[0-9][0-9./:]*', words[0]):
                value += words.pop(0)
            if not re.fullmatch(r'[A-Za-z][A-Za-z0-9_.:/-]{0,127}', value):
                return {'supported': False}
            result['source'] = value
        else:
            if not value.isdigit() or not (1 <= int(value) <= (65535 if option == 'key' else 4)):
                return {'supported': False}
            result['key_id' if option == 'key' else 'version'] = int(value)
    if values.get('removed') and any(key in result for key in ('source', 'version', 'prefer')):
        return {'supported': False}
    result['supported'] = True
    return result
