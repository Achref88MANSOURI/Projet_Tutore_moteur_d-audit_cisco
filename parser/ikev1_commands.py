"""Validate public IKEv1 key selectors and erase credentials before TTP."""
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
import re


_KEY = re.compile(r'(?:(?P<format>[0-9]) +)?(?P<credential>\S+) +(?P<selector>.+)')
_COMMAND = re.compile(r'^(?P<command>(?:(?:no|default)\s+)?crypto\s+isakmp\s+key)(?:\s+(?P<operands>.*))?$', re.I)


def _selector(text):
    words = text.split()
    no_xauth = words[-1:] == ['no-xauth']
    if no_xauth:
        words.pop()
    result = {'no_xauth': True} if no_xauth else {}
    if words[:2] == ['address', 'ipv6']:
        words.pop(0)
    try:
        if words[0] == 'address' and len(words) in (2, 3):
            if ':' in words[1]:
                return _selector('ipv6 ' + ' '.join(words[1:]) + (' no-xauth' if no_xauth else ''))
            result.update(peer_type='ipv4', peer=str(IPv4Address(words[1])))
            if len(words) == 3:
                mask = IPv4Address(words[2])
                network = IPv4Network((words[1], str(mask)), strict=False)
                if mask != network.netmask:
                    return None
                result['peer_mask'] = str(mask)
            return result
        if words[0] == 'ipv6' and len(words) == 2 and '%' not in words[1]:
            peer = (IPv6Network(words[1], strict=False) if '/' in words[1]
                    else IPv6Address(words[1]))
            return dict(result, peer_type='ipv6', peer=str(peer))
        if words[0] == 'hostname' and len(words) == 2 and re.fullmatch(
                r'[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252})', words[1]):
            return dict(result, peer_type='hostname', peer=words[1].lower())
    except (IndexError, ValueError):
        return None
    return None


def redact_key(value, marker):
    """Copy only operands that match a documented selector, or mask the line."""
    command = _COMMAND.fullmatch(value)
    if command is None:
        return None
    match = _KEY.fullmatch(' '.join((command['operands'] or '').split()))
    if match is None or _selector(match['selector']) is None:
        return command['command'] + ' ' + marker
    # Preserve the peer even if a numeric storage indicator is undocumented
    # for this command. Only Cisco's documented formats reach the captures.
    format_prefix = match['format'] + ' ' if match['format'] in ('0', '6') else ''
    return command['command'] + ' ' + format_prefix + marker + ' ' + match['selector']


def decode_key(operands, marker):
    match = _KEY.fullmatch(operands)
    if match is None or match['credential'] != marker or match['format'] not in (None, '0', '6'):
        return None
    selector = _selector(match['selector'])
    if selector is not None and match['format'] is not None:
        selector['credential_format'] = match['format']
    return selector


def decode_encryption(operands):
    words = operands.lower().split()
    if words in (['des'], ['3des']):
        return {'algorithm': words[0]}
    if words == ['aes'] or len(words) == 2 and words[0] == 'aes' and words[1] in ('128', '192', '256'):
        return {'algorithm': 'aes', 'key_bits': int(words[-1]) if len(words) == 2 else 128}
    return {'supported': False}
