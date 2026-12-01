"""Validate numbered, already redacted IOS XE IKEv2 template captures."""
from ipaddress import ip_address, ip_network
import re


PREFIX = 'xe17_ikev2_'
AUTH_DIRECTIONS = frozenset({'local', 'remote'})
PSK_DIRECTIONS = AUTH_DIRECTIONS | {'symmetric'}


def direction_domain(rule):
    if rule.startswith(PREFIX + 'profile_auth'):
        return AUTH_DIRECTIONS
    if rule.startswith(PREFIX + 'peer_key'):
        return PSK_DIRECTIONS
    return None


def allowed(rule, node, nodes):
    rule = rule.removeprefix(PREFIX)
    root = nodes[node.root]
    match = re.fullmatch(r'crypto ikev2 (policy|profile|keyring|proposal) \S+', root.text)
    if rule in ('policy', 'profile', 'keyring', 'policy_remove', 'profile_remove', 'keyring_remove'):
        return node.parent is None
    if match is None:
        return False
    kind = match[1]
    if rule.startswith('peer'):
        if kind != 'keyring':
            return False
        if rule in ('peer', 'peer_remove'):
            return node.parent == root.line
        parent = nodes.get(node.parent)
        return bool(parent and parent.parent == root.line and re.fullmatch(r'peer \S+', parent.text))
    return node.parent == root.line and (
        kind in ('policy', 'profile') if rule.startswith('match_fvrf') else
        kind == 'proposal' if rule.startswith('prf') else rule.startswith(kind + '_'))


def _identity_token(token):
    if not 1 <= len(token) <= 127 or not re.fullmatch(r'[A-Za-z0-9_.:+/@%-]+', token):
        raise ValueError('Invalid IKEv2 identifier')
    return token


def _address(words):
    if len(words) not in (1, 2):
        raise ValueError('Invalid IKEv2 address selector')
    if len(words) == 1:
        address = words[0]
        if '/' in address:
            ip_network(address, strict=False)
        else:
            ip_address(address)
        return {'kind': 'address', 'operand': address}
    ip_network((words[0], words[1]), strict=False)
    return {'kind': 'address', 'operand': words[0], 'mask': words[1]}


def _selector(words):
    if words == ['any']:
        return {'kind': 'any'}
    if not words:
        raise ValueError('Missing IKEv2 selector')
    kind, *args = words
    if kind == 'address':
        return _address(args)
    domain = kind in ('fqdn', 'email') and args[:1] == ['domain']
    if domain:
        args.pop(0)
    if kind not in ('fqdn', 'email', 'key-id', 'dn') or len(args) != 1:
        raise ValueError('Unsupported IKEv2 selector')
    return {'kind': kind, 'operand': _identity_token(args[0]), **({'domain': True} if domain else {})}


def decode(rule, values):
    rule = rule.removeprefix(PREFIX)
    if 'name' in values:
        _identity_token(values['name'])
    direction = values.get('direction')
    fmt = values.get('credential_format')
    if rule.startswith('peer_key'):
        if direction not in PSK_DIRECTIONS or fmt not in (None, '0', '6', 'hex'):
            raise ValueError('Unsupported IKEv2 preshared key format')
    if rule.startswith('profile_auth'):
        method = values.get('auth_method')
        if direction not in AUTH_DIRECTIONS or method not in ('pre-share', 'rsa-sig', 'ecdsa-sig', 'eap') or fmt not in (None, '0', '6'):
            raise ValueError('Unsupported IKEv2 authentication')
        return {'method': method, **({'credential_configured': True, 'credential_format': fmt} if fmt else {})}
    if values.get('keyring_kind') not in (None, 'local', 'aaa'):
        raise ValueError('Unsupported IKEv2 keyring type')
    words = values.get('operands', '').split()
    if rule.startswith('policy_address'):
        return str(ip_address(values['operands']))
    if rule == 'prf':
        if not words or set(words) - {'md5', 'sha1', 'sha256', 'sha384', 'sha512'}:
            raise ValueError('Unsupported IKEv2 PRF')
        return list(dict.fromkeys(words))
    if rule.startswith('peer_address') and words:
        return _address(words)
    if (rule.startswith(('peer_identity', 'profile_identity_'))) and words:
        selector = _selector(words)
        if selector['kind'] == 'any' and not rule.startswith('profile_identity_remote'):
            raise ValueError('An unrestricted identity is only supported as a remote match')
        return selector
    if rule == 'peer_hostname_remove':
        return _identity_token(values['operands'])
    return None
