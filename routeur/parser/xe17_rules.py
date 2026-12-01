"""Qualify XE-specific TTP operands and their direct CLI contexts."""
from ipaddress import ip_address
import re


NTP_ALGORITHMS = frozenset(('cmac-aes-128', 'hmac-sha1', 'hmac-sha2-256', 'sha1', 'sha2'))
SSH_ALGORITHMS = {
    'encryption': frozenset((
        'aes128-ctr', 'aes192-ctr', 'aes256-ctr', 'aes128-cbc', 'aes192-cbc', 'aes256-cbc',
        '3des-cbc', 'aes128-gcm', 'aes256-gcm', 'aes128-gcm@openssh.com', 'aes256-gcm@openssh.com',
        'chacha20-poly1305@openssh.com',
    )),
    'mac': frozenset((
        'hmac-sha1', 'hmac-sha1-96', 'hmac-sha2', 'hmac-sha2-96', 'hmac-sha2-256',
        'hmac-sha2-512', 'hmac-sha2-256-etm@openssh.com', 'hmac-sha2-512-etm@openssh.com',
    )),
    'kex': frozenset((
        'diffie-hellman-group-exchange-sha1', 'diffie-hellman-group14-sha1',
        'diffie-hellman-group14-sha256', 'diffie-hellman-group16-sha512',
        'ecdh-sha2-nistp256', 'ecdh-sha2-nistp384', 'ecdh-sha2-nistp521',
        'curve25519-sha256@libssh.org', 'curve25519-sha256',
    )),
    'hostkey': frozenset(('x509v3-ssh-rsa', 'ssh-rsa', 'rsa-sha2-256', 'rsa-sha2-512',
                          'ssh-ed25519', 'x509v3-rsa2048-sha256')),
    'publickey': frozenset(('ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521',
                            'rsa-sha2-256', 'rsa-sha2-512', 'ssh-rsa', 'ssh-ed25519')),
}
IDENTIFIER = re.compile(r'[A-Za-z0-9_.:+/@-]{1,127}')


def context_allowed(rule, node, nodes):
    if rule.startswith('xe17_ikev2_'):
        from .ikev2_commands import allowed
        return allowed(rule, node, nodes)
    if rule.startswith('xe17_aaa_group_'):
        parent = nodes.get(node.parent)
        return bool(parent and parent.parent is None
                    and re.fullmatch(r'aaa group server (?:radius|tacacs\+?) \S+', parent.text))
    if rule.startswith('xe17_vty_acl_'):
        root = nodes.get(node.root)
        return bool(root and node.parent == root.line and re.fullmatch(r'line (?:vty )?\d+(?:\s+\d+)?', root.text))
    if rule.startswith('xe17_dhcp_pool_') and rule != 'xe17_dhcp_pool_remove':
        root = nodes.get(node.root)
        return bool(root and node.parent == root.line and root.text.startswith('ip dhcp pool '))
    if rule.startswith('xe17_dhcp_relay'):
        root = nodes.get(node.root)
        return bool(root and node.parent == root.line and root.text.startswith('interface '))
    if rule.startswith('xe17_archive_'):
        parent = nodes.get(node.parent)
        archive = nodes.get(parent.parent) if parent else None
        return bool(parent and archive and parent.text == 'log config'
                    and archive.text == 'archive' and archive.parent is None)
    if rule in {'xe17_webauth_map_text', 'xe17_webauth_map_file',
                'xe17_webauth_map_builtin', 'xe17_webauth_map_removed'}:
        parent = nodes.get(node.parent)
        return bool(parent and parent.parent is None
                    and re.fullmatch(r'parameter-map\s+type\s+webauth\s+\S+', parent.text))
    return node.parent is None


def validate(rule, values):
    if rule.startswith('xe17_ikev2_'):
        from .ikev2_commands import decode
        decode(rule, values)
        return
    if rule.startswith('xe17_aaa_'):
        interface = values.get('interface')
        if (not IDENTIFIER.fullmatch(values['vrf'])
                or (interface is not None and not re.fullmatch(r'[A-Za-z][A-Za-z-]*\s*[0-9][A-Za-z0-9./:-]{0,60}', interface))):
            raise ValueError('Invalid AAA scope operand')
        return
    if rule.startswith('xe17_vty_acl_'):
        if (values.get('scope') not in ('vrf', 'vrfname')
                or any(not IDENTIFIER.fullmatch(values[field]) for field in ('acl', 'vrf'))):
            raise ValueError('Invalid line ACL or VRF identity')
        return
    if rule.startswith(('xe17_http_acl_', 'xe17_dhcp_')):
        from .xe17_services import validate_operands
        return validate_operands(rule, values)
    if rule.startswith('xe17_http_aaa_command_authz') and (type(values.get('level')) is not int or not 0 <= values['level'] <= 15):
        raise ValueError('Invalid HTTP command authorization privilege')
    bounds = {
        'count': 16, 'idle_seconds': 600, 'life_seconds': 86400,
        'request_limit': 86400, 'frequency': 65535, 'remote_port': 65535,
    }
    for field, limit in bounds.items():
        minimum = 0 if field == 'frequency' and 'success' in rule else 1
        if field in values and not (type(values[field]) is int and minimum <= values[field] <= limit):
            raise ValueError('Unexpected IOS XE numeric operand')
    for key in ('list_name', 'name'):
        if key in values and not IDENTIFIER.fullmatch(values[key]):
            raise ValueError('Invalid IOS XE identifier')
    if 'remote_ip' in values:
        ip_address(values['remote_ip'])
    if rule == 'services_ntp_auth_key_xe' and values['algorithm'] not in NTP_ALGORITHMS:
        raise ValueError('Unsupported NTP algorithm')
    if rule.startswith('xe17_ssh_algorithms'):
        role, category = values['role'], values['category']
        if role not in ('server', 'client') or category not in SSH_ALGORITHMS or (role, category) == ('client', 'hostkey'):
            raise ValueError('Unsupported SSH algorithm category')
        if not rule.endswith('_default'):
            names = values['algorithms'].split()
            if (not names or len(names) != len(set(names)) or not set(names) <= SSH_ALGORITHMS[category]
                    or rule.endswith('_remove') and len(names) != 1):
                raise ValueError('Unsupported SSH algorithm operands')


_SNMP_PARAMS = re.compile(
    r'(?:(?P<encrypted>encrypted)\s+)?'
    r'auth\s+(?P<auth>sha-2\s+(?:256|384|512)|sha|md5)\s+__ADMIN_SECRET_PRESENT__'
    r'(?:\s+priv\s+(?P<priv>aes\s+(?:128|192|256)|des|3des)\s+__ADMIN_SECRET_PRESENT__)?'
    r'(?:\s+access\s+(?P<acl>\S+))?', re.I,
)


def snmp_capture(params):
    """Decode only the already scrubbed, TTP-captured option field."""
    if not params:
        return {}
    if access := re.fullmatch(r'access\s+(\S+)', params, re.I):
        return {'access_list': access[1]}
    match = _SNMP_PARAMS.fullmatch(params)
    if not match:
        return {'params': '__ADMIN_SECRET_PRESENT__'}
    auth = '-'.join(match['auth'].lower().split())
    privacy = ''.join((match['priv'] or '').lower().split())
    if auth.startswith('sha-2-') and privacy in ('des', '3des'):
        return {'params': '__ADMIN_SECRET_PRESENT__'}
    facts = {'authentication_algorithm': auth}
    if privacy:
        facts['privacy_algorithm'] = privacy
    if match['encrypted']:
        facts['encrypted'] = True
    if match['acl']:
        facts['access_list'] = match['acl']
    return facts
