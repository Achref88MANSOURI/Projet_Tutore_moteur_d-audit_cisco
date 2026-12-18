"""Bounded IOS/XE configured-fact validation; never infer platform defaults."""
import re

# Reviewed vocabulary, not a claim that every platform supports every member.
ALGORITHMS = {
    'encryption': frozenset('aes128-ctr aes192-ctr aes256-ctr aes128-cbc aes192-cbc aes256-cbc 3des-cbc'.split()),
    'mac': frozenset('hmac-sha1 hmac-sha1-96 hmac-sha2 hmac-sha2-96 hmac-sha2-256 hmac-sha2-512'.split()),
    'kex': frozenset('diffie-hellman-group-exchange-sha1 diffie-hellman-group14-sha1 diffie-hellman-group14-sha256 diffie-hellman-group16-sha512 ecdh-sha2-nistp256 ecdh-sha2-nistp384 ecdh-sha2-nistp521'.split()),
    'hostkey': frozenset('x509v3-ssh-rsa ssh-rsa rsa-sha2-256 rsa-sha2-512'.split()),
}
NTP_ALGORITHMS = ('cmac-aes-128', 'hmac-sha1', 'hmac-sha2-256', 'sha1', 'sha2')


def validate(rule, values):
    """Raise on an unqualified capture, rather than mark it as a known fact."""
    if rule == 'xe17_http_max':
        if not 1 <= values['count'] <= 16:
            raise ValueError('Unsupported HTTP connection count')
    elif rule == 'xe17_http_timeout':
        for field, limit in [('idle_seconds', 600), ('life_seconds', 86400), ('request_limit', 86400)]:
            if not 1 <= values[field] <= limit:
                raise ValueError('Unsupported HTTP policy range')
    elif rule == 'xe17_http_aaa_login':
        if not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', values['list_name']):
            raise ValueError('Unsupported AAA list name')
    elif rule in ('xe17_login_success_every', 'xe17_login_failure_every'):
        if not 1 <= values['frequency'] <= 65535:
            raise ValueError('Unsupported logging frequency')
    elif rule in ('xe17_ssh_algorithms', 'xe17_ssh_algorithms_remove', 'xe17_ssh_algorithms_default'):
        role, category = values['role'], values['category']
        if role not in ('server','client') or category not in ALGORITHMS:
            raise ValueError('Unsupported SSH algorithm category')
        if role == 'client' and category == 'hostkey':
            raise ValueError('Unqualified client hostkey syntax')
        if rule != 'xe17_ssh_algorithms_default':
            names = values['algorithms'].split()
            if not names or len(names) != len(set(names)) or not set(names) <= ALGORITHMS[category]:
                raise ValueError('Unqualified SSH algorithm list')
            if rule.endswith('_remove') and len(names) != 1:
                raise ValueError('Only one algorithm may be removed')
    elif rule in ('services_ntp_auth_key_xe', 'services_ntp_auth_key_xe_format'):
        if values['algorithm'] not in NTP_ALGORITHMS:
            raise ValueError('Unsupported NTP algorithm')


def context_allowed(rule, node, nodes):
    if rule.startswith('xe17_archive_'):
        if node.parent is None:
            return False
        parent = nodes[node.parent]
        return parent.text == 'log config' and parent.parent is not None and nodes[parent.parent].text == 'archive' and nodes[parent.parent].parent is None
    if rule.startswith('xe17_'):
        return node.parent is None
    return True

WEB_PREFIX = 'ip admission auth-proxy-banner http'
WEB_TEXT = '__XE17_WEB_TEXT__'
WEB_FILE = '__XE17_WEB_FILE__'


def consume_webauth(value, lines, next_index):
    """Consume a delimiter-framed banner without exposing its body or path.

    next_index is the index of the next physical input line (zero-based).
    Reject ambiguous/unclosed syntax instead of treating possible body lines
    as configured commands. Recognize only explicit local storage paths.
    """
    operand = value[len(WEB_PREFIX):].strip()
    if re.fullmatch(r'(?:flash[0-9]*|bootflash|disk[0-9]*|usbflash[0-9]*):\S+', operand):
        return WEB_FILE, None, next_index
    if not operand or operand in (WEB_TEXT, WEB_FILE):
        raise ValueError('Ambiguous WebAuth banner header; supply a complete configuration')
    delimiter = '^C' if operand.startswith('^C') else operand[0]
    body = operand[len(delimiter):]
    present = False
    while True:
        if delimiter in body:
            before, after = body.split(delimiter, 1)
            if after.strip():
                raise ValueError('Unexpected text after WebAuth banner delimiter')
            return WEB_TEXT, present or bool(before.strip()), next_index
        present = present or bool(body.strip())
        if next_index >= len(lines):
            raise ValueError('Unclosed WebAuth banner')
        body = lines[next_index]
        next_index += 1


def mask_webauth_for_official(text, nodes):
    """Keep original physical line count but hide opaque WebAuth payloads."""
    lines = text.splitlines(keepends=True)
    for node in nodes.values():
        if node.text in (WEB_PREFIX + ' ' + WEB_TEXT, WEB_PREFIX + ' ' + WEB_FILE):
            for index in range(node.line - 1, node.end_line or node.line):
                old = lines[index]
                ending = '\r\n' if old.endswith('\r\n') else '\n' if old.endswith('\n') else ''
                lines[index] = '!' + ending
    return ''.join(lines)
