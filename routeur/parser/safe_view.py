"""Fail-closed source presentation, using existing captures, never CLI semantics.

Only reviewed pilot syntax is displayable. A recognized rule is necessary but
not sufficient. Credentials, comments, unknown commands and opaque blocks are
masked in their entirety. No original text is retained by the returned model.
"""
import re
from pydantic import BaseModel, ConfigDict, Field
from typing import Literal

from .admin_secrets import redact_admin_secrets
from .routing_secrets import redact_routing_secrets
from .validation import validate_record

MASK = '[MASKED]'

# Exact captures with public operands only. Opaque names containing punctuation
# outside this vocabulary are kept masked even when the mapping succeeded.
_PUBLIC_RULES = (
    'admin_aaa_group', 'admin_aaa_group_member', 'admin_aaa_group_member_address',
    'admin_aaa_group_tacacs_source', 'admin_aaa_group_radius_source',
    'admin_authentication_enable', 'admin_accounting_commands', 'admin_accounting_exec',
    'admin_accounting_connection', 'admin_accounting_network', 'admin_accounting_system',
    'services_radius', 'services_tacacs', 'services_tacacs_legacy_host', 'services_auth_address',
    'services_tacacs_source', 'services_radius_source', 'services_logging_source', 'services_logging_source_vrf',
    'services_ntp_global_source', 'services_ntp_authenticate', 'services_ntp_authenticate_remove',
    'services_snmp_group_v3_plain', 'services_snmp_enable_traps_remove_all',
    'services_snmp_trap_source', 'services_hostname', 'catalogue_tftp_source',
    'if_ipv4', 'if_ipv4_secondary', 'if_acl4', 'if_acl6',
    'services_access_class', 'services_access_class_vrf', 'services_access_class_out', 'services_access_class_ipv6',
    'acl_header_std', 'acl_header_ext', 'acl_header_ipv6', 'services_nat_pat',
    'services_timestamp', 'services_timestamp_plain', 'services_source_route_on', 'services_source_route_off',
    'services_bootp_server', 'services_bootp_server_off', 'services_dhcp', 'services_dhcp_off',
    'services_ident', 'services_ident_off', 'services_pad', 'services_pad_off',
    'services_tcp_keepalives_in', 'services_tcp_keepalives_in_off',
    'services_tcp_keepalives_out', 'services_tcp_keepalives_out_off',
    'eigrp_header', 'eigrp_header6', 'eigrp_af_interface', 'eigrp_network', 'eigrp_network_wildcard',
    'eigrp_authentication_md5', 'eigrp_authentication_key_chain',
    'eigrp_if_authentication_md54', 'eigrp_if_authentication_key_chain4',
    'ospf_header', 'ospf_header_vrf', 'ospf_network', 'auth_ospf_area_digest', 'auth_ospf_area_plain',
    'catalogue_rip', 'catalogue_rip_version', 'catalogue_rip_network',
    'auth_key_chain', 'auth_key_id',
)
_PUBLIC_CONTEXTS = {'services_line', 'if_header', 'admin_aaa_group', 'services_tacacs',
                    'services_radius', 'acl_header_std', 'acl_header_ext', 'acl_header_ipv6',
                    'eigrp_header', 'eigrp_header6', 'ospf_header', 'ospf_header_vrf',
                    'catalogue_rip', 'auth_key_chain'}


class SourceLine(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True)
    number: int = Field(ge=1)
    text: str = Field(max_length=512)
    ending: Literal['', '\n', '\r\n']
    masked: bool


class SafeView(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True)
    lines: tuple[SourceLine, ...]

    def render(self):
        return ''.join(line.text + line.ending for line in self.lines)


def displayable(record):
    """Presentation allowlist over TTP operands; does not create business facts."""
    rule, v = record['rule'], record['values']
    if not validate_record(record)['valid']:
        return False
    if rule in {'services_ssh_version', 'services_ssh_version_remove', 'admin_ssh_version_remove',
                'services_cdp_run', 'services_cdp_run_off', 'services_aaa_on', 'services_aaa_off'}:
        return not record['context_lines'] and (rule != 'services_ssh_version' or str(v['version']) in ('1', '2'))
    if rule == 'services_line':
        return not record['context_lines'] and bool(re.fullmatch(
            r'(?:(?:vty|tty|aux|con|console) )?[0-9]{1,10}(?: [0-9]{1,10})?', v['name']))
    if rule == 'if_header':
        return (not record['context_lines']
                and bool(re.fullmatch(r'[A-Za-z][A-Za-z0-9_.:/-]{0,127}', v['name'])))
    if rule == 'if_ppp':
        return len(record['context_lines']) == 1
    if rule in {'services_transport', 'services_transport_remove', 'services_transport_default',
                'services_timeout', 'services_timeout_minutes', 'services_timeout_remove', 'services_timeout_default',
                'services_login', 'services_login_plain', 'services_login_authentication_remove',
                'services_exec_on', 'services_exec_off', 'services_exec_default'}:
        if len(record['context_lines']) != 1:
            return False
        if rule == 'services_transport':
            tokens = v['transports'].split()
            return bool(tokens) and (tokens in (['none'], ['all']) or all(t in ('ssh', 'telnet') for t in tokens))
        if rule == 'services_login':
            return v['method'] == 'local' or bool(re.fullmatch(r'authentication [A-Za-z0-9_.-]{1,64}', v['method']))
        if 'method_list' in v:
            return bool(re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', v['method_list']))
        return True
    if rule in {'if_proxyarp', 'if_proxyarp_on', 'if_redirects', 'if_redirects_on',
                'if_urpf_rx', 'if_urpf_any', 'if_urpf_off'}:
        return len(record['context_lines']) == 1
    if rule == 'if_nat_role':
        return len(record['context_lines']) == 1 and v.get('role') in ('inside', 'outside')
    if rule in {'admin_ssh_timeout', 'services_ssh_timeout',
                'admin_ssh_timeout_remove', 'services_ssh_timeout_remove',
                'admin_ssh_retries', 'admin_ssh_retries_remove',
                'services_password_encryption_on', 'services_password_encryption_off',
                'services_logging_on', 'services_logging_off', 'services_logging_buffered_size',
                'services_logging_buffered_remove', 'services_logging_buffered_default', 'services_logging_buffered_bare',
                'services_domain_remove', 'services_domain_alt_remove', 'services_domain_default', 'services_domain_alt_default'}:
        return not record['context_lines']
    if rule in {'services_domain', 'services_domain_alt'}:
        return not record['context_lines'] and bool(re.fullmatch(r'[A-Za-z0-9_.-]{1,253}', v['domain']))
    if rule in {'services_logging_buffered', 'services_logging_console', 'services_logging_trap'}:
        severities = {'emergencies', 'alerts', 'critical', 'errors', 'warnings',
                      'notifications', 'informational', 'debugging', *map(str, range(8))}
        return not record['context_lines'] and v.get('severity') in severities
    if rule == 'admin_authentication_login':
        name = v.get('name', '')
        methods = v.get('methods', '')
        method = r'(?:local|local-case|enable|line|none|krb5|krb5-telnet|group [A-Za-z0-9_.+-]{1,64})'
        return (not record['context_lines'] and bool(re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', name))
                and bool(re.fullmatch(method + r'(?: ' + method + r'){0,3}', methods)))
    if rule == 'services_logging_source_remove':
        return not record['context_lines']
    if rule in {'services_logging_update', 'services_logging_remove',
                'services_logging_legacy', 'services_logging_legacy_remove'}:
        # The existing argument decoder rejects unknown suffixes. Do not expose
        # its greedy target capture merely because an address was recovered.
        return (not record['context_lines'] and v.get('supported') is True
                and ('vrf' not in v or bool(re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', v['vrf']))))
    if rule.startswith('services_ntp_association_options'):
        return v.get('supported') is True and not record['context_lines']
    if rule in ('admin_authentication_enable', 'admin_accounting_commands', 'admin_accounting_exec',
                'admin_accounting_connection', 'admin_accounting_network', 'admin_accounting_system'):
        method = r'(?:group [A-Za-z0-9_.+-]{1,64}|enable|line|none)'
        return (not record['context_lines'] and bool(re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', v.get('name', '')))
                and bool(re.fullmatch(method + r'(?: ' + method + r'){0,3}', v.get('methods', '')))
                and v.get('accounting_mode') in (None, 'start-stop', 'stop-only', 'wait-start'))
    if rule in ('services_snmp_enable_traps', 'services_snmp_enable_traps_remove'):
        return (not record['context_lines'] and
                bool(re.fullmatch(r'snmp(?: +(?:authentication|linkup|linkdown|coldstart|warmstart))*', v.get('types', ''))))
    if rule in _PUBLIC_RULES or re.fullmatch(
            r'acl_(?:standard|extended)_(?:[01]_){4}[01]|services_ntp_(?:peer_)?(?:vrf_)?(?:key|prefer|source)|services_ntp_trusted_key(?:_single)?|eigrp_af_[01]{3}',
            rule) or rule in ('services_ntp', 'services_ntp_peer', 'services_ntp_vrf', 'services_ntp_peer_vrf'):
        return all(type(value) in (bool, int) or isinstance(value, str)
                   and re.fullmatch(r'[A-Za-z0-9_.:/+ -]{1,256}', value) for value in v.values())
    return False


def build_safe_view(text, extracted):
    safe = redact_admin_secrets(redact_routing_secrets(text)).splitlines(keepends=True)
    original = text.splitlines(keepends=True)
    if len(safe) != len(original):
        raise ValueError('Source line boundaries unavailable')
    lines = []
    for number, (raw, redacted) in enumerate(zip(original, safe), 1):
        ending = '\r\n' if raw.endswith('\r\n') else '\n' if raw.endswith('\n') else ''
        body = raw[:-len(ending)] if ending else raw
        node, record = extracted['nodes'].get(number), extracted['records'].get(number)
        visible = bool(record and node and node.kind == 'command'
                       and number not in extracted.get('ambiguous_lines', ())
                       and len(body) <= 512 and raw == redacted
                       and node.text == body.strip() and displayable(record))
        if visible and record['context_lines']:
            root = extracted['records'].get(record['root_line'])
            visible = bool(root and root['rule'] in _PUBLIC_CONTEXTS and displayable(root))
        blank = not body.strip(' \t') and len(body) <= 512
        lines.append(SourceLine(number=number, text=body if visible or blank else MASK,
                                ending=ending, masked=not (visible or blank)))
    return SafeView(lines=tuple(lines))
