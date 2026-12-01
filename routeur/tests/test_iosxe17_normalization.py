"""Exercise source-numbered TTP, contract round trips and safe provenance."""
from pathlib import Path
import json

import pytest

from cli import normalize, normalize_with_provenance
from parser.run_ttp import extract
from parser.routing_secrets import redact_routing_secrets
from parser.admin_secrets import redact_admin_secrets
from parser.validation import validate_record
from schemas.router_contract_v1 import RouterContractV1

FIXTURES = Path(__file__).parent / 'fixtures' / 'iosxe17'
EXPECTED = {
    '17_6': {
        'management/https/enabled': True,
        'management/http/authentication': 'aaa',
        'management/http/authentication_method_list': 'MGMT',
        'management/http/max_connections': 16,
        'management/http/timeout_idle_seconds': 600,
        'management/http/timeout_life_seconds': 86400,
        'management/http/timeout_request_limit': 86400,
        'management/http/webauth_banner_kind': 'text',
        'management/http/webauth_banner_text_present': True,
        'management/ssh/server_encryption_algorithms': ['aes256-ctr', 'aes128-ctr'],
        'logging/login_success_logging': True,
        'logging/login_failure_logging_every': 3,
        'config_archive/config_logging/enabled': True,
        'ntp/authentication_keys/0/algorithm': 'sha2',
    },
    '17_9': {
        'management/http/authentication': 'local',
        'management/http/webauth_parameter_maps/0/name': 'global',
        'management/http/webauth_parameter_maps/0/banner_text_present': True,
        'management/http/webauth_parameter_maps/1/banner_kind': 'file',
        'management/http/max_connections': 2,
        'management/ssh/server_encryption_algorithms': ['aes256-gcm@openssh.com', 'aes128-ctr'],
        'management/ssh/client_kex_algorithms': ['curve25519-sha256@libssh.org', 'ecdh-sha2-nistp256'],
        'ntp/authentication_keys/0/algorithm': 'hmac-sha2-256',
    },
    '17_12': {
        'config_archive/config_logging/enabled': False,
        'logging/login_success_logging_every': 7,
        'logging/login_failure_logging': True,
        'management/ssh/server_kex_algorithms': ['diffie-hellman-group16-sha512', 'ecdh-sha2-nistp384'],
        'management/ssh/server_mac_algorithms': ['hmac-sha2-256'],
        'management/ssh/server_publickey_algorithms': ['rsa-sha2-256', 'ecdsa-sha2-nistp384'],
        'snmp/users/0/authentication_algorithm': 'sha-2-256',
        'snmp/users/0/access_list': 'MGMT',
        'snmp/users/1/authentication_algorithm': 'sha-2-512',
        'snmp/users/1/privacy_algorithm': 'aes256',
        'snmp/users/1/remote_port': 1161,
        'snmp/users/1/encrypted': True,
        'ntp/authentication_keys/0/algorithm': 'cmac-aes-128',
    },
}


def get(obj, path):
    for part in path.split('/'):
        obj = obj[int(part)] if isinstance(obj, list) else obj[part]
    return obj


def run(commands, *, family='iosxe'):
    return normalize(commands + '\nend\n', os_family=family, official=False)['system']


@pytest.mark.parametrize('release', EXPECTED)
def test_release_corpus(release):
    configuration = (FIXTURES / f'xe_{release}.cfg').read_text(encoding='utf-8')
    result = normalize_with_provenance(configuration, os_family='iosxe', official=True)
    encoded = json.dumps(result.normalized)
    assert RouterContractV1.model_validate_json(encoded).model_dump(mode='json') == result.normalized
    for path, expected in EXPECTED[release].items():
        assert get(result.normalized['system'], path) == expected, path
    assert result.source_map is not None
    pointers = {entry.json_pointer for entry in result.source_map.entries}
    if release == '17_6':
        assert '/system/management/http/max_connections' in pointers
        assert '/system/management/http/webauth_banner_kind' in pointers
        assert '/system/ntp/authentication_keys/0/secret_configured' in pointers
        assert len(result.normalized['system']['ntp']['authentication_keys']) == 1
    elif release == '17_9':
        assert '/system/management/http/webauth_parameter_maps/1/banner_kind' in pointers
    else:
        assert '/system/snmp/users/1/authentication_secret_configured' in pointers
        assert '/system/management/ssh/server_mac_algorithms/0' in pointers
    for public in (encoded, str(result.source_map)):
        assert 'SYNTHETIC_' not in public and '00112233445566778899aabbccddeeff' not in public


def test_http_resets_mismatch_and_replacement():
    http = run('ip http authentication aaa login-authentication MGMT\n'
               'no ip http authentication aaa login-authentication OTHER\n'
               'ip http max-connections 1\nip http timeout-policy idle 1 life 1 requests 1')['management']['http']
    assert http['authentication_method_list'] == 'MGMT'
    assert [http[k] for k in ('max_connections','timeout_idle_seconds','timeout_life_seconds','timeout_request_limit')] == [1] * 4
    commands = ('ip http authentication aaa login-authentication MGMT\nip http authentication local\n'
                'no ip http authentication aaa login-authentication MGMT\n'
                'ip http max-connections 16\nno ip http max-connections\n'
                'ip http timeout-policy idle 300 life 86400 requests 3000\ndefault ip http timeout-policy')
    http = run(commands)['management']['http']
    assert http['authentication'] == 'local' and 'authentication_method_list' not in http
    assert http['max_connections_setting'] == http['timeout_policy_setting'] == 'reset'
    assert 'max_connections' not in http and 'timeout_idle_seconds' not in http
    assert run(commands + '\nno ip http authentication local')['management']['http']['authentication'] is None


def test_logging_and_archive_direct_context_and_order():
    cfg = ('login on-success log every 0\nlogin on-failure log every 65535\n'
           'archive\n logging enable\n log config\n  unknown mode\n   logging enable\n  no logging enable')
    s = run(cfg)
    assert s['logging']['login_success_logging_every'] == 0
    assert s['logging']['login_failure_logging_every'] == 65535
    assert s['logging']['enabled'] is None
    assert s['config_archive']['config_logging']['enabled'] is False
    s = run(cfg + '\n  default logging enable\n!\nno login on-failure log\ndefault login on-success log')
    assert s['config_archive']['config_logging']['enabled_setting'] == 'reset'
    assert 'enabled' not in s['config_archive']['config_logging']
    assert s['logging']['login_failure_logging'] is False and 'login_failure_logging_every' not in s['logging']
    assert s['logging']['login_success_logging'] is None


def test_webauth_lifecycle_and_fail_closed_header():
    cfg = ('parameter-map type webauth PUBLIC\n banner text ^cintro^c\n'
           'parameter-map type webauth GUEST\n banner file flash:SYNTHETIC_PATH\n'
           'parameter-map type webauth PUBLIC\n no banner\n'
           'no parameter-map type webauth GUEST')
    http = run(cfg)['management']['http']
    assert http['webauth_parameter_maps'] == [{'name':'PUBLIC','banner_kind':'removed','banner_text_present':None}]
    with pytest.raises(ValueError, match='Unclosed WebAuth'):
        run('parameter-map type webauth GUEST\n banner text %\nip http max-connections 16')
    with pytest.raises(ValueError, match='Ambiguous WebAuth'):
        run('ip admission auth-proxy-banner http __XE17_WEB_TEXT__')


def test_ssh_order_differential_removal_and_default():
    base = ('ip ssh server algorithm encryption aes128-ctr aes256-ctr aes192-ctr\n'
            'no ip ssh server algorithm encryption aes256-ctr')
    assert run(base)['management']['ssh']['server_encryption_algorithms'] == ['aes128-ctr','aes192-ctr']
    ssh = run(base + '\ndefault ip ssh server algorithm encryption')['management']['ssh']
    assert ssh['algorithm_list_resets'] == ['server_encryption'] and 'server_encryption_algorithms' not in ssh
    ssh = run('ip ssh client algorithm mac hmac-sha2-256\n'
              'no ip ssh client algorithm mac hmac-sha2-256')['management']['ssh']
    assert ssh['client_mac_algorithms'] == ['hmac-sha2-256']


@pytest.mark.parametrize('algorithm', ['md5', 'sha1', 'sha2', 'hmac-sha1', 'hmac-sha2-256', 'cmac-aes-128'])
def test_ntp_algorithm_identifiers_redaction_and_removal(algorithm):
    cfg = f'ntp authentication-key 4294967295 {algorithm} 00112233445566778899aabbccddeeff'
    scrubbed = redact_routing_secrets(cfg, iosxe=True)
    assert '001122' not in scrubbed and scrubbed == redact_routing_secrets(scrubbed, iosxe=True)
    k, = run(cfg)['ntp']['authentication_keys']
    assert (k['identifier'], k['algorithm'], k['secret_configured']) == (4294967295, algorithm, True)
    assert not run(cfg + '\nno ntp authentication-key 4294967295')['ntp']['authentication_keys']


def test_snmp_sha2_option_validation_and_selective_removal():
    cfg = ('snmp-server user alice MON v3 auth sha-2 384 SYNTHETIC_LOCAL access MGMT\n'
           'snmp-server user alice MON remote 192.0.2.1 udp-port 1161 v3 auth sha-2 256 SYNTHETIC_REMOTE\n'
           'no snmp-server user alice MON remote 192.0.2.1 udp-port 1161 v3')
    scrubbed = redact_admin_secrets(cfg, iosxe=True)
    assert 'SYNTHETIC_' not in scrubbed and scrubbed == redact_admin_secrets(scrubbed, iosxe=True)
    u, = run(cfg)['snmp']['users']
    assert (u['authentication_algorithm'], u['access_list']) == ('sha-2-384','MGMT')
    cfg += '\nsnmp-server user alice MON v3 auth sha-2 256 SYNTHETIC_AUTH priv des SYNTHETIC_PRIV'
    assert not run(cfg)['snmp']['users']


def test_negative_bounds_context_and_ios15_isolation():
    commands = ('ip http max-connections 17\nip http timeout-policy idle 601 life 1 requests 1\n'
                'ip http timeout-policy idle 1 life 1 requests 1 future\n'
                'ip ssh server algorithm kex invented-algorithm\n'
                'login on-success log every 65536\n'
                'ntp authentication-key 4294967296 sha2 SYNTHETIC_OVERFLOW\n'
                'interface GigabitEthernet0/0\n ip http max-connections 2\n!\n'
                'archive\n log config\n  unknown mode\n   logging enable')
    captures = extract(commands, os_family='iosxe', official=False)['records']
    failures = {c['rule'] for c in captures.values() if not validate_record(c)['valid']}
    assert {'xe17_http_max','xe17_http_timeout','xe17_ssh_algorithms','xe17_login_success_every',
            'services_ntp_auth_key_xe'} <= failures
    output = run(commands)
    assert 'max_connections' not in output['management']['http']
    assert 'timeout_idle_seconds' not in output['management']['http']
    assert 'server_kex_algorithms' not in output['management']['ssh']
    assert 'enabled' not in output['config_archive']['config_logging']
    assert not output['ntp']['authentication_keys']
    legacy = run('ip http authentication local\nip http max-connections 2\n'
                 'ntp authentication-key 17 sha2 SYNTHETIC_IOS15\nip ssh server algorithm encryption aes128-ctr', family='ios')
    assert legacy['management']['http']['authentication'] == 'local'
    assert 'authentication_setting' not in legacy['management']['http']
    assert 'max_connections' not in legacy['management']['http']
    assert 'server_encryption_algorithms' not in legacy['management']['ssh']
    assert not legacy['ntp']['authentication_keys']
