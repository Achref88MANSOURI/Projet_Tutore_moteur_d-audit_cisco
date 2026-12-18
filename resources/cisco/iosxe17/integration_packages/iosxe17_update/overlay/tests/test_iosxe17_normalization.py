"""Integration tests for the real parser + normalizer, run in the repository."""
import json
import pytest
from cli import normalize, normalize_with_provenance
from parser.run_ttp import extract
from parser.routing_secrets import redact_routing_secrets


def normal(text, family='iosxe'):
    return normalize('version 17.6\nhostname XE-LAB\n'+text+'\nend\n', os_family=family, official=False)['system']


def test_http_configuration_and_replacement():
    sys = normal('ip http secure-server\nip http authentication aaa login-authentication MGMT\nip http max-connections 2\nip http timeout-policy idle 600 life 1200 requests 20')
    http=sys['management']['http']
    assert sys['management']['https']['enabled'] is True
    assert http['authentication']=='aaa' and http['authentication_method_list']=='MGMT'
    assert http['max_connections']==2 and http['timeout_idle_seconds']==600
    assert http['timeout_life_seconds']==1200 and http['timeout_request_limit']==20
    http=normal('ip http authentication aaa login-authentication MGMT\nip http authentication local\nip http max-connections 2\nno ip http max-connections\nip http timeout-policy idle 60 life 120 requests 10\ndefault ip http timeout-policy')['management']['http']
    assert http['authentication']=='local' and 'authentication_method_list' not in http
    assert http['max_connections_setting']=='reset' and 'max_connections' not in http
    assert http['timeout_policy_setting']=='reset' and 'timeout_idle_seconds' not in http


def test_logging_scope_and_frequency():
    s=normal('login on-success log\nlogin on-failure log every 3\narchive\n log config\n  logging enable\n!\n')
    assert s['logging']['login_success_logging'] is True
    assert s['logging']['login_failure_logging'] is True
    assert s['logging']['login_failure_logging_every']==3
    assert s['config_archive']['config_logging']['enabled'] is True
    s=normal('archive\n log config\n  logging enable\n  no logging enable\n!\nlogin on-failure log every 5\nno login on-failure log')
    assert s['config_archive']['config_logging']['enabled'] is False
    assert s['logging']['login_failure_logging'] is False
    assert 'login_failure_logging_every' not in s['logging']
    s=normal('archive\n log config\n  unsupported mode\n   logging enable\n!\n')
    assert 'enabled' not in s['config_archive']['config_logging']


def test_webauth_body_is_not_a_command():
    s=normal('ip admission auth-proxy-banner http ^C\nip http max-connections 16\n^C\nip http max-connections 2')
    http=s['management']['http']
    assert http['webauth_banner_kind']=='text' and http['webauth_banner_text_present'] is True
    assert http['max_connections']==2
    assert not any(r['rule']=='xe17_http_max' and r['values']['count']==16 for r in extract('ip admission auth-proxy-banner http ^C\nip http max-connections 16\n^C\n', official=False)['records'].values())
    http=normal('ip admission auth-proxy-banner http flash:notice.html')['management']['http']
    assert http['webauth_banner_kind']=='file' and 'webauth_banner_text_present' not in http
    with pytest.raises(ValueError, match='Unclosed WebAuth banner'):
        normal('ip admission auth-proxy-banner http ^C\nnotice')


@pytest.mark.parametrize('algorithm',['md5','cmac-aes-128','hmac-sha1','hmac-sha2-256','sha1','sha2'])
def test_ntp_algorithm_and_redaction(algorithm):
    cfg=f'ntp authentication-key 3 {algorithm} SYNTHETIC_XE_TEST_SECRET'
    redacted=redact_routing_secrets(cfg)
    assert 'SYNTHETIC_XE_TEST_SECRET' not in redacted
    assert redacted==redact_routing_secrets(redacted)
    keys=normal(cfg)['ntp']['authentication_keys']
    assert keys[0]['algorithm']==algorithm and keys[0]['secret_configured'] is True
    assert 'SYNTHETIC_XE_TEST_SECRET' not in json.dumps(keys)


def test_ssh_lists_and_reset():
    ssh=normal('ip ssh server algorithm encryption aes256-ctr aes128-ctr\nip ssh server algorithm mac hmac-sha2-256 hmac-sha2-512')['management']['ssh']
    assert ssh['server_encryption_algorithms']==['aes256-ctr','aes128-ctr']
    assert ssh['server_mac_algorithms']==['hmac-sha2-256','hmac-sha2-512']
    ssh=normal('ip ssh server algorithm encryption aes256-ctr aes128-ctr\ndefault ip ssh server algorithm encryption')['management']['ssh']
    assert 'server_encryption_algorithms' not in ssh and ssh['server_encryption_algorithms_setting']=='reset'


def test_invalid_bounds_and_scope_not_mapped():
    s=normal('ip http max-connections 99\nip http timeout-policy idle 601 life 20 requests 10\ninterface GigabitEthernet0/0\n ip http max-connections 2\n!\nip ssh server algorithm encryption not-a-known-algorithm')
    assert 'max_connections' not in s['management']['http']
    assert 'timeout_idle_seconds' not in s['management']['http']
    assert 'server_encryption_algorithms' not in s['management']['ssh']


def test_provenance_and_schema():
    result=normalize_with_provenance('version 17.6\nhostname XE-LAB\nip http max-connections 2\nntp authentication-key 3 sha2 SYNTHETIC_XE_TEST_SECRET\nend\n',os_family='iosxe',official=False)
    assert result.source_map is not None
    assert any(e.json_pointer=='/system/management/http/max_connections' for e in result.source_map.entries)
    assert 'SYNTHETIC_XE_TEST_SECRET' not in json.dumps(result.normalized)
    assert 'SYNTHETIC_XE_TEST_SECRET' not in str(result.source_map)


def test_legacy_absent_fields_are_omitted():
    s=normalize('version 15.2\nhostname IOS-LAB\nend\n',os_family='ios',official=False)['system']
    assert 'max_connections' not in s['management']['http']
    assert 'login_failure_logging' not in s['logging']
    assert 'server_encryption_algorithms' not in s['management']['ssh']
