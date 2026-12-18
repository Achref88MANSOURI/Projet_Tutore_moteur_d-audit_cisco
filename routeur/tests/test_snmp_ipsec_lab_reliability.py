"""Verify redacted SNMP and IKEv1 metadata through both IOS pipelines."""
import json
from tests.original_fixtures import original_fixture

import pytest

from audit.models import export_audit_report
from parser.admin_secrets import MARKER
from parser.ikev1_commands import decode_key, redact_key
from parser.run_ttp import extract
from parser.safe_view import build_safe_view
from parser.snmp_community import decode as decode_community
from schemas.router_contract_v1 import RouterContractV1
from web_analysis import analyze_request, validate_public_response


def analyze(config, os_family='ios', completeness='complete', *, official=False):
    return analyze_request({'configuration': config, 'os_family': os_family,
                            'input_completeness': completeness}, official=official)


def snmp_verdicts(response):
    return {finding.check_id.removeprefix('CIS-'): finding.status.value for finding in response.audit.findings
            if finding.check_id in {f'CIS-1.5.{index}' for index in range(2, 7)}}


def communities(response):
    return response.normalized['system']['snmp']['communities']


NUMBERED = 'access-list 32 permit host 192.0.2.1'
NAMED = 'ip access-list standard MGMT\n permit host 192.0.2.1'
V6 = 'ipv6 access-list MGMT6\n permit ipv6 host 2001:db8::1 any'


@pytest.mark.parametrize('platform', ['ios', 'iosxe'])
@pytest.mark.parametrize(('options', 'mode', 'acl', 'acl6', 'view'), [
    ('', 'ro', None, None, None),
    ('rw', 'rw', None, None, None),
    ('32', 'ro', '32', None, None),
    ('MGMT', 'ro', 'MGMT', None, None),
    ('view QUERY MGMT', 'ro', 'MGMT', None, 'QUERY'),
    ('view QUERY ipv6 MGMT6', 'ro', None, 'MGMT6', 'QUERY'),
    ('view QUERY RW ipv6 MGMT6 32', 'rw', '32', 'MGMT6', 'QUERY'),
    ('RO 32 view QUERY', 'ro', '32', None, 'QUERY'),
])
def test_community_forms(platform, options, mode, acl, acl6, view):
    result = analyze(f'snmp-server community SECRET_SYNTH_COMM {options}\n{NUMBERED}\n{NAMED}\n{V6}', platform)
    community, = communities(result)
    assert community == dict(access=mode, access_list=acl, access_list_v6=acl6, view=view,
                             identifier_redacted=True, acl_restriction='present' if acl or acl6 else 'absent')
    verdicts = snmp_verdicts(result)
    assert verdicts['1.5.4'] == ('FAIL' if mode == 'rw' else 'PASS')
    assert verdicts['1.5.5'] == ('PASS' if acl or acl6 else 'FAIL')
    assert 'SECRET_SYNTH_COMM' not in result.model_dump_json()


@pytest.mark.parametrize('completeness', ['complete', 'partial'])
def test_explicit_violations_survive_an_independent_coverage_gap(completeness):
    config = ('snmp-server community private 32\n'
              'snmp-server community public\n'
              'snmp-server community SYNTH_RW rw 32\n'
              'snmp-server community SYNTH_UNKNOWN view VIEW ipv6\n' + NUMBERED)
    assert snmp_verdicts(analyze(config, completeness=completeness)) == {
        '1.5.2': 'FAIL', '1.5.3': 'FAIL', '1.5.4': 'FAIL', '1.5.5': 'FAIL', '1.5.6': 'NEEDS_REVIEW',
    }


@pytest.mark.parametrize('unresolved', [
    'snmp-server community',
    'snmp-server community SYNTH_UNKNOWN view',
    'snmp-server community SYNTH_UNKNOWN ro ipv6 MGMT6 unsupported 32',
    'snmp-server community SYNTH_UNKNOWN 500',
    'no snmp-server community SYNTH_UNKNOWN unsupported',
    'default snmp-server community SYNTH_UNKNOWN',
    'snmp mib community-map SYNTH_UNKNOWN context BLUE target-list MGMT',
])
def test_unknown_community_blocks_positive_inventory_claims(unresolved):
    config = f'snmp-server community SYNTH_KNOWN ro 32\n{unresolved}\n{NUMBERED}'
    result = analyze(config)
    assert set(snmp_verdicts(result).values()) == {'NEEDS_REVIEW'}
    assert 'SYNTH_UNKNOWN' not in result.model_dump_json()


@pytest.mark.parametrize(('last', 'access', 'expected'), [
    ('no snmp-server community public', None, ('PASS', 'PASS')),
    ('snmp-server community public ro 32', 'ro', ('FAIL', 'PASS')),
    ('snmp-server community public rw unsupported extra', None, ('NEEDS_REVIEW', 'NEEDS_REVIEW')),
])
def test_rewrites_invalidate_only_their_community(last, access, expected):
    response = analyze(f'snmp-server community public rw 32\n{last}\n{NUMBERED}')
    assert [item['access'] for item in communities(response) or []] == ([access] if access else [])
    verdicts = snmp_verdicts(response)
    assert (verdicts['1.5.3'], verdicts['1.5.4']) == expected


def test_community_pass_requires_a_complete_inventory_and_matching_acl_families():
    dual = f'snmp-server community SYNTH_DUAL ipv6 MGMT6 32\n{NUMBERED}'
    assert snmp_verdicts(analyze(dual))['1.5.5'] == 'NEEDS_REVIEW'
    assert snmp_verdicts(analyze(dual + '\n' + V6))['1.5.5'] == 'PASS'
    assert set(snmp_verdicts(analyze(dual + '\n' + V6, completeness='partial')).values()) == {'NEEDS_REVIEW'}
    nat_only = f'{NUMBERED}\nip nat inside source list 32 interface Ethernet0 overload\nsnmp-server community SYNTH_NAT'
    assert snmp_verdicts(analyze(nat_only))['1.5.6'] == 'NEEDS_REVIEW'


def test_incomplete_referenced_acl_keeps_a_literal_reference_without_approving_it():
    result = analyze(NAMED + '\n future-entry\nsnmp-server community SYNTH_ACL MGMT')
    validate_public_response(result)
    assert communities(result)[0]['access_list'] == 'MGMT'
    assert result.normalized['security']['acls'] is None
    assert snmp_verdicts(result)['1.5.5'] == snmp_verdicts(result)['1.5.6'] == 'NEEDS_REVIEW'


def test_option_decoders_do_not_return_opaque_operands():
    assert decode_community('services_snmp_community', {'operands': 'ro view VIEW extra'}) == {'supported': False}
    line = redact_key('crypto isakmp key 6 SYNTH_TYPE6 address 192.0.2.10', MARKER)
    assert decode_key(line.split(maxsplit=3)[3], MARKER) == {
        'peer_type': 'ipv4', 'peer': '192.0.2.10', 'credential_format': '6',
    }
    malformed = redact_key('crypto isakmp key SYNTH_MALFORMED hostname', MARKER)
    assert malformed == 'crypto isakmp key ' + MARKER
    assert decode_key(MARKER, MARKER) is None


@pytest.mark.parametrize('platform', ['ios', 'iosxe'])
def test_ikev1_policy_encryption_and_ipsec_pfs_are_independent(platform):
    settings = ['encr aes', 'encryption aes 128', 'encr aes 192', 'encryption aes 256',
                'encryption des', 'encr 3des', 'encr aes 999']
    policies = '\n'.join(f'crypto isakmp policy {idx}\n {setting}\n group 5'
                         for idx, setting in enumerate(settings, 1))
    profiles = ('crypto ipsec profile EXPLICIT\n set pfs group14\n'
                'crypto ipsec profile DEFAULT\n set pfs\n'
                'crypto ipsec profile DISABLED\n set pfs group16\n no set pfs\n'
                'crypto ipsec profile UNSET\n'
                'crypto ipsec profile UNKNOWN\n set pfs group14\n set pfs group999')
    result = analyze(policies + '\n' + profiles, platform)
    crypto = result.normalized['vpn']['crypto']
    assert [(item['encryption'], item.get('encryption_key_bits'), item['dh_group'])
            for item in crypto['ikev1_policies']] == [
        ('aes', 128, 5), ('aes', 128, 5), ('aes', 192, 5), ('aes', 256, 5),
        ('des', None, 5), ('3des', None, 5), (None, None, 5),
    ]
    assert {item['name']: (item.get('pfs_enabled'), item.get('pfs_dh_group'))
            for item in crypto['ipsec_profiles']} == {
        'EXPLICIT': (True, 14), 'DEFAULT': (True, None), 'DISABLED': (False, None),
        'UNSET': (None, None), 'UNKNOWN': (None, None),
    }


@pytest.mark.parametrize('platform', ['ios', 'iosxe'])
def test_ike_peer_selectors_do_not_cross_profiles_or_transport_vrfs(platform):
    config = '''crypto isakmp key 0 SYNTH_PSK_A address 192.0.2.1
crypto isakmp key 6 SYNTH_PSK_B address 192.0.2.2 255.255.255.255
crypto isakmp key 7 SYNTH_PSK_C address 192.0.2.3
crypto isakmp key SYNTH_PSK_D address ipv6 2001:db8::2/128
crypto isakmp key SYNTH_PSK_E hostname peer.example no-xauth
crypto isakmp key SYNTH_PSK_F address 198.51.100.0 255.255.255.0
crypto isakmp key SYNTH_PSK_G address 198.51.100.3
crypto isakmp key SYNTH_PSK_H address 203.0.113.3
no crypto isakmp key SYNTH_PSK_H address 203.0.113.3
crypto ipsec transform-set TRANSFORM esp-aes 256 esp-sha-hmac
crypto ipsec profile SITE_A
 set transform-set TRANSFORM
crypto ipsec profile SITE_B
 set transform-set TRANSFORM
crypto ipsec profile EXPLICIT_IKE
 set ikev2-profile IKE
interface Tunnel1
 tunnel mode ipsec ipv4
 tunnel protection ipsec profile SITE_A
 tunnel destination 192.0.2.1
interface Tunnel2
 tunnel mode ipsec ipv4
 tunnel protection ipsec profile SITE_B
 tunnel destination 192.0.2.2
interface Tunnel3
 tunnel mode ipsec ipv4
 tunnel protection ipsec profile EXPLICIT_IKE
 tunnel destination 192.0.2.3
interface Tunnel4
 tunnel mode ipsec ipv4
 tunnel protection ipsec profile SITE_B
 tunnel destination 192.0.2.2
 tunnel vrf BACKUP
interface Tunnel5
 tunnel mode ipsec ipv4
 tunnel protection ipsec profile SITE_B
 tunnel destination 198.51.100.3
interface Tunnel6
 tunnel mode ipsec ipv6
 tunnel protection ipsec profile SITE_A
 tunnel destination 2001:db8::2
interface Tunnel7
 tunnel mode ipsec ipv4
 tunnel protection ipsec profile MISSING
 tunnel destination 192.0.2.1
interface Tunnel8
 tunnel mode ipsec ipv6
 tunnel protection ipsec profile SITE_A
 tunnel destination 192.0.2.1'''
    response = analyze(config, platform)
    validate_public_response(response)
    assert 'SYNTH_PSK_' not in response.model_dump_json()
    vpn = response.normalized['vpn']
    keys = {item['peer']: item for item in vpn['crypto']['ikev1_pre_shared_keys']}
    assert len(keys) == 7 and all(item['credential_configured'] is True for item in keys.values())
    assert [keys[f'192.0.2.{idx}'].get('credential_format') for idx in (1, 2, 3)] == ['0', '6', None]
    assert keys['2001:db8::2/128']['peer_type'] == 'ipv6'
    assert keys['peer.example']['no_xauth'] is True
    assert keys['198.51.100.0']['peer_mask'] == '255.255.255.0'
    assert [tun.get('ikev1_pre_shared_key_peer') for tun in vpn['tunnels']] == [
        '192.0.2.1', '192.0.2.2', None, None, None, '2001:db8::2', None, None,
    ]
    assert [tun['ipsec_profile_reference'] for tun in vpn['tunnels'][:2]] == ['SITE_A', 'SITE_B']
    assert all(p['proposal_references'] == ['TRANSFORM'] for p in vpn['crypto']['ipsec_profiles'][:2])


def test_malformed_credentials_are_masked_before_templates_and_exports():
    config = ('crypto isakmp key 6 SYNTH_MALFORMED address SYNTH_BAD_SELECTOR\r\n'
              'crypto isakmp key SYNTH_MULTI SYNTH_EXTRA hostname peer.example\r\n'
              'crypto keyring KR\r\n pre-shared-key address 192.0.2.2 key SYNTH_KEYRING\r\n'
              'snmp-server community SYNTH_COMMUNITY view v ipv6\r\n'
              'snmp mib community-map SYNTH_MAPPED security-name SYNTH_MAPPED\r\n'
              'default snmp-server community SYNTH_DEFAULT\r\n')
    extracted = extract(config, official=False)
    assert 'SYNTH_' not in repr(extracted)
    safe = build_safe_view(config, extracted)
    assert 'SYNTH_' not in safe.render()
    response = analyze(config, official=True)
    validate_public_response(response)
    assert 'SYNTH_' not in response.model_dump_json()
    assert 'SYNTH_' not in json.dumps(export_audit_report(response.audit))
    assert response.normalized['vpn']['crypto'] is None


def test_original_v1_vpn_objects_round_trip_without_new_fields():
    payload = analyze('crypto isakmp policy 1\n encr 3des\ncrypto ipsec profile OLD').normalized
    assert 'encryption_key_bits' not in payload['vpn']['crypto']['ikev1_policies'][0]
    assert 'pfs_enabled' not in payload['vpn']['crypto']['ipsec_profiles'][0]
    assert 'ikev1_pre_shared_keys' not in payload['vpn']['crypto']
    assert RouterContractV1.model_validate(payload).model_dump(mode='json') == payload


def test_lab_f_if_available():
    path = original_fixture('LAB-F-BRANCH-VPN.cfg')
    if not path.is_file():
        pytest.skip('Optional local LAB-F reproduction is unavailable')
    result = analyze(path.read_text(encoding='utf-8-sig'), official=True)
    validate_public_response(result)
    community, = communities(result)
    assert (community['access'], community['access_list'], community['acl_restriction']) == ('ro', '32', 'present')
    assert snmp_verdicts(result)['1.5.5'] == snmp_verdicts(result)['1.5.6'] == 'PASS'
    crypto = result.normalized['vpn']['crypto']
    assert crypto['ikev1_policies'][0]['encryption_key_bits'] == 256
    assert crypto['ipsec_profiles'][0]['pfs_dh_group'] == 14
    assert result.normalized['vpn']['tunnels'][0]['ikev1_pre_shared_key_peer'] == '203.0.113.9'
