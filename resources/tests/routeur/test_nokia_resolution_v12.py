import json
from pathlib import Path

import pytest

from nokia.core import ROOT, lookup
from nokia.operation import analyze_configuration, analyze_file


def audit(config):
    result = analyze_configuration(json.dumps({ROOT: config}))
    for row in result.audit['results']:
        for check in row['checks']:
            for path in check['evidence']:
                assert lookup(result.normalized, path)['status'] == 'present', (row['id'], path)
    return {int(row['id'][4:]): row for row in result.audit['results'] if row['id'].startswith('CFG-')}


def router(version=6):
    ipv4 = version == 4
    source = '192.0.2.1' if ipv4 else '2001:db8::1'
    neighbor = '192.0.2.2' if ipv4 else '2001:db8::2'
    values = ({'ipv4': {'primary': {'address': source, 'prefix-length': 32}}} if ipv4 else
              {'ipv6': {'address': [{'ipv6-address': source, 'prefix-length': 128}]}})
    return {'router-name': 'Base', 'autonomous-system': 64512,
            'interface': [{'interface-name': 'system', **values}],
            'bgp': {'group': [{'group-name': 'internal', 'peer-as': 64512, 'local-address': source}],
                    'neighbor': [{'ip-address': neighbor, 'group': 'internal'}]}}


@pytest.mark.parametrize('source,version,expected', [
    ('192.0.2.1', 4, 'PASS'),
    ('2001:db8::1', 6, 'PASS'),
    ('2001:0db8:0:0:0:0:0:1', 6, 'PASS'),
    ('system', 6, 'PASS'),
    ('2001:db8::99', 6, 'FAIL'),
])
def test_ibgp_group_source(source, version, expected):
    scope = router(version)
    scope['bgp']['group'][0]['local-address'] = source
    finding = audit({'router': [scope]})[830]
    assert finding['status'] == expected
    assert finding['checks'][0]['resolution']['source_origin'] == 'INHERITED'


def test_neighbor_override_matches_proven_non_loopback():
    scope = router()
    scope['interface'].append({'interface-name': 'upstream', 'port': '1/1/c1/1',
                               'ipv6': {'address': [{'ipv6-address': '2001:db8::99', 'prefix-length': 64}]}})
    scope['bgp']['neighbor'][0]['local-address'] = '2001:db8::99'
    result = audit({'router': [scope]})[830]
    assert result['status'] == 'FAIL'
    assert result['checks'][0]['resolution']['source_origin'] == 'EXPLICIT'


def test_vprn_source_does_not_bind_to_base():
    base = router()
    base.pop('bgp')
    vprn = router()
    vprn.pop('router-name')
    vprn['service-name'] = 'Tenant'
    vprn.pop('interface')
    assert audit({'router': [base], 'service': {'vprn': [vprn]}})[830]['status'] == 'FAIL'


@pytest.mark.parametrize('number', range(1, 5))
def test_external_pe_ibgp(number):
    source = Path(__file__).resolve().parents[2] / 'nokia/corpora/02_adapted' / f'PE{number}.json'
    if not source.is_file():
        pytest.skip('Corpus externe absent')
    operation = analyze_file(source)
    finding = next(row for row in operation.audit['results'] if row['id'] == 'CFG-830')
    assert finding['status'] == 'PASS'
    assert any('/ipv6/address/' in path for item in finding['checks'] for path in item['evidence'])
    assert operation.normalized['source']['observed_release'] is None


def test_group_priority_override_and_exclusion():
    groups = []
    for name, inbound in (('first', 4), ('second', 3)):
        ssh = {'inbound-max-sessions': inbound, 'outbound-max-sessions': 3}
        groups.append({'name': name, 'system': {'login-control': {'ssh': ssh}}})
    config = {'groups': {'group': groups}, 'apply-groups': ['first', 'second']}
    result = audit(config)[760]
    assert result['status'] == 'FAIL'
    assert result['checks'][0]['resolution']['origin'] == 'GROUP_INHERITED'
    config['system'] = {'login-control': {'ssh': {'inbound-max-sessions': 3}}}
    assert audit(config)[760]['status'] == 'PASS'
    config['system']['login-control']['ssh'] = {'apply-groups-exclude': ['first']}
    assert audit(config)[760]['status'] == 'PASS'
    config['apply-groups'].append('missing')
    assert audit(config)[760]['status'] == 'NEEDS_REVIEW'


def test_scope_isolates_log_list_anomaly_and_preserves_invalid_password():
    config = {'log': {'syslog': 42}, 'system': {'security': {'user-params': {'local-user': {
        'password': {'hashing': 'sha2-pbkdf2'},
    }}}}}
    result = audit(config)
    assert result[773]['status'] == 'PASS'
    assert result[779]['status'] == 'NEEDS_REVIEW'
    assert result[779]['checks'][0]['blockers'][0]['code'] == 'EXPECTED_LIST_SHAPE'
    config['system']['security']['user-params']['local-user']['password']['hashing'] = True
    check = audit(config)[773]['checks'][0]
    assert check['status'] == 'NEEDS_REVIEW'
    assert check['resolution']['resolution_status'] == 'INVALID'


def test_verified_defaults_and_empty_collections_under_complete_input():
    result = audit({'system': {'security': {}}, 'router': []})
    assert result[768]['status'] == 'PASS'
    assert result[830]['status'] == 'NOT_APPLICABLE'
    assert not result[768]['checks'][0]['evidence']


def test_bgp_families_do_not_share_limits_and_invalid_override_blocks():
    scope = router(4)
    group = scope['bgp']['group'][0]
    group.update({'peer-as': 64513, 'family': {'ipv4': True, 'ipv6': True},
                  'prefix-limit': [{'family': 'ipv4', 'maximum': 20, 'log-only': False}]})
    assert audit({'router': [scope]})[856]['status'] == 'FAIL'
    group['prefix-limit'].append({'family': 'ipv6', 'maximum': 15, 'log-only': False})
    assert audit({'router': [scope]})[856]['status'] == 'PASS'
    neighbor = scope['bgp']['neighbor'][0]
    neighbor['prefix-limit'] = [{'family': 'ipv6', 'maximum': 15, 'log-only': True}]
    assert audit({'router': [scope]})[856]['status'] == 'FAIL'
    neighbor['family'] = []
    assert audit({'router': [scope]})[856]['status'] == 'NEEDS_REVIEW'


def test_rsvp_per_interface_refresh_reduction_alternative():
    scope = {'router-name': 'Base', 'rsvp': {'interface': [
        {'interface-name': 'to-peer', 'admin-state': 'enable', 'refresh-reduction': {}},
    ]}}
    assert audit({'router': [scope]})[860]['status'] == 'PASS'
    scope['rsvp']['interface'].append({'interface-name': 'to-other', 'admin-state': 'enable'})
    assert audit({'router': [scope]})[860]['status'] == 'FAIL'


def test_ldp_peer_keychain_takes_precedence_without_claiming_effective_key():
    scope = router(4)
    scope['ldp'] = {'tcp-session-parameters': {'authentication-key': 'SYNTHETIC-hidden-value',
                   'peer-transport': [{'ip-address': '192.0.2.2', 'authentication-keychain': 'K'}]}}
    config = {'router': [scope], 'system': {'security': {'keychains': {'keychain': [{'keychain-name': 'K'}]}}}}
    check = audit(config)[878]['checks'][0]
    assert check['status'] == 'FAIL'
    keys = config['system']['security']['keychains']['keychain'][0]
    keys['bidirectional'] = {'entry': [{'entry-id': 1, 'algorithm': 'hmac-sha-256',
                                      'authentication-key': 'SYNTHETIC-hidden-value'}]}
    check = audit(config)[878]['checks'][0]
    assert check['status'] == 'NEEDS_REVIEW'
    assert len(check['evidence']) == 2
    assert check['evidence'][0].endswith('/peer-transport/0/authentication-keychain')
    assert check['evidence'][1].endswith('/keychain/0')
    assert 'SYNTHETIC-hidden-value' not in json.dumps(check)


def test_service_and_port_references_keep_roles_and_sides():
    config = {
        'port': [{'port-id': '1/1/c1/1'}],
        'router': [{'router-name': 'Base', 'interface': [{'interface-name': 'WAN', 'port': '1/1/c1/1'}]}],
        'service': {'customer': [{'customer-name': 'Example', 'customer-id': 1}], 'sdp': [{'sdp-id': 15}],
                    'vpls': [{'service-name': 'Example', 'customer': 'Example',
                              'spoke-sdp': [{'sdp-bind-id': '15:22'}, {'sdp-bind-id': '16:22'}]}]},
    }
    operation = analyze_configuration(json.dumps({ROOT: config}))
    refs = operation.audit['configuration_references']
    assert [ref['resolution_status'] for ref in refs] == ['RESOLVED', 'RESOLVED', 'UNKNOWN', 'RESOLVED']
    for ref in refs:
        assert len(ref['source_paths']) == (2 if ref['resolution_status'] == 'RESOLVED' else 1)
        assert all(lookup(operation.normalized, path)['status'] == 'present' for path in ref['source_paths'])
