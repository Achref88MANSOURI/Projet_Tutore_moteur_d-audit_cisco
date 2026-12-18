import importlib.util
import json
from pathlib import Path

import pytest

from nokia.catalogue import BENCHMARK_ID, catalogue, manifest
from nokia.core import ROOT, lookup
from nokia.operation import analyze_configuration

SSH = 'NOK-HARD-SSH-EMPTY'
ACCOUNTING = 'NOK-HARD-AAA-ACCOUNTING'
AUTHORIZATION = 'NOK-HARD-AAA-AUTHORIZATION'
BGP_REJECT = 'NOK-HARD-BGP-DEFAULT-REJECT'
NEW_IDS = {SSH, ACCOUNTING, AUTHORIZATION, BGP_REJECT, 'CFG-761', 'CFG-766', 'CFG-799', 'CFG-901'}


def audit(config):
    result = analyze_configuration(json.dumps({ROOT: config}))
    findings = {row['id']: row for row in result.audit['results']}
    for key in NEW_IDS:
        for check in findings[key]['checks']:
            for pointer in check['evidence']:
                assert lookup(result.normalized, pointer)['status'] == 'present'
    return findings


@pytest.mark.parametrize(('fields', 'verdict'), [
    ({}, 'FAIL'),
    ({'permit-empty-passwords': False}, 'PASS'),
    ({'permit-empty-passwords': True}, 'FAIL'),
    ({'permit-empty-passwords': 'false'}, 'NEEDS_REVIEW'),
    ({'server-admin-state': 'disable'}, 'NOT_APPLICABLE'),
    ({'server-admin-state': False}, 'NEEDS_REVIEW'),
])
def test_ssh_default_explicit_and_applicability(fields, verdict):
    row = audit({'system': {'security': {'ssh': fields}}})[SSH]
    assert row['status'] == verdict
    if not fields:
        assert row['checks'][0]['resolution']['origin'] == 'YANG_DEFAULT'
        assert row['checks'][0]['resolution']['normative_reference']


def test_ssh_group_mutation_and_override():
    ssh = {'permit-empty-passwords': False}
    group = {'name': 'ssh-policy', 'system': {'security': {'ssh': ssh}}}
    config = {'apply-groups': ['ssh-policy'], 'groups': {'group': [group]}}
    row = audit(config)[SSH]
    assert row['status'] == 'PASS'
    assert row['checks'][0]['resolution']['origin'] == 'GROUP_INHERITED'
    ssh['permit-empty-passwords'] = True
    assert audit(config)[SSH]['status'] == 'FAIL'
    config['system'] = {'security': {'ssh': {'permit-empty-passwords': False}}}
    assert audit(config)[SSH]['status'] == 'PASS'
    config['apply-groups'] = ['not-configured']
    assert audit(config)[SSH]['status'] == 'NEEDS_REVIEW'


def user_config(user, profiles=()):
    return {'system': {'security': {
        'user-params': {'local-user': {'user': [dict({'user-name': 'operator'}, **user)]}},
        'aaa': {'local-profiles': {'profile': [{'user-profile-name': name} for name in profiles]}},
    }}}


@pytest.mark.parametrize(('user', 'profiles', 'verdict'), [
    ({'access': {'ssh-cli': True}, 'console': {'member': ['ops']}}, ('ops',), 'PASS'),
    ({'access': {'netconf': True}, 'console': {'member': ['administrative']}}, ('administrative',), 'PASS'),
    ({'access': {'netconf': True}, 'console': {'member': ['administrative']}}, (), 'FAIL'),
    ({'access': {'console': True}}, (), 'FAIL'),
    ({'access': {'console': True}, 'console': {'member': ['ops', 'absent']}}, ('ops',), 'FAIL'),
    ({'access': {'console': True}, 'console': {'member': 'ops'}}, ('ops',), 'NEEDS_REVIEW'),
    ({'access': {'snmp': True}}, (), 'NOT_APPLICABLE'),
    ({'user-name': 'admin', 'access': {'console': True}}, (), 'NEEDS_REVIEW'),
])
def test_local_profile_assignment(user, profiles, verdict):
    assert audit(user_config(user, profiles))['CFG-761']['status'] == verdict


@pytest.mark.parametrize(('user', 'verdict'), [
    ({'access': {'scp-sftp': True}}, 'PASS'),
    ({'access': {'ftp': True}, 'restricted-to-home': False}, 'FAIL'),
    ({'access': {'console-port-cli': True}, 'restricted-to-home': True}, 'PASS'),
    ({'access': {'console': True}, 'restricted-to-home': 'yes'}, 'NEEDS_REVIEW'),
    ({'access': {'console': 'yes'}}, 'NEEDS_REVIEW'),
    ({'access': {'snmp': True}, 'restricted-to-home': False}, 'NOT_APPLICABLE'),
])
def test_file_access_defaults_and_mutations(user, verdict):
    assert audit(user_config(user))['CFG-766']['status'] == verdict


def test_group_inherits_file_access_restriction():
    config = user_config({'access': {'console': True}})
    template = user_config({'restricted-to-home': False})['system']['security']['user-params']
    group = {'name': 'file-policy', 'system': {'security': {'user-params': template}}}
    config.update({'apply-groups': ['file-policy'], 'groups': {'group': [group]}})
    row = audit(config)['CFG-766']
    assert row['status'] == 'FAIL'
    assert row['checks'][0]['resolution']['origin'] == 'GROUP_INHERITED'
    config['system']['security']['user-params']['local-user']['user'][0]['restricted-to-home'] = True
    assert audit(config)['CFG-766']['status'] == 'PASS'


def aaa_config(order, **methods):
    return {'system': {'security': {
        'user-params': {'authentication-order': {'order': order}},
        'aaa': {'remote-servers': methods},
    }}}


def aaa_status(config):
    rows = audit(config)
    return tuple(rows[key]['status'] for key in ('CFG-799', ACCOUNTING, AUTHORIZATION))


@pytest.fixture
def server():
    return [{'index': 1, 'address': '192.0.2.1', 'secret': 'nokia-fixture-secret-v14'}]


def test_aaa_radius_and_tacplus_mutations(server):
    radius = {'server': server, 'interactive-authentication': True, 'accounting': True, 'authorization': True}
    tacplus = {'server': server, 'interactive-authentication': True, 'accounting': {}, 'authorization': {}}
    config = aaa_config(['local', 'radius', 'tacplus'], radius=radius, tacplus=tacplus)
    assert aaa_status(config) == ('PASS', 'PASS', 'PASS')
    tacplus.pop('accounting')
    radius['interactive-authentication'] = False
    assert aaa_status(config) == ('FAIL', 'FAIL', 'PASS')
    tacplus['admin-state'] = 'disable'
    radius.pop('authorization')
    assert aaa_status(config) == ('FAIL', 'PASS', 'FAIL')
    assert 'nokia-fixture-secret-v14' not in json.dumps(analyze_configuration(json.dumps({ROOT: config})).as_dict())


def test_aaa_default_disabled_and_unsupported_cases(server):
    assert aaa_status(aaa_config(['local'], radius={'server': server})) == (
        'FAIL', 'NOT_APPLICABLE', 'NOT_APPLICABLE')
    assert aaa_status(aaa_config(['radius'], radius={'server': server})) == ('FAIL', 'FAIL', 'FAIL')
    assert aaa_status(aaa_config(['tacplus'], tacplus={'server': server, 'accounting': {'record-type': 'other'}})) == (
        'FAIL', 'NEEDS_REVIEW', 'FAIL')
    assert aaa_status(aaa_config(['ldap'], ldap={'server': server})) == (
        'NEEDS_REVIEW', 'NOT_APPLICABLE', 'NOT_APPLICABLE')
    assert aaa_status(aaa_config(['radius', 'radius'], radius={'server': server})) == ('NEEDS_REVIEW',) * 3
    assert aaa_status(aaa_config(['radius'], radius={'server': [{'index': 1, 'address': 'invalid'}]})) == (
        'NEEDS_REVIEW',) * 3
    assert aaa_status(aaa_config(['radius'], **{'vprn-server': {'inband': 'blue'}})) == ('NEEDS_REVIEW',) * 3


def test_aaa_inherited_radius_switch(server):
    config = aaa_config(['radius'], radius={'server': server})
    group = {'name': 'aaa-policy', **aaa_config(['radius'], radius={'interactive-authentication': True})}
    del group['system']['security']['user-params']
    config.update({'apply-groups': ['aaa-policy'], 'groups': {'group': [group]}})
    row = audit(config)['CFG-799']
    assert row['status'] == 'PASS'
    assert row['checks'][0]['resolution']['origin'] == 'GROUP_INHERITED'


@pytest.mark.parametrize(('fields', 'verdict'), [
    ({'admin-state': 'enable', 'route-distinguisher': '64512:4294967295'}, 'PASS'),
    ({'admin-state': 'enable', 'route-distinguisher': '192.0.2.1:65535'}, 'PASS'),
    ({'admin-state': 'enable', 'route-distinguisher': '65536:65536'}, 'NEEDS_REVIEW'),
    ({'admin-state': 'enable', 'route-distinguisher': 'auto-rd'}, 'NEEDS_REVIEW'),
    ({'admin-state': 'enable', 'vrf-target': {'community': 'target:64512:1'}}, 'FAIL'),
    ({}, 'NOT_APPLICABLE'),
    ({'admin-state': 'disable'}, 'NOT_APPLICABLE'),
])
def test_mpls_vprn_rd(fields, verdict):
    config = {'service': {'vprn': [
        {'service-name': 'blue', 'admin-state': 'enable', 'bgp-ipvpn': {'mpls': fields}},
    ]}}
    assert audit(config)['CFG-901']['status'] == verdict


def test_mpls_vprn_aggregate_and_group():
    first = {'service-name': 'blue', 'admin-state': 'enable', 'bgp-ipvpn': {'mpls': {'admin-state': 'enable'}}}
    second = {'service-name': 'red', 'admin-state': 'enable',
              'bgp-ipvpn': {'mpls': {'admin-state': 'enable', 'route-distinguisher': 'auto-rd'}}}
    config = {'service': {'vprn': [first, second]}}
    assert audit(config)['CFG-901']['status'] == 'FAIL'
    config.update({'apply-groups': ['rd-policy'], 'groups': {'group': [
        {'name': 'rd-policy', 'service': {'vprn': [
            {'service-name': 'blue', 'bgp-ipvpn': {'mpls': {'route-distinguisher': '64512:1'}}},
        ]}},
    ]}})
    row = audit(config)['CFG-901']
    assert row['status'] == 'NEEDS_REVIEW'
    assert row['checks'][0]['resolution']['origin'] == 'GROUP_INHERITED'
    second['admin-state'] = 'disable'
    assert audit(config)['CFG-901']['status'] == 'PASS'


def test_manifest_separates_local_from_disa():
    profile = catalogue()
    assert len(profile['controls']) == 132
    assert {SSH, ACCOUNTING, AUTHORIZATION, BGP_REJECT} <= {row['id'] for row in profile['local_controls']}
    assert profile['metadata']['stig_predicate_count'] >= 46
    assert profile['metadata']['local_predicate_count'] >= 4
    rules = {row['id']: row for row in manifest()['rules']}
    assert set(audit({})) == set(rules)
    for key in NEW_IDS:
        assert rules[key]['control_source'] == ('DISA_STIG' if key.startswith('CFG-') else 'LOCAL_HARDENING')


@pytest.mark.parametrize('scope_kind', ['Base', 'VPRN'])
def test_ebgp_explicit_inheritance_and_mutations(scope_kind):
    group = {'group-name': 'edge', 'peer-as': 64513}
    neighbor = {'ip-address': '192.0.2.1', 'group': 'edge'}
    bgp = {'group': [group], 'neighbor': [neighbor]}
    scope = {'autonomous-system': 64512, 'bgp': bgp}
    if scope_kind == 'Base':
        config = {'router': [dict(scope, **{'router-name': 'Base'})]}
    else:
        config = {'service': {'vprn': [dict(scope, **{'service-name': 'blue', 'admin-state': 'enable'})]}}
    assert audit(config)[BGP_REJECT]['status'] == 'NEEDS_REVIEW'
    policy = 'ebgp-default-reject-policy'
    bgp[policy] = {'import': True, 'export': True}
    row = audit(config)[BGP_REJECT]
    assert row['status'] == 'PASS'
    assert row['checks'][0]['resolution']['origin'] == 'INHERITED'
    group[policy] = {'import': False, 'export': True}
    assert audit(config)[BGP_REJECT]['status'] == 'FAIL'
    neighbor[policy] = {'import': True}
    row = audit(config)[BGP_REJECT]
    assert row['status'] == 'PASS'
    assert any(item['resolution']['origin'] == 'YANG_DEFAULT' for item in row['checks'])
    neighbor[policy]['export'] = True
    assert audit(config)[BGP_REJECT]['status'] == 'PASS'
    neighbor['admin-state'] = 'disable'
    assert audit(config)[BGP_REJECT]['status'] == 'NOT_APPLICABLE'
    del neighbor['admin-state']
    group['peer-as'] = 64512
    assert audit(config)[BGP_REJECT]['status'] == 'NOT_APPLICABLE'


def test_ebgp_dynamic_scope_keeps_review():
    group = {'group-name': 'dynamic', 'peer-as': 64513, 'dynamic-neighbor': {}}
    config = {'router': [{'router-name': 'Base', 'autonomous-system': 64512, 'bgp': {'group': [group]}}]}
    assert audit(config)[BGP_REJECT]['status'] == 'NEEDS_REVIEW'


@pytest.fixture
def batch(monkeypatch):
    path = Path(__file__).resolve().parents[2] / 'tools/run_nokia_batch.py'
    monkeypatch.syspath_prepend(str(path.parent))
    spec = importlib.util.spec_from_file_location('run_nokia_batch', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(('identifiers', 'message'), [
    (['a', 'a'], 'dupliqué'), (['a', 'c'], 'absent du manifest'), (['a'], 'manquants'),
])
def test_batch_requires_exact_identifiers(batch, identifiers, message):
    report = {'benchmark_id': BENCHMARK_ID, 'results': [{'id': key, 'status': 'PASS'} for key in identifiers]}
    with pytest.raises(ValueError, match=message):
        batch.count_results(report, BENCHMARK_ID, {'a', 'b'})


def test_batch_fixture_only(batch, tmp_path):
    inputs = tmp_path / 'inputs'
    inputs.mkdir()
    (inputs / 'fixture.json').write_text(json.dumps({ROOT: {}}), encoding='utf-8')
    output = tmp_path / 'output'
    assert batch.main(['--input-dir', str(inputs), '--output-dir', str(output)]) == 0
    row, = json.loads((output / 'summary.json').read_text(encoding='utf-8'))
    assert row['total'] == len(manifest()['rules'])
    missing = tmp_path / 'missing'
    missing.mkdir()
    with pytest.raises(ValueError, match='manquant'):
        batch.read_reports(missing)
