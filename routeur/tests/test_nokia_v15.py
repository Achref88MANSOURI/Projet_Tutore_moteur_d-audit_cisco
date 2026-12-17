import json

import pytest

from nokia.catalogue import manifest
from nokia.core import ROOT
from nokia.operation import analyze_configuration
from nokia.resolution import Resolved, read_collection, read_effective, reference_to


def finding(config, identifier):
    audit = analyze_configuration(json.dumps({ROOT: config})).audit
    return next(row for row in audit['results'] if row['id'] == identifier)


def test_malformed_sibling_does_not_erase_independent_fdb_violation():
    config = {'service': {'vpls': [{'service-name': 'blue'}, None]}}
    result = finding(config, 'CFG-825')
    assert result['status'] == 'FAIL'
    assert result['technical_issue']
    assert {item['status'] for item in result['checks']} == {'FAIL', 'NEEDS_REVIEW'}


def test_duplicate_target_cannot_supply_a_violation():
    config = {'service': {'vpls': [
        {'service-name': 'blue'},
        {'service-name': 'blue', 'fdb': {'table': {'size': 100}}},
    ]}}
    result = finding(config, 'CFG-825')
    assert result['status'] == 'NEEDS_REVIEW'
    assert result['technical_issue']


def test_only_invalid_collection_is_not_inapplicable():
    result = finding({'service': {'vpls': {'service-name': 'blue'}}}, 'CFG-825')
    assert result['status'] == 'NEEDS_REVIEW'
    assert result['technical_issue']


def test_malformed_sibling_blocks_pass_and_retains_the_valid_witness():
    config = {'service': {'vpls': [
        {'service-name': 'blue', 'fdb': {'table': {'size': 100}}}, None,
    ]}}
    result = finding(config, 'CFG-825')
    assert result['status'] == 'NEEDS_REVIEW'
    assert {item['status'] for item in result['checks']} == {'PASS', 'NEEDS_REVIEW'}


def test_ambiguous_dependency_blocks_only_the_same_target():
    config = {'service': {'vpls': [
        {'service-name': 'blue', 'fdb': {}, 'nokia-conf:fdb': {'table': {'size': 100}}},
        {'service-name': 'red'},
    ]}}
    result = finding(config, 'CFG-825')
    assert result['status'] == 'FAIL'
    assert {item['status'] for item in result['checks']} == {'FAIL', 'NEEDS_REVIEW'}
    config['service']['vpls'][1]['fdb'] = {'table': {'size': 100}}
    assert finding(config, 'CFG-825')['status'] == 'NEEDS_REVIEW'


def test_collection_states_and_composite_resolution():
    keys = ('group', 'context', 'security-model', 'security-level')
    example = dict(zip(keys, ('ops', '', 'usm', 'privacy'), strict=True))
    lookup = Resolved('access', '/' + ROOT, 'RESOLVED', value=('ops', '', 'usm', 'privacy'))
    for source, state in [({}, 'ABSENT'), ({'access': []}, 'EMPTY'), ({'access': {}}, 'INVALID'),
                          ({'access': [example]}, 'OBSERVED')]:
        collection = read_collection(source, (ROOT,), ('access',), keys=keys)
        assert collection.status == state
    for items, status in [([example], 'RESOLVED'), ([example, example], 'AMBIGUOUS'),
                          ([], 'ABSENT_CONFIRMED'), ([{}], 'INVALID')]:
        collection = read_collection({'nokia-conf:access': items}, (ROOT,), ('access',), keys=keys)
        result = reference_to(lookup, collection, keys, complete=True)
        assert result.status == status
        if status == 'RESOLVED':
            assert result.paths[-1] == (ROOT, 'nokia-conf:access', 0)


def test_presence_default_guard_and_inheritance():
    branch = ('system', 'security', 'aaa', 'remote-servers', 'tacplus')
    parent = branch + ('accounting',)
    absent = read_effective({}, (ROOT,), parent + ('record-type',), valid=lambda _: True, presence=parent)
    assert absent.status == 'UNKNOWN'
    config = {'system': {'security': {'aaa': {'remote-servers': {'tacplus': {
        'server': [{'index': 1, 'address': '192.0.2.35', 'secret': 'fixture-secret'}],
    }}}}}}
    config['system']['security']['user-params'] = {'authentication-order': {'order': ['tacplus', 'local']}}
    assert finding(config, 'NOK-HARD-AAA-ACCOUNTING')['status'] == 'FAIL'
    group = {'name': 'record', 'system': {'security': {'aaa': {'remote-servers': {
        'tacplus': {'accounting': {}},
    }}}}}
    config.update({'apply-groups': ['record'], 'groups': {'group': [group]}})
    result = finding(config, 'NOK-HARD-AAA-ACCOUNTING')
    assert result['status'] == 'PASS'
    assert result['checks'][0]['resolution']['origin'] == 'YANG_DEFAULT'
    assert any('/groups/group/0/' in p for p in result['checks'][0]['evidence'])


def syslog_config(*, vprn=False):
    log = {'log-id': [{'name': 'security', 'destination': {'syslog': 'collector'}}],
           'syslog': [{'syslog-name': 'collector', 'address': '192.0.2.45', 'tls-client-profile': 'client'}]}
    config = {'system': {'security': {
        'tls': {'client-tls-profile': [{'client-profile-name': 'client', 'admin-state': 'enable',
                                       'trust-anchor-profile': 'trust'}],
                'trust-anchor-profile': [{'trust-anchor-profile-name': 'trust',
                                          'trust-anchor': [{'ca-profile-name': 'ca'}]}]},
        'pki': {'ca-profile': [{'ca-profile-name': 'ca', 'admin-state': 'enable', 'cert-file': 'ca.pem'}]},
    }}}
    if vprn:
        config['service'] = {'vprn': [{'service-name': 'blue', 'log': log}]}
    else:
        config['log'] = log
    return config, log


@pytest.mark.parametrize('vprn', [False, True])
def test_syslog_tls_resolves_scoped_destination_and_shared_trust(vprn):
    config, log = syslog_config(vprn=vprn)
    identifier = 'NOK-HARD-SYSLOG-TLS'
    result = finding(config, identifier)
    assert result['status'] == 'PASS'
    assert any('/trust-anchor-profile/0/trust-anchor/0/' in p
               for item in result['checks'] for p in item['evidence'])
    log['syslog'][0]['port'] = 1514
    assert finding(config, identifier)['status'] == 'NEEDS_REVIEW'
    log['syslog'][0].pop('port')
    log['syslog'][0].pop('tls-client-profile')
    assert finding(config, identifier)['status'] == 'FAIL'
    log['log-id'][0]['admin-state'] = 'disable'
    assert finding(config, identifier)['status'] == 'NOT_APPLICABLE'


def test_syslog_tls_referenced_profile_state_and_duplicate():
    config, _ = syslog_config()
    tls = config['system']['security']['tls']
    tls['client-tls-profile'][0].pop('admin-state')
    assert finding(config, 'NOK-HARD-SYSLOG-TLS')['status'] == 'FAIL'
    tls['client-tls-profile'].append({'client-profile-name': 'client', 'admin-state': 'enable'})
    assert finding(config, 'NOK-HARD-SYSLOG-TLS')['status'] == 'NEEDS_REVIEW'
    tls['client-tls-profile'].clear()
    assert finding(config, 'NOK-HARD-SYSLOG-TLS')['status'] == 'FAIL'


def test_route_targets_choice_and_policy_override():
    branch = {'admin-state': 'enable', 'vrf-target': {'community': 'target:65000:12'}}
    config = {'service': {'vprn': [{'service-name': 'blue', 'admin-state': 'enable', 'bgp-ipvpn': {'mpls': branch}}]}}
    assert finding(config, 'CFG-844')['status'] == 'PASS'
    branch['vrf-target']['import-community'] = 'target:65000:13'
    assert finding(config, 'CFG-844')['status'] == 'NEEDS_REVIEW'
    del branch['vrf-target']['community']
    assert finding(config, 'CFG-844')['status'] == 'FAIL'
    branch['vrf-target']['export-community'] = 'target:192.0.2.1:10'
    assert finding(config, 'CFG-844')['status'] == 'PASS'
    branch['vrf-import'] = {'policy': ['review-policy']}
    assert finding(config, 'CFG-844')['status'] == 'FAIL'
    config['policy-options'] = {'policy-statement': [{'name': 'review-policy'}]}
    assert finding(config, 'CFG-844')['status'] == 'NEEDS_REVIEW'
    branch['admin-state'] = 'disable'
    assert finding(config, 'CFG-844')['status'] == 'NOT_APPLICABLE'


def test_snmp_permission_source_mutations_and_privacy():
    secret = 'v15-fixture-community'
    community = {'community-string': secret, 'access-permissions': 'r', 'source-access-list': 'Managers'}
    snmp = {'community': [community], 'source-access-list': [
        {'list-name': 'Managers', 'source-host': [{'host-name': 'console', 'address': '2001:db8::5'}]},
    ]}
    config = {'system': {'security': {'snmp': snmp}}}
    assert finding(config, 'NOK-HARD-SNMP-V3-ONLY')['status'] == 'FAIL'
    assert finding(config, 'NOK-HARD-SNMP-NO-WRITE')['status'] == 'PASS'
    assert finding(config, 'NOK-HARD-SNMP-COMMUNITY-SOURCES')['status'] == 'PASS'
    community['access-permissions'] = 'rw'
    community['source-access-list'] = 'Missing'
    assert finding(config, 'NOK-HARD-SNMP-NO-WRITE')['status'] == 'FAIL'
    assert finding(config, 'NOK-HARD-SNMP-COMMUNITY-SOURCES')['status'] == 'FAIL'
    snmp['community'].append(dict(community))
    result = analyze_configuration(json.dumps({ROOT: config}))
    assert secret not in json.dumps(result.as_dict())
    assert finding(config, 'NOK-HARD-SNMP-V3-ONLY')['status'] == 'NEEDS_REVIEW'
    config['system']['management-interface'] = {'snmp': {'admin-state': 'disable'}}
    snmp['community'].pop()
    assert finding(config, 'NOK-HARD-SNMP-V3-ONLY')['status'] == 'NOT_APPLICABLE'


def test_snmp_vprn_and_usm_activation():
    service = {'service-name': 'blue', 'snmp': {'community': [
        {'community-string': 'v15-vprn-fixture', 'access-permissions': 'rw'},
    ]}}
    config = {'service': {'vprn': [service]}}
    assert finding(config, 'NOK-HARD-SNMP-V3-ONLY')['status'] == 'PASS'
    service['snmp']['access'] = True
    assert finding(config, 'NOK-HARD-SNMP-NO-WRITE')['status'] == 'FAIL'
    service['snmp']['access'] = False
    config['system'] = {'security': {'snmp': {'usm-community': [
        {'community-string': 'v15-usm-fixture', 'group': 'ops'},
    ]}}}
    assert finding(config, 'NOK-HARD-SNMP-V3-ONLY')['status'] == 'FAIL'
    assert finding(config, 'NOK-HARD-SNMP-NO-WRITE')['status'] == 'NEEDS_REVIEW'


def test_manifest_v16_counts_and_exact_result_ids():
    audit = analyze_configuration(json.dumps({ROOT: {}})).audit
    active = manifest()
    assert audit['audit_version'] == '1.6.0'
    assert active['metadata']['stig_predicate_count'] == 54
    assert active['metadata']['local_predicate_count'] == 9
    assert active['metadata']['total_controls'] == 132
    assert {row['id'] for row in audit['results']} == {row['id'] for row in active['rules']}


@pytest.mark.parametrize('protocol', ['ospf', 'isis'])
def test_base_igp_ldp_intersection_and_timer_mutations(protocol):
    link = {'interface-name': 'core', 'admin-state': 'enable',
            'ipv4': {'primary': {'address': '192.0.2.2'}}, 'ldp-sync-timer': {'seconds': 90}}
    interface = {'interface-name': 'core', 'passive': False}
    instance = {protocol + '-instance': 0, 'admin-state': 'enable'}
    if protocol == 'ospf':
        instance['area'] = [{'area-id': '0.0.0.0', 'interface': [interface]}]
    else:
        instance['interface'] = [interface]
    ldp_link = {'ip-int-name': 'core', 'ipv4': {}}
    config = {'router': [{'router-name': 'Base', 'interface': [link], protocol: [instance],
                          'ldp': {'interface-parameters': {'interface': [ldp_link]}}}]}
    assert finding(config, 'CFG-869')['status'] == 'PASS'
    instance['ldp-sync'] = False
    assert finding(config, 'CFG-869')['status'] == 'FAIL'
    instance['ldp-sync'] = True
    link['ldp-sync-timer'] = {'end-of-lib': True}
    assert finding(config, 'CFG-869')['status'] == 'FAIL'
    interface['passive'] = True
    assert finding(config, 'CFG-869')['status'] == 'NOT_APPLICABLE'
    interface['passive'] = False
    del ldp_link['ipv4']
    assert finding(config, 'CFG-869')['status'] == 'NOT_APPLICABLE'


def test_vpls_mesh_and_spoke_are_distinct_configuration_evidence():
    service = {'service-name': 'blue', 'admin-state': 'enable', 'mesh-sdp': [{'sdp-bind-id': '10:20'}]}
    config = {'service': {'vpls': [service], 'sdp': [{'sdp-id': 10, 'admin-state': 'enable'}]}}
    assert finding(config, 'CFG-909')['status'] == 'PASS'
    service['spoke-sdp'] = service.pop('mesh-sdp')
    assert finding(config, 'CFG-909')['status'] == 'FAIL'
    service['spoke-sdp'][0]['sdp-bind-id'] = '11:20'
    assert finding(config, 'CFG-909')['status'] == 'NEEDS_REVIEW'
    service['spoke-sdp'][0]['admin-state'] = 'disable'
    assert finding(config, 'CFG-909')['status'] == 'NOT_APPLICABLE'
    service['bgp-evpn'] = {}
    assert finding(config, 'CFG-909')['status'] == 'NEEDS_REVIEW'


def test_ordered_cpm_rule_masks_later_fragment_rule():
    from nokia.protocol_resolution import cpm_fragment_policy

    accept = {'entry-id': 10, 'action': {'nokia-conf:accept': [None]}}
    drop = {'entry-id': 20, 'match': {'protocol': 'icmp', 'fragment': True}, 'action': {'drop': [None]}}
    config = {'ip-filter': {'admin-state': 'enable', 'entry': [drop, accept]}}
    assert cpm_fragment_policy(config, (ROOT, 'system', 'security', 'cpm-filter'))['status'] == 'FAIL'
    drop['entry-id'] = 5
    assert cpm_fragment_policy(config, (ROOT, 'system', 'security', 'cpm-filter'))['status'] == 'PASS'
    accept['entry-id'] = 5
    assert cpm_fragment_policy(config, (ROOT, 'system', 'security', 'cpm-filter'))['status'] == 'NEEDS_REVIEW'
