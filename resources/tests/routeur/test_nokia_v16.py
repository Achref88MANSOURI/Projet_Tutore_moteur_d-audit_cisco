import csv
import json
from pathlib import Path

import pytest

from nokia.core import ROOT
from nokia.catalogue import catalogue
from nokia.operation import analyze_configuration
from test_nokia_v15 import finding


def test_ssh_explicit_lists_preserve_the_difference_between_weak_and_unknown():
    ssh = {role + '-mac-list-v2': {'mac': [{'index': 1, 'name': 'hmac-sha2-256'}]}
           for role in ('server', 'client')}
    config = {'system': {'security': {'ssh': ssh}}}
    assert finding(config, 'CFG-782')['status'] == 'PASS'
    ssh['client-mac-list-v2']['mac'][0]['name'] = 'hmac-sha1'
    assert finding(config, 'CFG-782')['status'] == 'FAIL'
    ssh['client-mac-list-v2']['mac'] = []
    assert finding(config, 'CFG-782')['status'] == 'NEEDS_REVIEW'
    ssh['client-mac-list-v2']['mac'] = [{'index': 1, 'name': 'hmac-sha2-256'}, {'index': 1, 'name': 'hmac-sha1'}]
    assert finding(config, 'CFG-782')['technical_issue']


def test_ospfv3_ldp_intersection_uses_base_parent_and_ipv6():
    l3 = {'interface-name': 'core', 'ldp-sync-timer': {'seconds': 90, 'end-of-lib': True}}
    link = {'interface-name': 'core', 'passive': False}
    ldp = {'ip-int-name': 'core', 'ipv6': {}}
    config = {'router': [{'router-name': 'Base', 'interface': [l3],
                          'ldp': {'interface-parameters': {'interface': [ldp]}},
                          'ospf3': [{'ospf-instance': 0, 'admin-state': 'enable',
                                     'area': [{'area-id': '0.0.0.0', 'interface': [link]}]}]}]}
    assert 'Base L3' in finding(config, 'CFG-869')['review_reason']
    l3['admin-state'] = 'enable'
    assert finding(config, 'CFG-869')['status'] == 'PASS'
    del l3['ldp-sync-timer']['seconds']
    assert finding(config, 'CFG-869')['status'] == 'FAIL'
    del ldp['ipv6']
    ldp['ipv4'] = {}
    assert finding(config, 'CFG-869')['status'] == 'NEEDS_REVIEW'


@pytest.mark.parametrize('family, subnet', [('ip-filter', '192.0.2.0/24'), ('ipv6-filter', '2001:db8:1::/48')])
def test_ssh_management_filter_shadow_and_port(family, subnet):
    protocol = 'protocol' if family == 'ip-filter' else 'next-header'
    drop = {'entry-id': 20, 'action': 'drop',
            'match': {'src-ip': {'address': subnet}, 'dst-port': {'port': 22}, protocol: 'tcp'}}
    accept = {'entry-id': 10, 'action': 'accept', 'match': {'src-ip': {'address': subnet}}}
    filt = {'entry': [drop, accept]}
    sec = {'management-access-filter': {family: filt}}
    config = {'system': {'security': sec}}
    assert finding(config, 'CFG-762')['status'] == 'FAIL'
    accept['entry-id'] = 30
    assert finding(config, 'CFG-762')['status'] == 'PASS'
    drop['match'][protocol] = 'udp'
    assert finding(config, 'CFG-762')['status'] == 'FAIL'
    drop['match'][protocol] = 'tcp'
    sec['ssh'] = {'listening-port': 2222}
    assert finding(config, 'CFG-762')['status'] == 'FAIL'
    sec['ssh']['server-admin-state'] = 'disable'
    assert finding(config, 'CFG-762')['status'] == 'NOT_APPLICABLE'


def test_earlier_unqualified_management_match_cannot_be_assumed_disjoint():
    entries = [{'entry-id': 1, 'action': 'accept', 'match': {'src-ip': {'ip-prefix-list': 'network-list'}}},
               {'entry-id': 2, 'action': 'drop'}]
    config = {'system': {'security': {'management-access-filter': {'ip-filter': {'entry': entries}}}}}
    assert finding(config, 'CFG-762')['status'] == 'NEEDS_REVIEW'


def vacm_row(model, level, **options):
    return {'group': 'ops', 'context': '', 'security-model': model, 'security-level': level, **options}


def test_authpriv_credential_redaction_and_weaker_policy_mutation():
    auth = {'authentication-protocol': 'hmac-sha2-256', 'authentication-key': 'test-only-route-auth',
            'privacy': {'privacy-protocol': 'cfb128-aes-128', 'privacy-key': 'test-only-route-privacy'}}
    user = {'user-name': 'test-user', 'access': {'snmp': True}, 'snmp': {'group': 'ops', 'authentication': auth}}
    access = [vacm_row('usm', 'privacy', read='iso')]
    sec = {'snmp': {'access': access}, 'user-params': {'local-user': {'user': [user]}}}
    config = {'system': {'security': sec}}
    control = 'NOK-HARD-SNMP-AUTH-PRIV'
    assert finding(config, control)['status'] == 'PASS'
    payload = analyze_configuration(json.dumps({ROOT: config}))
    assert 'test-only-route-' not in json.dumps(payload.normalized) + json.dumps(payload.audit)
    del auth['privacy']['privacy-key']
    assert finding(config, control)['status'] == 'FAIL'
    auth['privacy']['nokia-conf:privacy-key'] = {'$redacted': True, 'nonempty_in_export': True,
                                              'payload': 'test-only-route-spoof'}
    payload = analyze_configuration(json.dumps({ROOT: config}))
    assert finding(config, control)['status'] == 'NEEDS_REVIEW'
    assert 'test-only-route-spoof' not in json.dumps(payload.normalized) + json.dumps(payload.audit)
    access.append(vacm_row('usm', 'no-auth-no-privacy', read='iso'))
    assert finding(config, control)['status'] == 'FAIL'


def test_legacy_usm_community_read_only_view_filters_oids():
    view = {'view-name': 'selected', 'subtree': '1.3.6', 'type': 'excluded'}
    access = [vacm_row(model, 'no-auth-no-privacy', write='selected') for model in ('snmpv1', 'snmpv2c')]
    community = {'community-string': 'test-only-community', 'group': 'ops'}
    config = {'system': {'security': {'snmp': {'view': [view], 'access': access, 'usm-community': [community]}}}}
    identifier = 'NOK-HARD-SNMP-NO-WRITE'
    assert finding(config, identifier)['status'] == 'PASS'
    view['type'] = 'included'
    assert finding(config, identifier)['status'] == 'FAIL'
    view['mask'] = 'a0'
    assert finding(config, identifier)['status'] == 'NEEDS_REVIEW'


def test_dcp_attachment_and_enforcement_mutations():
    sap = {'sap-id': '1/1/c1/1:100', 'dist-cpu-protection': 'protect'}
    static = {'policer-name': 'limited', 'rate': {'packets': {'limit': 100}},
              'exceed-action': {'action': 'discard'}}
    protocol = {'protocol-name': 'arp', 'enforcement': {'static': {'policer-name': 'limited'}}}
    policy = {'policy-name': 'protect', 'static-policer': [static], 'protocol': [protocol]}
    config = {'system': {'security': {'dist-cpu-protection': {'policy': [policy]}}},
              'service': {'vpls': [{'service-name': 'blue', 'admin-state': 'enable', 'sap': [sap]}]}}
    assert finding(config, 'CFG-842')['status'] == 'PASS'
    static['exceed-action']['action'] = 'none'
    assert finding(config, 'CFG-842')['status'] == 'FAIL'
    protocol['enforcement']['dynamic-local-mon-bypass'] = [None]
    assert finding(config, 'CFG-842')['status'] == 'NEEDS_REVIEW'
    del protocol['enforcement']['dynamic-local-mon-bypass']
    del sap['dist-cpu-protection']
    assert finding(config, 'CFG-842')['status'] == 'NEEDS_REVIEW'
    sap['admin-state'] = 'disable'
    assert finding(config, 'CFG-842')['status'] == 'NOT_APPLICABLE'
    static['exceed-action']['action'] = 'discard'
    network = {'interface-name': 'customer-core', 'dist-cpu-protection': 'protect'}
    config['service']['vprn'] = [{'service-name': 'red', 'admin-state': 'enable', 'network-interface': [network]}]
    assert finding(config, 'CFG-842')['status'] == 'PASS'
    network['dist-cpu-protection'] = 'undefined'
    assert finding(config, 'CFG-842')['status'] == 'FAIL'
    network['admin-state'] = 'disable'
    assert finding(config, 'CFG-842')['status'] == 'NOT_APPLICABLE'
    sap.update({'admin-state': 'enable', 'dist-cpu-protection': 'protect'})
    config['service'].pop('vpls')
    config['service']['vprn'][0]['interface'] = [{'interface-name': 'customer', 'sap': [sap]}]
    assert finding(config, 'CFG-842')['status'] == 'PASS'
    config['service']['vprn'][0]['interface'][0]['admin-state'] = 'disable'
    assert finding(config, 'CFG-842')['status'] == 'NOT_APPLICABLE'


def test_broadcast_qos_effective_pir_and_sap_override():
    attached = {'policy-name': 'limited'}
    sap = {'sap-id': '1/1/c1/1:100', 'ingress': {'qos': {'sap-ingress': attached}}}
    policy = {'sap-ingress-policy-name': 'limited', 'fc': [{'fc-name': 'be', 'broadcast-queue': 12}],
              'queue': [{'queue-id': 12, 'multipoint': True, 'rate': {'pir': 1000}}]}
    config = {'qos': {'sap-ingress': [policy]},
              'service': {'vpls': [{'service-name': 'blue', 'admin-state': 'enable', 'sap': [sap]}]}}
    assert finding(config, 'CFG-910')['status'] == 'PASS'
    attached['overrides'] = {'queue': [{'queue-id': 12, 'rate': {'pir': 'max'}}]}
    assert finding(config, 'CFG-910')['status'] == 'FAIL'
    del attached['overrides']
    policy['ingress-classification-policy'] = 'custom'
    assert finding(config, 'CFG-910')['status'] == 'NEEDS_REVIEW'
    del sap['ingress']
    assert finding(config, 'CFG-910')['status'] == 'FAIL'


def test_bgp_authentication_inheritance_and_keychain_rollover():
    group = {'group-name': 'peers', 'authentication-key': 'test-only-routing-key'}
    neighbor = {'ip-address': '192.0.2.1', 'group': 'peers'}
    config = {'router': [{'router-name': 'Base', 'bgp': {'group': [group], 'neighbor': [neighbor]}}]}
    assert finding(config, 'CFG-912')['status'] == 'PASS'
    del group['authentication-key']
    assert finding(config, 'CFG-912')['status'] == 'FAIL'
    group['authentication-keychain'] = 'rollover'
    key = {'keychain-entry-index': 1, 'begin-time': '2026-01-01T00:00:00Z'}
    next_key = {'keychain-entry-index': 2, 'begin-time': '2026-06-30T00:00:00Z'}
    config['system'] = {'security': {'keychains': {'keychain': [
        {'keychain-name': 'rollover', 'send': {'entry': [next_key, key]}}]}}}
    assert finding(config, 'CFG-885')['status'] == 'PASS'
    next_key['begin-time'] = '2026-07-01T00:00:00Z'
    assert finding(config, 'CFG-885')['status'] == 'FAIL'
    next_key['begin-time'] = '2026-07-01T00:00:00'
    assert finding(config, 'CFG-885')['status'] == 'NEEDS_REVIEW'
    neighbor['admin-state'] = 'disable'
    assert finding(config, 'CFG-912')['status'] == 'NOT_APPLICABLE'


def test_auto_rd_pool_validation_preserves_allocation_uncertainty():
    bounds = {'start': 10, 'end': 100}
    pool = {'ip-address': '192.0.2.40', 'community-value': bounds}
    mpls = {'admin-state': 'enable', 'route-distinguisher': 'auto-rd'}
    config = {'service': {'system': {'bgp-auto-rd-range': pool}, 'vprn': [
        {'service-name': 'blue', 'admin-state': 'enable', 'bgp-ipvpn': {'mpls': mpls}}]}}
    assert 'allocated RD' in finding(config, 'CFG-901')['review_reason']
    bounds['end'] = 9
    assert 'reversed' in finding(config, 'CFG-901')['review_reason']


def test_vrf_export_default_action_resolves_literal_target():
    mpls = {'admin-state': 'enable', 'vrf-target': {'import-community': 'target:64512:200'},
            'vrf-export': {'policy': ['export']}}
    definition = {'name': 'vpn', 'member': [{'member': 'target:64512:201'}]}
    default = {'action-type': 'accept', 'community': {'add': ['vpn']}}
    config = {'service': {'vprn': [{'service-name': 'blue', 'admin-state': 'enable',
                                   'bgp-ipvpn': {'mpls': mpls}}]},
              'policy-options': {'community': [definition],
                                 'policy-statement': [{'name': 'export', 'default-action': default}]}}
    row = finding(config, 'CFG-844')
    assert row['status'] == 'PASS'
    assert any(path.endswith('/community/0/member/0/member') for path in row['checks'][1]['evidence'])
    default['community']['remove'] = ['vpn']
    assert finding(config, 'CFG-844')['status'] == 'NEEDS_REVIEW'
    del default['community']['remove']
    default['community']['add'] = ['missing']
    assert finding(config, 'CFG-844')['status'] == 'FAIL'


def test_malformed_sibling_does_not_hide_unlimited_broadcast_sap():
    config = {'service': {'vpls': [{'service-name': 'blue', 'admin-state': 'enable',
                                   'sap': [{'sap-id': '1/1/c1/1:100'}, None]}]}}
    row = finding(config, 'CFG-910')
    assert row['status'] == 'FAIL'
    assert row['technical_issue']
    assert {branch['status'] for branch in row['checks']} == {'FAIL', 'NEEDS_REVIEW'}


def test_ospf_authentication_digest_uses_its_own_key_inventory():
    interface = {'interface-name': 'core', 'passive': False, 'authentication-type': 'message-digest',
                 'authentication-key': 'test-only-simple-password'}
    config = {'router': [{'router-name': 'Base', 'ospf': [
        {'ospf-instance': 0, 'admin-state': 'enable', 'area': [
            {'area-id': '0.0.0.0', 'interface': [interface]}]}]}]}
    assert finding(config, 'CFG-912')['status'] == 'FAIL'
    del interface['authentication-key']
    interface['message-digest-key'] = [{'key-id': 1, 'md5': 'test-only-digest'}]
    result = analyze_configuration(json.dumps({ROOT: config}))
    assert finding(config, 'CFG-912')['status'] == 'PASS'
    assert 'test-only-digest' not in json.dumps(result.normalized) + json.dumps(result.audit)
    interface['message-digest-key'][0]['md5'] = {'unexpected': 'test-only-digest-malformed'}
    result = analyze_configuration(json.dumps({ROOT: config}))
    assert finding(config, 'CFG-912')['status'] == 'NEEDS_REVIEW'
    assert 'test-only-digest-malformed' not in json.dumps(result.normalized) + json.dumps(result.audit)
    interface['passive'] = True
    assert finding(config, 'CFG-912')['status'] == 'NOT_APPLICABLE'


def test_final_catalogue_covers_exact_source_and_manifest_ids():
    with ((Path(__file__).resolve().parents[3] / 'routeur') / '../resources/nokia/documentation/FINAL_CONTROL_CATALOG.csv').open(
            encoding='utf-8', newline='') as stream:
        records = list(csv.DictReader(stream))
    runtime = catalogue()
    disa = [entry for entry in records if entry['source'] == 'DISA_STIG']
    assert len(disa) == 132
    assert {row['stig_id'] for row in disa} == {row['stig_id'] for row in runtime['controls']}
    assert all(row['preuve_manquante_ou_limite'] for row in disa if not row['predicat'])
    assert {row['predicat'] for row in records if row['predicat']} == {
        row['id'] for row in runtime['controls'] + runtime['local_controls'] if 'id' in row}
