import json

import pytest

from audit.diagnostics import ntp_key_consistency
from audit.resolvers.effective_configuration import EffectiveConfiguration
from audit.resolvers.routing import resolve_routing
from audit.rules import cis_relations, cis_routing
from cli import normalize
from web_analysis import analyze_request, validate_public_response


QUALIFIED = EffectiveConfiguration(
    input_completeness='complete',
    platform_family='ios',
    parser_coverage_trusted=True,
)
PARTIAL = EffectiveConfiguration(
    input_completeness='partial',
    platform_family='ios',
    parser_coverage_trusted=True,
)


def normalized(commands):
    return normalize('hostname PHASE6\n' + commands.strip() + '\nend\n', os_family='ios')


def ntp_diagnostic(commands, context=QUALIFIED):
    return ntp_key_consistency(normalized(commands), context)


@pytest.mark.parametrize(('commands', 'expected'), [
    ('''ntp authentication-key 6 md5 TOP_SECRET_A
ntp trusted-key 6
ntp server 192.0.2.10 key 6''', 'CONSISTENT'),
    ('''ntp authentication-key 6 md5 TOP_SECRET_B
ntp trusted-key 6
ntp server 192.0.2.10 key 7''', 'INCONSISTENT'),
    ('''ntp authentication-key 7 md5 TOP_SECRET_C
ntp trusted-key 6
ntp server 192.0.2.10 key 7''', 'INCONSISTENT'),
    ('''ntp authentication-key 6 md5 TOP_SECRET_D
ntp trusted-key 6
ntp server 192.0.2.10 key 6
ntp server 192.0.2.11 key 7''', 'INCONSISTENT'),
])
def test_ntp_key_consistency_positive_negative_and_multi_server(commands, expected):
    assert ntp_diagnostic(commands).status == expected


def test_ntp_unproven_trust_and_partial_absence_do_not_create_false_inconsistency():
    configured = '''ntp authentication-key 6 md5 TOP_SECRET_E
ntp server 192.0.2.10 key 6'''
    assert ntp_diagnostic(configured, QUALIFIED).status == 'INCONSISTENT'
    assert ntp_diagnostic(configured, PARTIAL).status == 'NEEDS_REVIEW'
    assert ntp_diagnostic('ntp server 192.0.2.10 key 9', PARTIAL).status == 'NEEDS_REVIEW'
    assert ntp_diagnostic('ntp server 192.0.2.10', PARTIAL).status == 'NEEDS_REVIEW'


def test_ntp_removals_and_reintroductions_use_only_surviving_identifiers():
    diagnostic = ntp_diagnostic('''ntp authentication-key 6 md5 OLD_SECRET
no ntp authentication-key 6
ntp authentication-key 7 md5 CURRENT_SECRET
ntp trusted-key 6
no ntp trusted-key 6
ntp trusted-key 7
ntp server 192.0.2.10 key 6
no ntp server 192.0.2.10 key 6
ntp server 192.0.2.10 key 7''')
    assert diagnostic.status == 'CONSISTENT'
    assert {item.observed_value for item in diagnostic.evidence} == {7}


def test_ntp_diagnostic_and_public_response_never_expose_secret_material():
    secret = 'PHASE6_DO_NOT_DISCLOSE_94731'
    response = analyze_request({
        'configuration': f'''hostname PHASE6\nntp authenticate\nntp authentication-key 6 md5 {secret}\nntp trusted-key 6\nntp server 192.0.2.10 key 7\nend\n''',
        'os_family': 'ios',
        'profile_level': 2,
        'include_lower': True,
        'input_completeness': 'complete',
    })
    validate_public_response(response)
    encoded = response.model_dump_json()
    assert secret not in encoded
    assert len(response.audit.findings) == 88
    assert response.diagnostics[0].diagnostic_id == 'NTP-REL-01'
    assert response.diagnostics[0].status == 'INCONSISTENT'
    cis = {item.check_id: item.status.value for item in response.audit.findings}
    assert [cis[f'CIS-2.3.1.{number}'] for number in range(1, 5)] == ['PASS'] * 4


def test_ntp_unrecognized_key_syntax_revokes_absence_qualification():
    secret = 'UNSUPPORTED_NTP_SECRET_8821'
    response = analyze_request({
        'configuration': f'''hostname PHASE6\nntp authenticate\nntp authentication-key 6 sha1 {secret}\nntp trusted-key 6\nntp server 192.0.2.10 key 6\nend\n''',
        'os_family': 'ios',
        'profile_level': 2,
        'include_lower': True,
        'input_completeness': 'complete',
    })
    assert response.diagnostics[0].status == 'NEEDS_REVIEW'
    assert secret not in response.model_dump_json()


def ospf_status(configuration, completeness='complete'):
    document = normalized(configuration)
    graph = resolve_routing(document, input_completeness=completeness, platform_family='ios')
    status, pointers, reason = cis_routing.evaluate(
        document, {'id': '3.3.2.2'}, cis_routing.RoutingContext(graph))
    return status.value, pointers, reason, graph


OSPF_PROCESS = '''router ospf 5
 area 0 authentication message-digest
 network 192.0.2.0 0.0.0.255 area 0'''


def test_ospf_md5_key_and_effective_mode_are_independent_properties():
    positive = f'''interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.0
 ip ospf message-digest-key 5 md5 OSPF_SECRET_A
{OSPF_PROCESS}'''
    null_override = positive.replace(
        ' ip ospf message-digest-key',
        ' ip ospf authentication null\n ip ospf message-digest-key')
    key_without_activation = '''interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.0
 ip ospf message-digest-key 5 md5 OSPF_SECRET_B
router ospf 5
 network 192.0.2.0 0.0.0.255 area 0'''
    active_without_key = f'''interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.0
{OSPF_PROCESS}'''

    assert ospf_status(positive)[0] == 'PASS'
    null_status, _, _, null_graph = ospf_status(null_override)
    # The interface key and operational selection are independently modeled.
    # CIS 3.3.2.2 checks the configured key.
    assert null_status == 'PASS'
    relation = next(scope for scope in null_graph.scopes if scope.protocol == 'ospf').relations[0]
    assert relation.authentication.mode.value == 'none'
    assert [key.identifier for key in relation.authentication.keys] == [5]
    assert ospf_status(key_without_activation)[0] == 'PASS'
    assert ospf_status(active_without_key)[0] == 'FAIL'


def test_ospf_local_reactivation_multiple_targets_and_partial_scope():
    reactivated = f'''interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.0
 ip ospf authentication null
 ip ospf authentication message-digest
 ip ospf message-digest-key 5 md5 OSPF_SECRET_C
{OSPF_PROCESS}'''
    assert ospf_status(reactivated)[0] == 'PASS'

    mixed = f'''interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.0
 ip ospf message-digest-key 5 md5 OSPF_SECRET_D
interface GigabitEthernet0/1
 ip address 192.0.2.2 255.255.255.0
 ip ospf authentication null
 ip ospf message-digest-key 5 md5 OSPF_SECRET_E
{OSPF_PROCESS}'''
    status, _, reason, _ = ospf_status(mixed)
    assert status == 'PASS'
    assert 'interface declares an MD5 key' in reason

    missing_key = f'''interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.0
{OSPF_PROCESS}'''
    assert ospf_status(missing_key, completeness='partial')[0] == 'NEEDS_REVIEW'


def test_ospf_removal_reintroduction_and_declaration_order_are_stable():
    interface_a = '''interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.0
 ip ospf authentication null
 ip ospf authentication message-digest
 ip ospf message-digest-key 5 md5 OLD_SECRET
 no ip ospf message-digest-key 5
 ip ospf message-digest-key 6 md5 CURRENT_SECRET'''
    interface_b = '''interface GigabitEthernet0/1
 ip address 198.51.100.1 255.255.255.0
 ip ospf authentication message-digest
 ip ospf message-digest-key 7 md5 SECOND_SECRET'''
    processes = '''router ospf 5
 area 0 authentication message-digest
 network 192.0.2.0 0.0.0.255 area 0
router ospf 6
 area 1 authentication message-digest
 network 198.51.100.0 0.0.0.255 area 1'''
    first = '\n'.join((interface_a, interface_b, processes))
    second = '\n'.join((interface_b, interface_a, '\n'.join(reversed(processes.split('router ospf ')[1:]))))
    # Build the process permutation without changing process bodies.
    process_5, process_6 = processes.split('\nrouter ospf 6\n')
    second = '\n'.join((interface_b, interface_a, 'router ospf 6\n' + process_6, process_5))
    assert ospf_status(first)[0] == 'PASS'
    assert ospf_status(second)[0] == 'PASS'


def line_acl_status(commands, *, same_acl=False):
    return cis_relations.line_acls(normalized(commands), same_acl=same_acl, context=QUALIFIED)


def test_vty_numbered_acl_passes_but_named_acl_remains_platform_qualified():
    numbered = '''access-list 10 permit 10.10.10.0 0.0.0.255
line vty 0 15
 access-class 10 in'''
    named = '''ip access-list standard MGMT_SOURCES
 permit 10.10.10.0 0.0.0.255
line vty 0 15
 access-class MGMT_SOURCES in'''
    assert line_acl_status(numbered)[0].value == 'PASS'
    status, _, reason = line_acl_status(named)
    assert status.value == 'NEEDS_REVIEW'
    assert 'named VTY access-class support' in reason


@pytest.mark.parametrize('commands', [
    '''line vty 0 15
 access-class MISSING in''',
    '''ip access-list standard EMPTY
line vty 0 15
 access-class EMPTY in''',
    '''access-list 10 permit any
line vty 0 15
 access-class 10 out''',
    '''access-list 10 permit any
line vty 0 4
 access-class 10 in
line vty 5 15''',
    '''ip access-list standard IPV4_ONLY
 permit any
line vty 0 15
 ipv6 access-class IPV4_ONLY in''',
])
def test_vty_acl_unresolved_empty_outbound_incomplete_and_wrong_family_never_pass(commands):
    assert line_acl_status(commands)[0].value != 'PASS'


def test_permissive_vty_acl_is_only_a_binding_fact_not_a_safe_policy_claim():
    status, _, reason = line_acl_status('''access-list 10 permit any
line vty 0 15
 access-class 10 in''')
    assert status.value == 'PASS'
    assert 'populated inbound numbered ACL' in reason
    assert 'safe' not in reason.lower()


def test_dashboard_uses_text_content_and_html_export_escapes_diagnostics():
    source = open('web/index.html', encoding='utf-8').read()
    assert 'summary.textContent = item.summary' in source
    assert 'reportReason(item.summary)' in source
    assert 'class="value-text">${escapeHtml(reason)}</p>' in source
    assert 'hors catalogue CIS et hors calcul de conformité' in source
