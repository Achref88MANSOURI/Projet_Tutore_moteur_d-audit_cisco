"""BGP configured participation and the separate CIS OSPF predicates."""
from tests.original_fixtures import original_fixture

import pytest

from web_analysis import analyze_request, validate_public_response


GROUP = """router bgp 64512
 no bgp default ipv4-unicast
 neighbor TRANSIT peer-group
 neighbor TRANSIT remote-as 64513
 neighbor 192.0.2.2 peer-group TRANSIT
 neighbor 192.0.2.3 peer-group TRANSIT"""
PASSWORD = '\n neighbor TRANSIT password 7 SYNTHETIC_BGP_SECRET'
IPV4 = '\n address-family ipv4\n  neighbor TRANSIT activate\n exit-address-family'
BGP = '3.3.4.1'


def evaluate(config, platform='ios', completeness='complete'):
    result = analyze_request({'configuration': 'hostname TEST\n' + config + '\nend\n',
                              'os_family': platform, 'input_completeness': completeness}, official=False)
    validate_public_response(result)
    return result


def finding(result, control):
    return next(f for f in result.audit.findings if f.check_id == 'CIS-' + control)


def family(result, afi, vrf=None):
    return next(scope for scope in result.routing_resolution.scopes
                if scope.protocol == 'bgp' and scope.afi == afi and scope.network_instance == vrf)


@pytest.mark.parametrize('platform', ['ios', 'iosxe'])
def test_group_activation_expands_all_members_and_inherits_password_and_as(platform):
    result = evaluate(GROUP + PASSWORD + IPV4, platform)
    assert finding(result, BGP).status.value == 'PASS'
    assert 'SYNTHETIC_BGP_SECRET' not in result.model_dump_json()
    assert not family(result, None).relations
    peers = family(result, 'ipv4').relations
    assert {peer.subject for peer in peers} == {'192.0.2.2', '192.0.2.3'}
    for peer in peers:
        assert peer.enabled.value is True and peer.enabled.origin == 'inherited'
        assert peer.authentication.secret.value is True and peer.authentication.secret.origin == 'inherited'
        assert peer.authentication.usability == 'INDETERMINATE'
        assert '/routing/bgp/0/peer_groups/0/remote_as' in peer.pointers


@pytest.mark.parametrize('platform', ['ios', 'iosxe'])
def test_group_without_password_and_mixed_active_neighbors_fail(platform):
    without_password = evaluate(GROUP + IPV4, platform)
    assert finding(without_password, BGP).status.value == 'FAIL'
    mixed = evaluate(GROUP + '\n neighbor 192.0.2.2 password 0 SYNTHETIC_LOCAL' + IPV4, platform)
    assert finding(mixed, BGP).status.value == 'FAIL'
    peers = {p.subject: p for p in family(mixed, 'ipv4').relations}
    assert peers['192.0.2.2'].authentication.secret.origin == 'configured'
    assert peers['192.0.2.3'].authentication.secret.origin == 'documented_default'


def test_member_override_and_deactivation_remain_local_to_the_family():
    config = GROUP + '\n neighbor 192.0.2.2 password 0 SYNTHETIC_LOCAL' + IPV4.replace(
        ' exit-address-family', '  no neighbor 192.0.2.3 activate\n exit-address-family')
    result = evaluate(config)
    assert finding(result, BGP).status.value == 'PASS'
    peers = {p.subject: p for p in family(result, 'ipv4').relations}
    assert peers['192.0.2.3'].enabled.value is False
    assert peers['192.0.2.3'].applicability == 'NOT_APPLICABLE'

    # The IPv4 local exception cannot deactivate this neighbor in IPv6.
    ipv6 = '\n address-family ipv6\n  neighbor TRANSIT activate\n exit-address-family'
    result = evaluate(config + ipv6)
    assert finding(result, BGP).status.value == 'FAIL'
    assert {p.subject for p in family(result, 'ipv6').relations if p.enabled.value} == {'192.0.2.2', '192.0.2.3'}


def test_group_shutdown_and_empty_af_cannot_create_or_mask_a_positive():
    result = evaluate(GROUP + '\n neighbor TRANSIT shutdown' + IPV4)
    f = finding(result, BGP)
    assert (f.status.value, f.applicability) == ('NOT_APPLICABLE', 'NOT_APPLICABLE')
    # An AF configured for another purpose creates no new password obligation.
    empty_family = '\n address-family ipv6\n exit-address-family'
    positive = evaluate(GROUP + PASSWORD + IPV4 + empty_family)
    assert finding(positive, BGP).status.value == 'PASS'
    assert not family(positive, 'ipv6').relations
    unqualified = evaluate(GROUP + PASSWORD + IPV4, completeness='partial')
    assert finding(unqualified, BGP).status.value == 'NEEDS_REVIEW'


def test_missing_group_and_relevant_command_gap_block_a_positive():
    # Only the second member's reference is broken. Do not lose its obligation.
    missing_group = (GROUP + PASSWORD + IPV4).replace('192.0.2.3 peer-group TRANSIT', '192.0.2.3 peer-group ABSENT')
    result = evaluate(missing_group.replace(' exit-address-family', '  neighbor 192.0.2.3 activate\n exit-address-family'))
    assert finding(result, BGP).status.value == 'NEEDS_REVIEW'
    assert any(p.status == 'UNRESOLVED_REFERENCE' for p in family(result, 'ipv4').relations)
    gap = IPV4.replace(' exit-address-family', '  neighbor 192.0.2.3 inherit unsupported TRANSIT\n exit-address-family')
    assert finding(evaluate(GROUP + PASSWORD + gap), BGP).status.value == 'NEEDS_REVIEW'


def test_inactive_ipv4_default_does_not_resolve_a_missing_group():
    config = (GROUP + PASSWORD + IPV4).replace('192.0.2.3 peer-group TRANSIT', '192.0.2.3 peer-group ABSENT')
    result = evaluate(config)
    peers = {p.subject: p for p in family(result, 'ipv4').relations}
    assert peers['192.0.2.2'].applicability == 'APPLICABLE'
    assert peers['192.0.2.3'].applicability == 'APPLICABILITY_UNKNOWN'
    assert finding(result, BGP).status.value == 'NEEDS_REVIEW'


def test_ipv4_default_cannot_prove_participation_in_a_partial_config():
    config = ('router bgp 64512\n bgp default ipv4-unicast\n'
              ' neighbor 192.0.2.2 remote-as 64513\n no neighbor 192.0.2.2 password')
    assert finding(evaluate(config), BGP).status.value == 'FAIL'
    partial = finding(evaluate(config, completeness='partial'), BGP)
    assert (partial.status.value, partial.applicability) == ('NEEDS_REVIEW', 'APPLICABILITY_UNKNOWN')


def test_member_as_is_allowed_without_group_as_and_conflict_is_not_resolved():
    as_per_member = GROUP.replace(' neighbor TRANSIT remote-as 64513\n',
                                  ' neighbor 192.0.2.2 remote-as 64513\n neighbor 192.0.2.3 remote-as 64514\n')
    assert finding(evaluate(as_per_member + PASSWORD + IPV4), BGP).status.value == 'PASS'
    conflicting = GROUP + '\n neighbor 192.0.2.3 remote-as 64514'
    assert finding(evaluate(conflicting + PASSWORD + IPV4), BGP).status.value == 'NEEDS_REVIEW'


def test_global_and_vrf_neighbor_with_same_address_do_not_share_credentials():
    config = ('vrf definition MGMT\n address-family ipv4\n exit-address-family\n'
              + GROUP + PASSWORD + IPV4
              + '\n address-family ipv4 vrf MGMT\n  neighbor 192.0.2.2 remote-as 64520\n'
                '  neighbor 192.0.2.2 activate\n exit-address-family')
    result = evaluate(config)
    assert finding(result, BGP).status.value == 'FAIL'
    peer, = family(result, 'ipv4', 'MGMT').relations
    assert peer.authentication.secret.value is False


def test_local_password_removal_with_an_inherited_group_stays_indeterminate():
    config = GROUP + PASSWORD + '\n no neighbor 192.0.2.2 password' + IPV4
    assert finding(evaluate(config), BGP).status.value == 'NEEDS_REVIEW'


def test_group_password_removal_preserves_fallback_uncertainty():
    af = IPV4.replace('  neighbor TRANSIT activate', '  no neighbor TRANSIT password\n  neighbor TRANSIT activate')
    ambiguous = evaluate(GROUP + PASSWORD + af, 'iosxe')
    assert finding(ambiguous, BGP).status.value == 'NEEDS_REVIEW'
    assert all(p.authentication.secret.status == 'PLATFORM_DEPENDENT' for p in family(ambiguous, 'ipv4').relations)
    removal = GROUP + '\n no neighbor TRANSIT password' + IPV4
    explicit = evaluate(removal)
    assert finding(explicit, BGP).status.value == 'FAIL'
    assert all(p.authentication.secret.origin == 'removed' for p in family(explicit, 'ipv4').relations)
    assert finding(evaluate(removal, completeness='partial'), BGP).status.value == 'NEEDS_REVIEW'


@pytest.mark.parametrize('platform', ['ios', 'iosxe'])
def test_ospf_cis_key_presence_and_area_activation_are_independent(platform):
    interface = 'interface Ethernet0\n ip address 192.0.2.1 255.255.255.0\n ip ospf 12 area 0'
    key = '\n ip ospf message-digest-key 3 md5 SYNTHETIC_OSPF_SECRET'
    process = '\nrouter ospf 12'
    area = '\n area 0 authentication message-digest'
    result = evaluate(interface + key + process, platform)
    assert finding(result, '3.3.2.1').status.value == 'FAIL'
    assert finding(result, '3.3.2.2').status.value == 'PASS'
    result = evaluate(interface + process + area, platform)
    assert finding(result, '3.3.2.1').status.value == 'PASS'
    assert finding(result, '3.3.2.2').status.value == 'FAIL'
    assert finding(evaluate(interface + key + process, platform, 'partial'), '3.3.2.2').status.value == 'NEEDS_REVIEW'


def test_lab_e_expected_routing_results_if_available():
    path = original_fixture('LAB-E-TRANSIT-HUB.cfg')
    if not path.is_file():
        pytest.skip('Optional local LAB-E reproduction is unavailable')
    result = analyze_request({'configuration': path.read_text(encoding='utf-8-sig'),
                              'os_family': 'ios', 'input_completeness': 'complete'})
    validate_public_response(result)
    assert finding(result, '3.3.4.1').status.value == 'PASS'
    assert finding(result, '3.3.2.1').status.value == 'FAIL'
    assert finding(result, '3.3.2.2').status.value == 'PASS'
