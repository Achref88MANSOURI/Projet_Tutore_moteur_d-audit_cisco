"""Adversarial CIS cases across complete and partial IOS configurations."""
import pytest

from audit.cis import audit_cis_normalized
from web_analysis import analyze_request


def audit(config, platform='ios', completeness='complete'):
    return analyze_request({
        'configuration': 'hostname TEST\n' + config + '\nend\n',
        'os_family': platform,
        'input_completeness': completeness,
    }, official=False)


def verdict(result, control):
    return next(f.status.value for f in result.audit.findings if f.check_id == 'CIS-' + control)


@pytest.mark.parametrize('platform', ['ios', 'iosxe'])
def test_aaa_explicit_inherited_reset_and_missing_dependencies(platform):
    prefix = 'aaa new-model\naaa authentication login default local\n'
    explicit = prefix + 'line con 0\n login authentication default\nline vty 0 4\n login authentication default'
    result = audit(explicit, platform)
    assert verdict(result, '1.1.4') == verdict(result, '1.1.6') == 'PASS'
    partial = audit(explicit, platform, 'partial')
    assert verdict(partial, '1.1.4') == verdict(partial, '1.1.6') == 'NEEDS_REVIEW'
    inherited = audit(prefix + 'line con 0\nline vty 0 4', platform)
    assert verdict(inherited, '1.1.4') == verdict(inherited, '1.1.6') == 'NEEDS_REVIEW'
    reset = audit(explicit + '\n no login authentication', platform)
    assert verdict(reset, '1.1.6') == 'NEEDS_REVIEW'
    missing = audit('aaa new-model\nline vty 0 4\n login authentication NOT_DEFINED', platform)
    assert verdict(missing, '1.1.6') == 'NEEDS_REVIEW'
    bypass = audit(prefix + 'line vty 0 4\n login local', platform)
    assert verdict(bypass, '1.1.6') == 'FAIL'


@pytest.mark.parametrize('platform', ['ios', 'iosxe'])
def test_line_rewrites_are_qualified_per_effective_segment(platform):
    prefix = 'aaa new-model\naaa authentication login default local\n'
    later_unknown = prefix + 'line vty 0 4\n login local\n login authentication future extra'
    assert verdict(audit(later_unknown, platform), '1.1.6') == 'NEEDS_REVIEW'
    later_known = prefix + 'line vty 0 4\n login authentication future extra\n login authentication default'
    assert verdict(audit(later_known, platform), '1.1.6') == 'PASS'
    independent = prefix + 'line vty 0 4\n login local\nline vty 5 9\n login authentication future extra'
    assert verdict(audit(independent, platform), '1.1.6') == 'FAIL'
    overlapping = prefix + 'line vty 0 9\n login local\nline vty 5 9\n login authentication future extra'
    assert verdict(audit(overlapping, platform), '1.1.6') == 'FAIL'
    console = prefix + 'line con 0\n login local\n login authentication future extra'
    assert verdict(audit(console, platform), '1.1.4') == 'NEEDS_REVIEW'


@pytest.mark.parametrize('platform', ['ios', 'iosxe'])
def test_ssh_timeout_threshold_and_unresolved_rewrites(platform):
    expected = {0:'NEEDS_REVIEW', 1:'PASS', 60:'PASS', 61:'NEEDS_REVIEW', 120:'NEEDS_REVIEW'}
    for seconds, status in expected.items():
        assert verdict(audit(f'ip ssh time-out {seconds}', platform), '2.1.1.1.4') == status
    assert verdict(audit('ip ssh time-out 60\nip ssh time-out 121', platform), '2.1.1.1.4') == 'NEEDS_REVIEW'
    assert verdict(audit('ip ssh time-out 60\nip ssh time-out future', platform), '2.1.1.1.4') == 'NEEDS_REVIEW'
    assert verdict(audit('ip ssh time-out future\nip ssh time-out 60', platform), '2.1.1.1.4') == 'PASS'
    assert verdict(audit('ip ssh time-out 60\ndefault ip ssh time-out', platform), '2.1.1.1.4') == 'NEEDS_REVIEW'


@pytest.mark.parametrize('platform', ['ios', 'iosxe'])
def test_aux_transport_explicit_reset_and_unknown(platform):
    assert verdict(audit('line aux 0\n transport input none', platform), '1.2.11') == 'PASS'
    assert verdict(audit('line aux 0\n transport input telnet', platform), '1.2.11') == 'FAIL'
    for config in ('line aux 0\n no exec', 'line aux 0\n transport input none\n default transport input',
                   'line aux 0\n transport input telnet\n transport input future extra'):
        assert verdict(audit(config, platform), '1.2.11') == 'NEEDS_REVIEW'
    result = audit('line aux 0\n transport input future extra\n transport input none', platform)
    assert verdict(result, '1.2.11') == 'PASS'


@pytest.mark.parametrize(('control','prior','rewrite'), [
    ('1.1.1', 'aaa new-model', 'no aaa new-model future'),
    ('1.4.2', 'service password-encryption', 'no service password-encryption future'),
    ('2.1.1.2', 'ip ssh version 2', 'ip ssh version future'),
    ('2.1.2', 'no cdp run', 'cdp run future'),
    ('2.2.1', 'logging on', 'no logging on future'),
    ('2.3.1.1', 'ntp authenticate', 'no ntp authenticate future'),
])
def test_unresolved_global_rewrite_and_later_explicit_setter(control, prior, rewrite):
    assert verdict(audit(prior + '\n' + rewrite), control) == 'NEEDS_REVIEW'
    assert verdict(audit(rewrite + '\n' + prior), control) == 'PASS'


def test_ios_release_is_rejected_for_xe_syslog():
    from audit.catalog.xe17_loader import BenchmarkMismatch
    with pytest.raises(BenchmarkMismatch, match='17'):
        audit('version 15.4(3)M8', 'iosxe')


def test_ios_specific_syslog_default_requires_a_qualified_release_and_inventory():
    assert verdict(audit('version 15.4', 'ios'), '2.2.3') == 'NEEDS_REVIEW'
    assert verdict(audit('version 15.4(3)M8', 'ios'), '2.2.3') == 'FAIL'
    assert verdict(audit('version 15.4(3)T1', 'ios'), '2.2.3') == 'FAIL'
    assert verdict(audit('version 17.9', 'iosxe'), '2.2.3') == 'NEEDS_REVIEW'
    assert verdict(audit('version 15.4(3)M8', 'ios', 'partial'), '2.2.3') == 'NEEDS_REVIEW'


def test_imported_contract_cannot_prove_absent_bgp_password_or_protocol():
    running = audit('''router bgp 64496
 neighbor 192.0.2.5 remote-as 64497
 address-family ipv4
  neighbor 192.0.2.5 activate''')
    assert verdict(running, '3.3.4.1') == 'FAIL'
    imported = audit_cis_normalized(
        running.normalized, profile_level=2, include_lower=True,
        platform_family='ios', input_completeness='complete')
    result = next(f for f in imported.findings if f.check_id == 'CIS-3.3.4.1')
    assert result.status.value == 'NEEDS_REVIEW'
    missing_ospf = next(f for f in imported.findings if f.check_id == 'CIS-3.3.2.1')
    assert missing_ospf.status.value == 'NEEDS_REVIEW'


def test_routing_positive_requires_complete_qualified_inventory():
    config = '''router bgp 64496
 neighbor 192.0.2.5 remote-as 64497
 neighbor 192.0.2.5 password 0 synthetic-test-only
 address-family ipv4
  neighbor 192.0.2.5 activate'''
    complete = audit(config)
    assert verdict(complete, '3.3.4.1') == 'PASS'
    assert verdict(audit(config, completeness='partial'), '3.3.4.1') == 'NEEDS_REVIEW'
    imported = audit_cis_normalized(
        complete.normalized, profile_level=2, include_lower=True,
        platform_family='ios', input_completeness='complete')
    assert next(f.status.value for f in imported.findings if f.check_id == 'CIS-3.3.4.1') == 'NEEDS_REVIEW'
    assert 'synthetic-test-only' not in complete.model_dump_json()
