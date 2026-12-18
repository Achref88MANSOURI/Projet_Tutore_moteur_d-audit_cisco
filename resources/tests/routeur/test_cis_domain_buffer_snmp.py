"""Configuration-only CIS proof boundaries for domain, buffer and SNMP."""
import pytest

from audit.cis import audit_cis_normalized
from web_analysis import analyze_request, validate_public_response


def run(config, platform='ios', completeness='complete'):
    return analyze_request({'configuration': 'hostname TEST\n' + config + '\nend\n',
        'os_family': platform, 'input_completeness': completeness}, official=False)


def finding(result, control):
    return next(item for item in result.audit.findings if item.check_id == 'CIS-' + control)


@pytest.mark.parametrize('platform', ['ios', 'iosxe'])
@pytest.mark.parametrize(('config', 'expected'), [
    ('', 'FAIL'),
    ('ip domain list search.example', 'FAIL'),
    ('ip domain-list search.example', 'FAIL'),
    ('ip domain lookup', 'FAIL'),
    ('ip domain-name example.test', 'PASS'),
    ('ip domain name example.test', 'PASS'),
    ('no ip domain-name', 'FAIL'),
    ('ip domain-name example.test\nno ip domain name', 'FAIL'),
    ('ip domain-name example.test\ndefault ip domain-name', 'FAIL'),
    ('ip domain-name example.test\nip domain name invalid extra', 'NEEDS_REVIEW'),
    ('ip domain-name invalid extra\nip domain name valid.example', 'PASS'),
    ('no ip domain-name\nip domain-name invalid extra', 'NEEDS_REVIEW'),
])
def test_domain_name_and_command_order(platform, config, expected):
    result = run(config, platform)
    assert finding(result, '2.1.1.1.2').status.value == expected


@pytest.mark.parametrize('platform', ['ios', 'iosxe'])
def test_domain_partial_and_imported_contract_do_not_prove_absence(platform):
    assert finding(run('ip domain list search.example', platform, 'partial'), '2.1.1.1.2').status.value == 'NEEDS_REVIEW'
    assert finding(run('default ip domain name', platform, 'partial'), '2.1.1.1.2').status.value == 'NEEDS_REVIEW'
    assert finding(run('no ip domain-name', platform, 'partial'), '2.1.1.1.2').status.value == 'FAIL'
    result = run('ip domain list search.example', platform)
    imported = audit_cis_normalized(result.normalized, profile_level=2, input_completeness='complete', platform_family=platform)
    assert next(f.status.value for f in imported.findings if f.check_id == 'CIS-2.1.1.1.2') == 'NEEDS_REVIEW'


@pytest.mark.parametrize('platform', ['ios', 'iosxe'])
@pytest.mark.parametrize(('config', 'expected'), [
    ('', 'FAIL'),
    ('logging buffered 8192', 'PASS'),
    ('logging buffered 8192 warnings', 'PASS'),
    ('no logging buffered', 'FAIL'),
    ('logging buffered 8192\nno logging buffered', 'FAIL'),
    ('no logging buffered\nlogging buffered 8192', 'PASS'),
    ('logging buffered 8192\ndefault logging buffered', 'NEEDS_REVIEW'),
    ('logging buffered warnings', 'PASS'),
    ('logging buffered', 'PASS'),
    ('logging buffered 8192\nlogging buffered future', 'NEEDS_REVIEW'),
    ('logging buffered 8192\nno logging buffered future', 'NEEDS_REVIEW'),
    ('logging buffered future\nlogging buffered 8192', 'PASS'),
    ('logging buffered 8192\nlogging buffered future\nlogging buffered warnings', 'NEEDS_REVIEW'),
])
def test_buffer_states_and_command_order(platform, config, expected):
    result = run(config, platform)
    assert finding(result, '2.2.2').status.value == expected


@pytest.mark.parametrize('platform', ['ios', 'iosxe'])
def test_buffer_partial_and_exact_disabled_source(platform):
    assert finding(run('', platform, 'partial'), '2.2.2').status.value == 'NEEDS_REVIEW'
    result = run('no logging buffered', platform, 'partial')
    validate_public_response(result)
    assert finding(result, '2.2.2').status.value == 'FAIL'
    assert result.normalized['system']['logging']['buffered_setting'] == 'removed'
    trace = next(item for item in result.provenance.findings if item.check_id == 'CIS-2.2.2')
    evidence = next(item for item in trace.evidence if item.json_pointer == '/system/logging/buffered_setting')
    assert evidence.quality.value == 'EXACT'
    assert result.provenance.source_lines[evidence.commands[0].source_line - 1].text.strip() == 'no logging buffered'


def test_contradictory_imported_states_do_not_create_a_verdict():
    result = run('ip domain-name example.test\nlogging buffered 8192')
    result.normalized['system']['identity']['domain_name_setting'] = 'removed'
    result.normalized['system']['logging']['buffered_setting'] = 'removed'
    imported = audit_cis_normalized(result.normalized, profile_level=2,
                                    input_completeness='complete', platform_family='ios')
    statuses = {item.check_id: item.status.value for item in imported.findings}
    assert statuses['CIS-2.1.1.1.2'] == 'NEEDS_REVIEW'
    assert statuses['CIS-2.2.2'] == 'NEEDS_REVIEW'


NAT_ACL = '''access-list 11 permit 10.0.0.0 0.0.0.255
ip nat inside source list 11 interface Ethernet0 overload'''
OTHER_ACL = 'access-list 12 permit 10.1.0.0 0.0.0.255'


@pytest.mark.parametrize('platform', ['ios', 'iosxe'])
def test_snmp_acl_intent_and_association_are_distinct(platform):
    community = 'snmp-server community synthetic-community RO\n'
    assert finding(run(community + NAT_ACL, platform), '1.5.6').status.value == 'NEEDS_REVIEW'
    assert finding(run(community + NAT_ACL, platform, 'partial'), '1.5.6').status.value == 'NEEDS_REVIEW'
    assert finding(run(community + OTHER_ACL, platform), '1.5.6').status.value == 'NEEDS_REVIEW'
    assert finding(run(community, platform), '1.5.6').status.value == 'FAIL'
    linked = run('snmp-server community synthetic-community RO 12\n' + OTHER_ACL, platform)
    assert finding(linked, '1.5.6').status.value == 'PASS'
    group = run('snmp-server group MON v3 priv access 12\n' + OTHER_ACL, platform)
    assert finding(group, '1.5.6').status.value == 'PASS'
    missing = run('snmp-server group MON v3 priv access 13\n' + OTHER_ACL, platform)
    assert finding(missing, '1.5.6').status.value == 'NEEDS_REVIEW'
    uncertain = run('snmp-server group MON v3 priv access 12 future-option 1\n' + OTHER_ACL, platform)
    assert finding(uncertain, '1.5.6').status.value == 'NEEDS_REVIEW'
    # One identified definition satisfies 1.5.6; 1.5.5 assesses each community.
    mixed = run('snmp-server community test-one RO 12\nsnmp-server community test-two RO\n' + OTHER_ACL, platform)
    assert finding(mixed, '1.5.6').status.value == 'PASS'
    assert finding(mixed, '1.5.5').status.value == 'FAIL'


@pytest.mark.parametrize('platform', ['ios', 'iosxe'])
def test_snmp_host_and_traps_share_applicability(platform):
    for config, completeness, expected in [
        ('', 'complete', 'APPLICABILITY_UNKNOWN'),
        ('no snmp-server', 'partial', 'APPLICABILITY_UNKNOWN'),
        ('no snmp-server', 'complete', 'NOT_APPLICABLE'),
        ('no snmp-server\nsnmp-server future-unsupported', 'complete', 'APPLICABILITY_UNKNOWN'),
        ('snmp-server group MON v3 priv', 'complete', 'APPLICABLE'),
    ]:
        result = run(config, platform, completeness)
        assert finding(result, '1.5.7').applicability == expected
        assert finding(result, '1.5.8').applicability == expected
    result = run('snmp-server group MON v3 priv', platform)
    assert finding(result, '1.5.7').status.value == 'NEEDS_REVIEW'
    assert finding(result, '1.5.8').status.value == 'FAIL'
    host = 'snmp-server host 192.0.2.3 version 2c synthetic'
    assert finding(run(host, platform), '1.5.7').status.value == 'PASS'
    assert finding(run(host + '\nno snmp-server host 192.0.2.3 future-unknown', platform), '1.5.7').status.value == 'NEEDS_REVIEW'
