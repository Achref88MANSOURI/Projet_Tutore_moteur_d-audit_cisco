"""Exercise the complete normalization and evidence pipeline."""
import pytest

from parser.routing_secrets import redact_routing_secrets
from web_analysis import analyze_request, validate_public_response


def analyze(commands, platform='ios', completeness='complete'):
    result = analyze_request({'configuration': 'hostname LAB\n' + commands + '\nend\n',
                              'os_family': platform, 'input_completeness': completeness}, official=False)
    validate_public_response(result)
    return result


def check(result, control):
    return next(f for f in result.audit.findings if f.check_id == 'CIS-' + control)


def origins(result, control):
    return next(f.evidence for f in result.provenance.findings if f.check_id == 'CIS-' + control)


@pytest.mark.parametrize('platform', ['ios', 'iosxe'])
def test_ntp_format_and_secret_are_distinct_and_provenance_is_masked(platform):
    config = ('ntp authentication-key 42 md5 SYNTHETIC_SUFFIX_SECRET 7\n'
              'ntp authentication-key 43 md5 SYNTHETIC_CLEAR_SECRET 0\n'
              'ntp authentication-key 44 md5 7 SYNTHETIC_PREFIX_SECRET\n'
              'ntp authentication-key 45 md5 SYNTHETIC_BARE_SECRET')
    safe = redact_routing_secrets(config)
    assert redact_routing_secrets(safe) == safe
    result = analyze(config, platform)
    keys = result.normalized['system']['ntp']['authentication_keys']
    assert [(key['identifier'], key['algorithm'], key['credential_format'], key['secret_configured'])
            for key in keys] == [(42, 'md5', '7', True), (43, 'md5', '0', True), (44, 'md5', '7', True),
                                 (45, 'md5', None, True)]
    proof = next(item for item in origins(result, '2.3.1.2') if item.json_pointer.endswith('/0/credential_format'))
    assert proof.quality.value == 'PARTIAL'
    assert [(c.source_line, c.redacted) for c in proof.commands] == [(2, True)]
    assert result.provenance.source_lines[1].masked
    assert 'SYNTHETIC_' not in safe + result.model_dump_json()


@pytest.mark.parametrize('operand', ['md5', 'md5 SYNTHETIC_UNKNOWN_FORMAT 8', 'sha1 SYNTHETIC_OTHER_ALGORITHM'])
def test_invalid_ntp_key_cannot_confirm_a_previous_key(operand):
    result = analyze('ntp authentication-key 42 md5 VALID_SECRET 7\n'
                     'ntp trusted-key 42\nntp server 192.0.2.8 key 42\n'
                     'ntp authentication-key 42 ' + operand)
    assert check(result, '2.3.1.2').status.value == 'NEEDS_REVIEW'
    assert next(d.status for d in result.diagnostics if d.diagnostic_id == 'NTP-REL-01') == 'NEEDS_REVIEW'
    assert 'SYNTHETIC_' not in result.model_dump_json()


def test_ntp_key_replacement_and_reindex_keep_the_responsible_line():
    result = analyze('ntp authentication-key 4 md5 TEMPORARY_SECRET 7\n'
                     'ntp authentication-key 2 md5 ORIGINAL_SECRET 7\n'
                     'no ntp authentication-key 4\n'
                     'ntp authentication-key 2 md5 REPLACEMENT_SECRET')
    key, = result.normalized['system']['ntp']['authentication_keys']
    assert (key['identifier'], key['credential_format']) == (2, None)
    for item in origins(result, '2.3.1.2'):
        assert [command.source_line for command in item.commands] == [5]


def test_ntp_key_outside_contract_reports_uncertainty_without_aborting():
    result = analyze('ntp authentication-key 65536 md5 SYNTHETIC_OUTSIDE_CONTRACT 7')
    assert check(result, '2.3.1.2').status.value == 'NEEDS_REVIEW'
    assert 'SYNTHETIC_OUTSIDE_CONTRACT' not in result.model_dump_json()


def test_collective_vty_proof_covers_both_segments_and_reports_violations():
    config = 'line vty 0 4\n exec-timeout 5\nline vty 5 15\n exec-timeout 7'
    result = analyze(config)
    for control in ('1.2.9', '1.2.10'):
        assert check(result, control).status.value == 'PASS'
        assert [[c.source_line for c in origin.commands] for origin in origins(result, control)] == [[3], [5]]
    negative = analyze(config.replace('timeout 5', 'timeout 0').replace('timeout 7', 'timeout 15'))
    assert check(negative, '1.2.9').status.value == 'FAIL'
    assert len(check(negative, '1.2.9').evidence) == 2
    assert check(analyze(config, completeness='partial'), '1.2.9').status.value == 'NEEDS_REVIEW'


def test_aaa_declaration_links_and_default_without_an_invented_source():
    result = analyze('aaa new-model\naaa authentication login default local\n'
                     'line vty 0 4\n login authentication default\nline vty 5 15\n exec-timeout 5')
    link = next(item for item in origins(result, '1.1.6') if item.json_pointer.endswith('/method_list'))
    assert [c.source_line for c in link.commands] == [5]
    assert any(c.source_line == 3 for edge in link.related for c in edge.commands)
    timeout = check(result, '1.2.9')
    assert 'documented default' in timeout.reason
    assert any(not origin.commands and origin.quality.value == 'UNAVAILABLE'
               for origin in origins(result, '1.2.9'))


def test_shared_acl_is_attributed_to_each_consumer():
    cfg = ('access-list 18 permit host 192.0.2.2\n'
           'ip nat inside source list 18 interface Ethernet0 overload\n'
           'interface Ethernet0\n ip access-group 18 in\n'
           'line vty 0 4\n access-class 18 in\n'
           'snmp-server community SYNTHETIC_SNMP RO')
    result = analyze(cfg)
    report = check(result, '1.5.6')
    assert report.status.value == 'NEEDS_REVIEW'
    assert all(use in report.reason for use in ('NAT', 'VTY', 'interface'))
    assert 'no observed reference' not in report.reason
    assert {e.json_pointer for e in report.evidence} >= {
        '/system/management/lines/0/access_classes/0/name', '/nat/rules/0/acl_reference'}
    shared = analyze(cfg.replace('SYNTHETIC_SNMP RO', 'SYNTHETIC_SNMP RO 18'))
    assert check(shared, '1.5.6').status.value == 'PASS'
    assert 'SYNTHETIC_SNMP' not in shared.model_dump_json()


@pytest.mark.parametrize('definition', ['', '\nip access-list standard EMPTY'])
def test_snmp_reference_cannot_replace_an_absent_or_empty_definition(definition):
    config = 'snmp-server community SYNTHETIC_SNMP RO EMPTY' + definition
    assert check(analyze(config), '1.5.6').status.value == 'FAIL'
    assert check(analyze(config, completeness='partial'), '1.5.6').status.value == 'NEEDS_REVIEW'


def test_only_negative_trap_setting_does_not_establish_snmp_usage():
    result = analyze('no snmp-server enable traps')
    for control in ('1.5.7', '1.5.8'):
        f = check(result, control)
        assert (f.status.value, f.applicability) == ('NEEDS_REVIEW', 'APPLICABILITY_UNKNOWN')


def test_known_out_of_scope_commands_are_distinct_from_unknown_suffixes():
    result = analyze('interface Ethernet0\n ip unreachables\n load-interval 300\n'
                     ' carrier-delay 2\n carrier-delay 2 future\nrouter bgp 64512\n bgp fast-external-fallover')
    issues = result.normalized['routing']['integrity_issues']
    assert sum(i.get('classification') == 'OUTSIDE_NORMALIZED_SCOPE' for i in issues) == 4
    assert next(i for i in issues if i['source_line'] == 6).get('classification') is None
