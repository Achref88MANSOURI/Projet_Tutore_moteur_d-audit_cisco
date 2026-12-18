"""Phase 5 parser, correlation and HTTP witnesses."""
import json
import threading
from urllib.request import Request, urlopen

import pytest

from cis_operation import analyze
from schemas.operational_evidence_v1 import Capture
from show_parsers.inputs import RawCapture
from show_parsers.preflight import normalize_captures
from web_analysis import AnalysisResponse, validate_public_response


XE_SYNTHETIC = 'version 17.9\nhostname R1\n'
CFG = 'version 15.4\nhostname R1\n'
CDP = 'Global CDP information:\n Sending CDP packets every 60 seconds\n Sending a holdtime value of 180 seconds'
CDP_OFF = '% CDP is not enabled'
LOG = ('Syslog logging: enabled (2 messages dropped,\n 0 overruns, xml disabled, filtering disabled)\n'
       ' Console logging: level critical, 0 messages logged, xml disabled,\n filtering disabled\n'
       ' Trap logging: level informational, 0 message lines logged\n Logging to 192.0.2.1')
SUMMARY = 'Tty Typ Tx/Rx A Modem Roty AccO AccI Uses\n'
TAIL = ' - - - - - 0'
TIMEOUT = 'Timeouts: Idle Session   Idle EXEC   Modem Answer\n          never  00:10:00  none'
IOS_2911 = ('Cisco IOS Software, C2900 Software, Version 15.6(3)M8, RELEASE SOFTWARE\n'
            'cisco CISCO2911/K9 processor')
TRAP_RESET = 'logging trap warnings\nno logging trap'


def show(command, body, complete='complete'):
    return dict(command=command, output=f'R1#{command}\n{body}\nR1#', declared_completeness=complete)


def inventory(*types):
    return show('show line', SUMMARY + '\n'.join(f'{n} {kind}{TAIL}' for n, kind in enumerate(('CTY', *types, 'VTY'))))


def detail(number, *properties, actual=None, kind=None):
    prefix = SUMMARY + f'{number} {kind}{TAIL}\n' if kind else ''
    output = f'{prefix}Line {actual if actual is not None else number}, Location: "", Type: ""\n'
    return show(f'show line {number}', output + '\n'.join(properties))


def run(commands='', *observations, mode='enriched', completeness='complete', config=CFG, family='ios'):
    return analyze(config + commands + '\nend\n', audit_mode=mode, show_outputs=observations,
                   input_completeness=completeness, os_family=family, official=False)


def obs(command, output):
    capture = normalize_captures((RawCapture(**show(command, output)),), 'R1')[0]
    assert Capture.model_validate_json(capture.model_dump_json()) == capture
    return capture


def finding(result, control):
    return next(f for f in result.audit.findings if f.check_id == f'CIS-{control}')


def needs(result, command):
    return [n for n in result.operational_evidence.needs if n.target and
            ' '.join((n.target.command, *n.target.arguments)) == command]


@pytest.mark.parametrize('output, value, diagnostic', [
    (CDP, True, None), (CDP + '\nSending CDPv2 advertisements is not enabled', True, None),
    (CDP_OFF, False, None), ('', None, 'EMPTY_OUTPUT'),
    (CDP + '\n--More--', None, 'PAGINATED'), (CDP + '\n' + CDP_OFF, None, 'CONFLICTING_FIELDS'),
    ('Global CDP information:', None, None),
])
def test_cdp_parser(output, value, diagnostic):
    capture = obs('show cdp', output)
    assert capture.result.value('cdp_enabled') is value
    if diagnostic:
        assert diagnostic in capture.diagnostics
    assert obs('show logging', CDP_OFF).diagnostics == ('CLI_ERROR',)


def test_logging_parser_keeps_only_settings_and_preserves_transport_checks():
    buffer = '\nLog Buffer (4096 bytes):\n%SYS-5-EXAMPLE: private-event\nSyslog logging: disabled\nTrap logging: level debugging'
    capture = obs('show logging', LOG + buffer)
    assert [capture.result.value(f) for f in ('logging_enabled', 'console_severity', 'trap_severity')] == [True, 2, 6]
    assert 'private-event' not in capture.model_dump_json()
    assert '192.0.2.1' not in capture.model_dump_json()
    for suffix, diagnostic in [('\n--More--', 'PAGINATED'), ('\n[truncated]', 'TRUNCATED'),
                               ('\nR2#', 'DEVICE_MISMATCH'), ('\nR1#show version', 'MULTIPLE_COMMANDS'),
                               ('\n% Invalid input detected at marker', 'CLI_ERROR')]:
        rejected = obs('show logging', LOG + buffer + suffix)
        assert diagnostic in rejected.diagnostics and not rejected.result.fields
    duplicate = obs('show logging', LOG + '\nTrap logging: level debugging')
    assert duplicate.diagnostics == ('CONFLICTING_FIELDS',) and not duplicate.result.fields
    repeated = obs('show logging', LOG + '\nTrap logging: level informational, 0 message lines logged')
    assert repeated.diagnostics == ('DUPLICATE',) and not repeated.result.fields
    invalid = obs('show logging', 'Syslog logging: enabled\nConsole logging: level 8\nTrap logging: level 0')
    assert invalid.result.value('console_severity') is None
    assert invalid.result.value('trap_severity') == 0
    assert invalid.qualified_completeness == 'partial'


@pytest.mark.parametrize('global_status, console, trap, expected', [
    ('enabled', 'level critical', 'level informational', ('PASS', 'PASS', 'PASS')),
    ('enabled', 'level debugging', 'level debugging', ('PASS', 'FAIL', 'PASS')),
    ('enabled', 'disabled', 'level warnings', ('PASS', 'FAIL', 'FAIL')),
    ('disabled', 'disabled', 'disabled', ('FAIL', 'NEEDS_REVIEW', 'NEEDS_REVIEW')),
    ('enabled', 'level emergencies', 'disabled', ('PASS', 'FAIL', 'NEEDS_REVIEW')),
    ('enabled', 'level alerts', 'level 6', ('PASS', 'FAIL', 'PASS')),
])
def test_logging_verdicts(global_status, console, trap, expected):
    output = f'Syslog logging: {global_status}\nConsole logging: {console}\nTrap logging: {trap}'
    result = run('', show('show logging', output))
    assert tuple(finding(result, cid).status.value for cid in ('2.2.1', '2.2.3', '2.2.5')) == expected
    assert not needs(result, 'show logging')


def test_service_conflicts_and_merged_needs():
    initial = run('')
    assert [n.controls for n in needs(initial, 'show logging')] == [('2.2.1', '2.2.3', '2.2.5')]
    assert len(needs(initial, 'show line')) == 1 and '1.2.11' in needs(initial, 'show line')[0].controls
    conflicting = run('cdp run\nno logging on\nlogging console 7\nlogging trap 4',
                      show('show cdp', CDP_OFF), show('show logging', LOG))
    for control in ('2.1.2', '2.2.1', '2.2.3', '2.2.5'):
        item = finding(conflicting, control)
        assert item.status.value == 'NEEDS_REVIEW' and item.operational_sources and item.evidence
    assert not needs(conflicting, 'show logging') and not needs(conflicting, 'show cdp')
    incomplete = run('logging enable', show('show logging', 'Syslog logging: enabled'))
    assert finding(incomplete, '2.2.1').status.value == 'PASS'
    assert [n.controls for n in needs(incomplete, 'show logging')] == [('2.2.3', '2.2.5')]
    disabled = run('no logging on\nlogging console 2\nlogging trap 6', show('show logging',
                   'Syslog logging: disabled\nConsole logging: disabled\nTrap logging: disabled'))
    assert [finding(disabled, c).status.value for c in ('2.2.1', '2.2.3', '2.2.5')] == ['FAIL', 'PASS', 'PASS']
    restored = run('logging trap 6\nno logging trap', show('show logging',
                   'Syslog logging: enabled\nConsole logging: disabled\nTrap logging: disabled'))
    assert finding(restored, '2.2.5').status.value == 'NEEDS_REVIEW' and not needs(restored, 'show logging')


def test_qualified_trap_reset_preserves_normalized_absence_and_sources():
    banner = show('show version', IOS_2911)
    config = 'version 15.6\nhostname R1\n'
    result = run(TRAP_RESET, banner, config=config)
    item = finding(result, '2.2.5')
    assert item.status.value == 'PASS' and item.operational_sources == ('capture-1',)
    assert 'informational threshold (6)' in item.reason
    assert not any('2.2.5' in need.controls for need in needs(result, 'show logging'))
    assert result.normalized['system']['logging']['trap_severity'] is None
    coverage = {item.family: item.covered for item in result.configuration_evidence.facts.coverage}
    assert coverage['logging_trap_effective']

    exact = run(TRAP_RESET, mode='configuration_only', config='version 15.6(3)M8\nhostname R1\n')
    assert finding(exact, '2.2.5').status.value == 'PASS'
    assert exact.normalized['system']['logging']['trap_severity'] is None


@pytest.mark.parametrize('commands,config', [('', CFG), (TRAP_RESET, 'version 15.6\nhostname R1\n')])
def test_reject_ios_configuration_selected_as_xe(commands, config):
    from audit.catalog.xe17_loader import BenchmarkMismatch
    captures = [show('show version', IOS_2911)] if commands else []
    with pytest.raises(BenchmarkMismatch, match='17'):
        run(commands, *captures, config=config, family='iosxe')


def test_trap_reset_guards_and_conflicting_severity():
    banner = show('show version', IOS_2911)
    config = 'version 15.6\nhostname R1\n'
    for result in (run(TRAP_RESET, config=config),
                   run(TRAP_RESET, banner, config=config, completeness='partial'),
                   run(TRAP_RESET, banner, config=XE_SYNTHETIC, family='iosxe'),
                   run(TRAP_RESET + '\nlogging trap future', banner, config=config)):
        assert finding(result, '2.2.5').status.value == 'NEEDS_REVIEW'
    rewritten = run(TRAP_RESET + '\nlogging trap warnings', banner, config=config)
    assert finding(rewritten, '2.2.5').status.value == 'FAIL'
    conflicting = run(TRAP_RESET, banner, show('show logging', LOG.replace('informational', 'warnings')), config=config)
    item = finding(conflicting, '2.2.5')
    assert item.status.value == 'NEEDS_REVIEW' and item.operational_sources == ('capture-1', 'capture-2')
    assert not any('2.2.5' in need.controls for need in needs(conflicting, 'show logging'))
    disabled = show('show logging', 'Syslog logging: enabled\nTrap logging: disabled')
    assert finding(run('', banner, disabled, config=config), '2.2.5').status.value == 'NEEDS_REVIEW'
    assert finding(run(TRAP_RESET, banner, disabled, config=config), '2.2.5').status.value == 'PASS'


@pytest.mark.parametrize('model, expected', [('CISCO1921/K9', 'FAIL'), ('CISCO10008', 'PASS')])
def test_cdp_platform_default_and_explicit_override(model, expected):
    banner = show('show version', f'Cisco IOS Software, IOS Software, Version 15.4(3)M8, RELEASE SOFTWARE\ncisco {model} processor')
    initial = run('no cdp run\ndefault cdp run', banner)
    assert finding(initial, '2.1.2').status.value == expected
    assert finding(initial, '2.1.2').operational_sources == ('capture-1',)
    assert initial.normalized['system']['ip_services'].get('cdp_enabled') is None
    partial = run('', banner, completeness='partial')
    assert finding(partial, '2.1.2').status.value == 'NEEDS_REVIEW'


@pytest.mark.parametrize('transport, expected', [('none', 'PASS'), ('ssh', 'FAIL'), ('telnet ssh', 'FAIL'),
                                                 ('all', 'FAIL'), ('unknown', 'NEEDS_REVIEW'), ('', 'NEEDS_REVIEW')])
def test_aux_transport_without_timeout(transport, expected):
    result = run('', inventory('TTY', 'AUX'), detail(2, f'Allowed input transports are {transport}.',
                 'Allowed output transports are none.'))
    item = finding(result, '1.2.11')
    assert (item.status.value, item.applicability) == (expected, 'APPLICABLE')
    assert bool(needs(result, 'show line 2')) == (expected == 'NEEDS_REVIEW')
    if expected != 'NEEDS_REVIEW':
        assert item.operational_sources == ('capture-1', 'capture-2')


def test_aux_absence_identity_conflicts_and_independent_timeout():
    absent = run('', inventory())
    assert finding(absent, '1.2.11').status.value == 'NOT_APPLICABLE'
    summary = inventory('AUX')
    for capture, request in [(detail(1, 'Allowed input transports are none.', actual=2), True),
                             (detail(1, 'Allowed input transports are none.', kind='VTY'), False),
                             (detail(1, 'Allowed input transports are none.', 'Allowed input transports are all.'), False),
                             (detail(1, TIMEOUT), True)]:
        result = run('', summary, capture)
        assert finding(result, '1.2.11').status.value == 'NEEDS_REVIEW'
        assert bool(needs(result, 'show line 1')) is request
    result = run('line aux 0\n transport input ssh', summary, detail(1, 'Allowed input transports are none.'))
    assert finding(result, '1.2.11').status.value == 'NEEDS_REVIEW' and not needs(result, 'show line 1')
    result = run('', inventory('TTY'), detail(1, TIMEOUT, 'Allowed input transports are mystery.'))
    assert finding(result, '1.2.8').status.value == 'PASS'


def test_aux_uses_both_observations_before_deriving_absence():
    for number in (1, 2):
        result = run('', inventory(), detail(number, 'Allowed input transports are none.', kind='AUX'))
        item = finding(result, '1.2.11')
        assert (item.status.value, item.applicability) == ('NEEDS_REVIEW', 'APPLICABILITY_UNKNOWN')
        assert item.operational_sources == ('capture-1', 'capture-2')
        assert not any(n.target and n.target.command == 'show line' and '1.2.11' in n.controls
                       for n in result.operational_evidence.needs)


def test_aux_all_observation_conflicts_with_explicit_subset():
    result = run('line aux 0\n transport input ssh', inventory('AUX'),
                 detail(1, 'Allowed input transports are all.', kind='AUX'))
    item = finding(result, '1.2.11')
    assert item.status.value == 'NEEDS_REVIEW' and item.evidence
    assert item.operational_sources == ('capture-1', 'capture-2')
    expansion = run('line aux 0\n transport input all', inventory('AUX'),
                    detail(1, 'Allowed input transports are telnet ssh.', kind='AUX'))
    assert finding(expansion, '1.2.11').status.value == 'FAIL'


@pytest.mark.parametrize('commands, expected_bootp, expected_source', [
    ('', 'FAIL', 'FAIL'), ('no ip bootp server\nno ip source-route', 'PASS', 'PASS'),
    ('ip bootp server\nip source-route', 'FAIL', 'FAIL'),
    ('ip bootp server\nip dhcp bootp ignore\nservice dhcp', 'PASS', 'FAIL'),
    ('ip dhcp bootp ignore\nno ip dhcp bootp ignore\nno ip source-route', 'FAIL', 'PASS'),
    ('ip dhcp bootp ignore\nno service dhcp', 'NEEDS_REVIEW', 'FAIL'),
    ('ip dhcp bootp ignore\nip bootp server future', 'NEEDS_REVIEW', 'FAIL'),
    ('ip dhcp bootp ignore\ndefault ip dhcp bootp ignore', 'FAIL', 'FAIL'),
    ('no ip bootp server\ndefault ip bootp server\nno ip source-route\ndefault ip source-route', 'FAIL', 'FAIL'),
    ('no ip bootp server\nip bootp server future\nno ip source-route\nip source-route future', 'NEEDS_REVIEW', 'NEEDS_REVIEW'),
    ('ip bootp server future\nno ip bootp server\nip source-route future\nno ip source-route', 'PASS', 'PASS'),
])
def test_documented_defaults_and_last_effective_rewrite(commands, expected_bootp, expected_source):
    result = run(commands, mode='configuration_only')
    assert tuple(finding(result, c).status.value for c in ('2.1.3', '3.1.1')) == (expected_bootp, expected_source)


def test_unqualified_defaults_and_partial_negative_witness():
    for result in (run('', completeness='partial'), run('', config='hostname R1\n'), run('', config=XE_SYNTHETIC, family='iosxe')):
        assert tuple(finding(result, c).status.value for c in ('2.1.3', '3.1.1')) == ('NEEDS_REVIEW', 'NEEDS_REVIEW')
    result = run('no ip bootp server\nno ip source-route', completeness='partial')
    assert tuple(finding(result, c).status.value for c in ('2.1.3', '3.1.1')) == ('PASS', 'PASS')


def test_http_provenance_export_and_scope():
    from webapp import Handler, LocalServer, get_catalog_metadata

    assert {'show cdp', 'show logging'} <= set(get_catalog_metadata()['operational_input']['supported_commands'])
    with LocalServer(('127.0.0.1', 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for mode, count in [('configuration_only', 88), ('enriched', 90)]:
                payload = dict(configuration=CFG + 'end\n', audit_mode=mode, input_completeness='complete')
                if mode == 'enriched':
                    payload['show_outputs'] = [show('show cdp', CDP_OFF), inventory('AUX'),
                                               detail(1, 'Allowed input transports are none.'),
                                               show('show logging', LOG + '\nLog Buffer (4096 bytes):\n%SYS-5-TEST: private-event')]
                request = Request(f'http://127.0.0.1:{server.server_port}/api/analyze', data=json.dumps(payload).encode(),
                                  headers={'Content-Type': 'application/json'})
                with urlopen(request, timeout=60) as response:
                    assert response.status == 200
                    body = json.loads(response.read())
                assert 'private-event' not in json.dumps(body)
                export = body.pop('audit_export')
                body.pop('duration_ms')
                dto = AnalysisResponse.model_validate_json(json.dumps(body))
                validate_public_response(dto, audit_mode=mode)
                assert len(export['findings']) == len(dto.audit.findings) == count
                assert dto.audit.execution_counts['EXECUTED'] == count - 3
                if mode == 'enriched':
                    for cid, sources in [('2.1.2', ('capture-1',)), ('1.2.11', ('capture-2', 'capture-3')),
                                         ('2.2.5', ('capture-4',))]:
                        item = finding(dto, cid)
                        assert item.status.value == 'PASS' and item.operational_sources == sources
        finally:
            server.shutdown()
            thread.join(timeout=5)
