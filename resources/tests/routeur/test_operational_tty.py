"""Phase 2. Synthetic captures exercise the public transaction and actual registry."""
import pytest

from show_parsers.inputs import RawCapture
from show_parsers.preflight import normalize_captures
from web_analysis import analyze_request, validate_public_response


HEADER = 'Tty Typ Tx/Rx A Modem Roty AccO AccI Uses'
TAIL = '- - - - - 0'
CFG = 'version 15.4\nhostname R1\naaa new-model\naaa authentication login M local\n'
IOS = ('Cisco IOS Software, C1900 Software (C1900-UNIVERSALK9-M), Version 15.4(3)M8, RELEASE SOFTWARE (fc2)\n'
       'R1 uptime is 1 day\nSystem image file is "flash:c1900.bin"\ncisco CISCO1921/K9 (revision 1.0) processor with memory\n'
       'Processor board ID private-marker')


def raw(command, body, completeness='complete'):
    return dict(command=command, output=f'R1#{command}\n{body}\nR1#', declared_completeness=completeness)


def inventory(*types, complete='complete'):
    rows = [f'{i} {kind} {TAIL}' for i, kind in enumerate(('CTY', *types, 'VTY'))]
    return raw('show line', '\n'.join([HEADER, *rows]), complete)


def detail(number, timeout, block=None):
    return raw(f'show line {number}', f'Line {block or number}, Location: "", Type: ""\n'
               f'Timeouts: Idle Session   Idle EXEC   Modem Answer\n          never  {timeout}  none')


def capture(request):
    return normalize_captures((RawCapture(**request),), 'R1')[0]


def run(configuration, *captures):
    result = analyze_request(dict(configuration=configuration + '\nend\n', audit_mode='enriched',
                                  input_completeness='complete', show_outputs=list(captures)), official=False)
    validate_public_response(result)
    return result


def finding(result, cid):
    return next(f for f in result.audit.findings if f.check_id == 'CIS-' + cid)


def test_platform_banners():
    obs = capture(raw('show version', IOS))
    assert [obs.result.value(k) for k in ('os_family', 'version', 'model', 'image', 'hostname')] == [
        'ios', '15.4(3)M8', 'CISCO1921/K9', 'flash:c1900.bin', 'R1']
    assert 'private-marker' not in obs.model_dump_json()
    dual = 'Cisco IOS XE Software, Version 16.06.05\nCisco IOS Software, CSR1000V Software, Version 15.5(3)S5, RELEASE SOFTWARE'
    obs = capture(raw('show version', dual))
    assert (obs.result.value('os_family'), obs.result.value('version'), obs.result.value('iosd_version')) == (
        'iosxe', '16.06.05', '15.5(3)S5')
    old = capture(raw('show version', 'Cisco IOS Software, IOS-XE Software, Catalyst Software, Version 03.06.05E RELEASE SOFTWARE'))
    assert old.result.value('os_family') == 'iosxe' and old.result.value('version') == '03.06.05E'


def test_two_number_table_and_unknown_types():
    header = HEADER.replace('Tty Typ', 'Tty Line Typ')
    body = f'{header}\n*0 0 CTY {TAIL}\n0/0/0 1 TTY 9600/9600 {TAIL}\n{header}\n5 5 VTY {TAIL}\nLine(s) not in async mode -or- with no hardware support:\n2-4'
    c = capture(raw('show line', body))
    assert c.qualified_completeness == 'complete'
    tty = c.result.value('tty_inventory')[1]
    assert (tty.displayed_id, tty.absolute_id, tty.relative_id) == ('0/0/0', 1, None)
    c = capture(raw('show line', body.replace(' TTY ', ' OTHER ')))
    assert c.qualified_completeness == 'partial' and c.result.value('tty_inventory')[1].line_type == 'OTHER'


@pytest.mark.parametrize('value,seconds,state', [('00:10:00', 600, 'enabled'), ('00:10:01', 601, 'enabled'),
                                                ('never', 0, 'disabled'), ('00:00:00', 0, 'disabled')])
def test_detail_uses_exec_column(value, seconds, state):
    c = capture(detail(2, value))
    assert (c.result.value('idle_exec_seconds'), c.result.value('timeout_state')) == (seconds, state)
    assert capture(detail(2, value, block=3)).result.status == 'INVALID'


def test_blank_timeout_column_and_session_markers():
    body = ('Line 2, Location: "", Type: ""\n'
            'Timeouts: Idle EXEC   Idle Session   Modem Answer   Session   Dispatch\n'
            '          00:09:59    never          none                     not set')
    assert capture(raw('show line 2', body)).result.value('idle_exec_seconds') == 599
    table = f'{HEADER}\n*0 CTY {TAIL}\nA1 TTY {TAIL}\nI 2 VTY {TAIL}'
    assert capture(raw('show line', table)).qualified_completeness == 'complete'


def test_complete_transaction_and_configuration_only():
    import http.client
    import json
    import threading
    import webapp
    cfg = CFG + 'line 1 2\n login authentication M\nend\n'
    captures = [raw('show version', IOS), inventory('TTY', 'TTY'), detail(1, '00:05:00'), detail(2, '00:10:00')]
    with webapp.LocalServer(('127.0.0.1', 0), webapp.Handler) as server:
        thread = threading.Thread(target=server.handle_request)
        thread.start()
        conn = http.client.HTTPConnection(*server.server_address, timeout=60)
        try:
            conn.request('POST', '/api/analyze', json.dumps(dict(configuration=cfg, input_completeness='complete',
                         audit_mode='enriched', show_outputs=captures)), {'Content-Type': 'application/json'})
            response = conn.getresponse()
            assert response.status == 200
            wire = json.loads(response.read())
        finally:
            conn.close()
            thread.join(timeout=5)
    old = webapp.analyze(cfg, input_completeness='complete')
    actual = {f['check_id']: (f['status'], f['applicability']) for f in wire['audit']['findings']}
    before = {f['check_id']: (f['status'], f['applicability']) for f in old['audit']['findings']}
    assert set(actual) - set(before) == {'CIS-1.5.1', 'CIS-2.1.1.1.3'}
    assert {k for k in before if actual[k] != before[k]} == {
        'CIS-1.1.5', 'CIS-1.2.8', 'CIS-1.2.11', 'CIS-1.5.2', 'CIS-1.5.3', 'CIS-2.1.2'}
    assert actual['CIS-1.5.2'] == actual['CIS-1.5.3'] == ('NEEDS_REVIEW', 'APPLICABILITY_UNKNOWN')
    assert actual['CIS-1.2.11'] == ('NOT_APPLICABLE', 'NOT_APPLICABLE')
    assert actual['CIS-2.1.2'] == ('FAIL', 'APPLICABLE')
    assert actual['CIS-1.1.5'] == actual['CIS-1.2.8'] == ('PASS', 'APPLICABLE')
    assert wire['normalized'] == old['normalized'] and 'operational_evidence' not in old


def test_timeout_witness_and_conflict():
    cfg = CFG + 'line 1\n exec-timeout 5 0\n'
    result = run(cfg, inventory('TTY', 'TTY'), detail(1, '00:00:00'), detail(2, '00:10:01'))
    assert finding(result, '1.2.8').status.value == 'FAIL'
    result = run(cfg, inventory('TTY'), detail(1, 'never'))
    assert finding(result, '1.2.8').status.value == 'NEEDS_REVIEW'
    assert 'conflict' in finding(result, '1.2.8').reason.lower()


def test_absence_partial_inventory_and_specific_requests():
    result = run(CFG, inventory('AUX'))
    assert all(finding(result, c).applicability == 'NOT_APPLICABLE' for c in ('1.2.8', '1.1.5'))
    result = run(CFG, inventory('AUX', complete='partial'))
    assert finding(result, '1.2.8').status.value == 'NEEDS_REVIEW'
    result = run(CFG + 'line 1\n exec-timeout 6 0\n', inventory('TTY', 'TTY'))
    targets = [n.target.arguments for n in result.operational_evidence.needs if n.target and n.target.command == 'show line']
    assert targets == [('2',)]


def test_aaa_none_missing_list_and_unmapped_relative():
    result = run(CFG.replace('M local', 'M none') + 'line 1\n login authentication M\n', inventory('TTY'))
    assert finding(result, '1.1.5').status.value == 'FAIL'
    result = run(CFG + 'line 1\n login authentication MISSING\n', inventory('TTY'))
    assert finding(result, '1.1.5').status.value == 'FAIL'
    result = run(CFG + 'line tty 1\n login authentication M\n', inventory('TTY'))
    assert finding(result, '1.1.5').status.value == 'NEEDS_REVIEW'


def test_qa_conflicts_in_relative_inventory_and_platform():
    cfg = CFG + 'line tty 0\n login authentication M\n exec-timeout 5 0\n'
    header = HEADER.replace('Tty Typ', 'Tty Line Typ')
    def table(*ttys):
        return raw('show line', '\n'.join([header, f'0 0 CTY {TAIL}',
                   *(f'{tty} {i} TTY {TAIL}' for i, tty in enumerate(ttys, 1)),
                   f'VTY0 {len(ttys)+1} VTY {TAIL}']))
    good = table('TTY0')
    result = run(cfg, good)
    assert all(finding(result, c).status.value == 'PASS' for c in ('1.1.5', '1.2.8'))
    xe = raw('show version', 'Cisco IOS XE Software, Version 17.09.05')
    cases = [(cfg + 'line tty 1\n no login\n exec-timeout 0 0\n', [good]),
             (cfg, [table('TTY0', 'TTY0')]), (cfg, [good, xe, raw('show version', IOS)])]
    for config, captures in cases:
        result = run(config, *captures)
        assert all(finding(result, c).status.value == 'NEEDS_REVIEW' for c in ('1.1.5', '1.2.8'))


def test_named_vty_acl_stays_under_review():
    cfg = CFG + ('ip access-list standard ADMIN\n permit host 192.0.2.4\n'
                 'line vty 0 4\n access-class ADMIN in\n')
    result = run(cfg, raw('show version', IOS))
    for cid in ('1.2.4', '1.2.5'):
        assert finding(result, cid).status.value == 'NEEDS_REVIEW'
