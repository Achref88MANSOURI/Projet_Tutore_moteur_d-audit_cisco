import http.client
import json
import subprocess
import sys
import threading
from contextlib import closing
from collections import Counter
from pathlib import Path
from zipfile import ZipFile

import pytest

from nokia.core import ConfigError, ROOT, lookup
from nokia.catalogue import manifest
from nokia.operation import BENCHMARK_ID, analyze_configuration
from nokia.report import report_html
from platforms import identify
from webapp import Handler, LocalServer
from test_nokia_audit import V13_IDS

APP = (Path(__file__).resolve().parents[3] / 'routeur')
INPUT = APP / '../resources/tests/routeur/nokia_fixtures/audit_input.json'
V13_PUBLIC_IDS = {f'CFG-{key}' for key in V13_IDS}
V16_FIXTURE_SUMMARY = {'PASS': 42, 'NEEDS_REVIEW': 3, 'FAIL': 8, 'NOT_APPLICABLE': 10}


def historical_summary(audit, plane=None):
    rows = [row for row in audit['results'] if row['id'] in V13_PUBLIC_IDS]
    assert {row['id'] for row in rows} == V13_PUBLIC_IDS
    return dict(Counter(row['status'] for row in rows if plane is None or row['plane'] == plane))


@pytest.mark.parametrize('text', [
    '{}', '{"configure":{}}', '{"os_family":"junos","schema_version":"1.0.0"}',
    '{"schema_version":"1.0.0","interfaces":[]}', '{"nokia-state:state":{}}',
    '{"nokia-conf:configure":{', '{"nokia-conf:configure":[]}',
    '{"nokia-conf:configure":{"x":0,"x":1}}', '{"nokia-conf:configure":{"x":1e9999}}',
    '{"nokia-conf:configure":{"x":"\\ud800"}}', 'hostname ios\n',
])
def test_invalid_nokia_input(text):
    assert identify(text) != 'nokia_sros'
    with pytest.raises(ConfigError):
        analyze_configuration(text)


def test_operation_preserves_normalization_and_qualified_verdicts(monkeypatch):
    reference = APP.parent / 'resources/nokia/integration_packages/Nokia_Audit_V1_1'
    if not reference.is_dir():
        pytest.skip('Standalone comparison requires the original V1.1 archive')
    monkeypatch.syspath_prepend(str(reference))
    from nokia_sros import normalize_bytes

    original = INPUT.read_bytes()
    cases = [original, (INPUT.parent / 'router_all_planes.json').read_bytes()]
    for changes in (
        lambda c: c.update({'apply-groups': ['missing']}),
        lambda c: c.update({'router': [], 'service': {}}),
        lambda c: c['router'][0]['bgp']['neighbor'][0].update(group='missing'),
        lambda c: c['system']['login-control']['ssh'].update({'inbound-max-sessions': 4}),
        lambda c: c['system']['login-control']['ssh'].update({'inbound-max-sessions': False}),
    ):
        config = json.loads(original)
        changes(config[ROOT])
        cases.append(json.dumps(config).encode())
    # The V1.3 input contract changes verdicts but preserves the source facts.
    expected_summaries = (
        {'PASS': 40, 'NEEDS_REVIEW': 1, 'FAIL': 1},
        {'FAIL': 21, 'PASS': 4, 'NOT_APPLICABLE': 15, 'NEEDS_REVIEW': 2},
        {'NEEDS_REVIEW': 42},
        {'PASS': 23, 'NOT_APPLICABLE': 18, 'FAIL': 1},
        {'PASS': 36, 'NEEDS_REVIEW': 5, 'FAIL': 1},
        {'FAIL': 2, 'PASS': 39, 'NEEDS_REVIEW': 1},
        {'FAIL': 1, 'PASS': 39, 'NEEDS_REVIEW': 2},
    )
    for raw, summary in zip(cases, expected_summaries, strict=True):
        result = analyze_configuration(raw)
        expected = normalize_bytes(raw)
        assert result.normalized['native'] == expected['native']
        assert result.normalized['source'] == expected['source']
        assert result.audit['source']['completeness'] == 'assumed_complete'
        assert historical_summary(result.audit) == summary
        assert all(check['stig_status'] == 'NOT_EVALUATED' for check in result.audit['results'] if check['stig_id'])
    positive = analyze_configuration(original)
    assert historical_summary(positive.audit) == {'PASS': 40, 'NEEDS_REVIEW': 1, 'FAIL': 1}
    assert {plane: historical_summary(positive.audit, plane) for plane in ('management', 'control', 'data')} == {
        'management': {'PASS': 21}, 'control': {'PASS': 14, 'NEEDS_REVIEW': 1}, 'data': {'PASS': 5, 'FAIL': 1},
    }
    for row in positive.audit['results']:
        for check in row['checks']:
            for pointer in check['evidence']:
                assert lookup(positive.normalized, pointer)['status'] == 'present'


def test_conflicting_namespaces_require_review():
    raw = '{"nokia-conf:configure":{"system":{},"nokia-conf:system":{}}}'
    assert identify(raw) is None
    audit = analyze_configuration(raw).audit
    assert historical_summary(audit) == {'NEEDS_REVIEW': 42}
    assert audit['summary'] == {'NEEDS_REVIEW': len(manifest()['rules'])}


def test_credentials_are_removed_from_public_artifacts():
    password = 'SYNTHETIC_NOKIA_VALUE_'
    config = {
        'system': {
            'security': {
                'user-params': {'local-user': {'user': [
                    {'user-name': 'test', 'password': password + 'HASH'},
                ]}},
                'snmp': {'community': [{'community-string': password + 'SNMP'}]},
                'radius': {'server': [{'secret': password + 'RADIUS'}]},
                'tacplus': {'server': [{'secret': password + 'TACACS'}]},
            },
            'time': {'ntp': {'authentication-key': [{'key-id': 1, 'key': password + 'NTP'}]}},
        },
        'router': [{'router-name': 'Base', 'bgp': {'neighbor': [
            {'ip-address': '192.0.2.1', 'authentication-key': password + 'BGP'},
        ]}}],
        'ipsec': {'ike-policy': [{'pre-shared-key': password + 'IPSEC'}]},
    }
    operation = analyze_configuration(json.dumps({ROOT: config}))
    assert operation.normalized['statistics']['redacted_subtrees'] == 7
    assert password not in json.dumps(operation.as_dict())
    assert password not in report_html(operation.audit, operation.catalogue)


@pytest.fixture
def request_http():
    with LocalServer(('127.0.0.1', 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        def request(path, body=None):
            method = 'POST' if body is not None else 'GET'
            with closing(http.client.HTTPConnection(*server.server_address, timeout=20)) as connection:
                connection.request(method, path, json.dumps(body) if body is not None else None,
                                   {'Content-Type': 'application/json'})
                response = connection.getresponse()
                return response.status, response.read().decode()
        try:
            yield request
        finally:
            server.shutdown()
            thread.join()


def test_http_native_transaction_and_privacy(request_http):
    http = request_http
    configuration = INPUT.read_text(encoding='utf-8')
    data = dict(configuration=configuration, os_family='nokia_sros')
    assert identify(configuration) == 'nokia_sros'
    for endpoint in ('/api/analyze', '/api/normalize'):
        status, body = http(endpoint, data)
        assert status == 200
        assert 'test-only-' not in body
        document = json.loads(body)
        assert document['normalized'] == analyze_configuration(configuration).normalized
    status, body = http('/api/analyze', data)
    assert status == 200
    payload = json.loads(body)
    assert payload['audit']['summary'] == V16_FIXTURE_SUMMARY
    assert historical_summary(payload['audit']) == {'PASS': 40, 'NEEDS_REVIEW': 1, 'FAIL': 1}
    assert payload['audit']['summary_by_source']['LOCAL_HARDENING'] == {
        'FAIL': 4, 'NEEDS_REVIEW': 1, 'PASS': 1, 'NOT_APPLICABLE': 3,
    }
    assert 'Remédiation de référence' in payload['html']
    for endpoint, field, count in (('catalog', 'controls', 132), ('manifest', 'rules', 63)):
        status, body = http(f'/api/{endpoint}?benchmark={BENCHMARK_ID}')
        assert status == 200
        assert len(json.loads(body)[field]) == count
    for overrides in ({'audit_mode': 'enriched'}, {'benchmark': 'CIS_IOS15_V4_1_1'},
                      {'os_family': 'ios', 'benchmark': BENCHMARK_ID},
                      {'normalized': payload['normalized']}, {'configuration': '{"leak-secret"'}):
        status, body = http('/api/analyze', {**data, **overrides})
        assert status == 400
        assert 'leak-secret' not in body
    status, _ = http('/api/analyze', {**data, 'configuration': 'x' * (2 * 1024 * 1024 + 1)})
    assert status == 413


def test_cli_normalized_and_archive(tmp_path):
    def run(script, directory, *options):
        subprocess.run(
            [sys.executable, script, str(INPUT), '--os-family', 'nokia_sros',
             '--output', str(directory), *options],
            cwd=APP, capture_output=True, check=True,
        )
    normalized, report = tmp_path / 'normalized', tmp_path / 'report'
    run('cli.py', normalized)
    run('audit_cli.py', report, '--benchmark', BENCHMARK_ID)
    raw = (normalized / 'normalized.json').read_bytes()
    with ZipFile(next(report.glob('*.zip'))) as archive:
        assert set(archive.namelist()) == {'normalized.json', 'audit.json', 'report.html', 'report.json'}
        assert json.loads(raw) == json.loads(archive.read('normalized.json'))
        audit = json.loads(archive.read('audit.json'))
        assert audit['summary'] == V16_FIXTURE_SUMMARY
        assert historical_summary(audit) == {'PASS': 40, 'NEEDS_REVIEW': 1, 'FAIL': 1}
        assert b'LOCAL_HARDENING' in archive.read('report.html')
        assert all(b'test-only-' not in archive.read(name) for name in archive.namelist())
