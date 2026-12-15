import http.client
import json
import subprocess
import sys
import threading
from contextlib import closing
from pathlib import Path
from zipfile import ZipFile

import pytest

from nokia.core import ConfigError, ROOT, lookup
from nokia.operation import BENCHMARK_ID, analyze_configuration
from nokia.report import report_html
from platforms import identify
from webapp import Handler, LocalServer

APP = Path(__file__).resolve().parents[1]
INPUT = APP / 'tests/nokia_fixtures/audit_input.json'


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


def test_operation_matches_original(monkeypatch):
    reference = APP.parent / 'Nokia_Audit_V1_1'
    if not reference.is_dir():
        pytest.skip('Standalone comparison requires the original V1.1 archive')
    monkeypatch.syspath_prepend(str(reference))
    from nokia_sros import normalize_bytes
    from nokia_sros.audit import audit_normalized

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
    for raw in cases:
        result = analyze_configuration(raw)
        expected = normalize_bytes(raw)
        assert result.normalized == expected
        assert result.audit['results'] == audit_normalized(expected)['results']
        assert all(check['stig_status'] == 'NOT_EVALUATED' for check in result.audit['results'])
    positive = analyze_configuration(original)
    assert positive.audit['summary'] == {'PASS': 42}
    assert positive.audit['summary_by_plane'] == {
        'management': {'PASS': 21}, 'control': {'PASS': 15}, 'data': {'PASS': 6},
    }
    for row in positive.audit['results']:
        for check in row['checks']:
            for pointer in check['evidence']:
                assert lookup(positive.normalized, pointer)['status'] == 'present'


def test_conflicting_namespaces_require_review():
    raw = '{"nokia-conf:configure":{"system":{},"nokia-conf:system":{}}}'
    assert identify(raw) is None
    assert analyze_configuration(raw).audit['summary'] == {'NEEDS_REVIEW': 42}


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
    assert payload['audit']['summary'] == {'PASS': 42}
    assert 'Remédiation de référence' in payload['html']
    for endpoint, field, count in (('catalog', 'controls', 132), ('manifest', 'rules', 42)):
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
        assert set(archive.namelist()) == {'normalized.json', 'audit.json', 'report.html'}
        assert json.loads(raw) == json.loads(archive.read('normalized.json'))
        assert json.loads(archive.read('audit.json'))['summary'] == {'PASS': 42}
        assert all(b'test-only-' not in archive.read(name) for name in archive.namelist())
