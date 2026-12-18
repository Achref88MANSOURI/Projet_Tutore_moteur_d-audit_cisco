"""End-to-end Junos API, isolated worker, HTTP, CLI, and browser-flow checks.

All inputs come from the explicitly synthetic fixtures in juniper_fixtures.
Expected catalogue/profile totals are sourced from CIS_CONTROL_MATRIX.json;
no verdict baseline is generated from the evaluator implementation.
"""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from zipfile import ZipFile

import pytest

from juniper import BENCHMARK_ID
from juniper.operation import analyze_request, validate_response
from webapp import Handler, LocalServer


ROOT = (Path(__file__).resolve().parents[3] / 'routeur')
SCENARIOS = Path(__file__).resolve().parent / 'juniper_fixtures' / 'scenarios'
UI_FLOW = Path(__file__).resolve().parent / 'juniper_ui_flow.cjs'


@pytest.fixture(scope='module')
def local_server():
    server = LocalServer(('127.0.0.1', 0), Handler)
    thread = __import__('threading').Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f'http://127.0.0.1:{server.server_port}'
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def request_json(url, payload=None):
    body = None if payload is None else json.dumps(payload).encode('utf-8')
    request = urllib.request.Request(url, data=body,
        headers={} if payload is None else {'Content-Type': 'application/json'},
        method='GET' if payload is None else 'POST')
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.status, json.loads(response.read().decode('utf-8'))


def provider_request(**overrides):
    payload = {
        'configuration': (SCENARIOS / 'provider_edge.conf').read_text(encoding='utf-8'),
        'os_family': 'junos', 'benchmark': BENCHMARK_ID,
        'configuration_source': 'committed', 'input_completeness': 'complete',
        'source_format': 'hierarchical', 'profile_level': 2, 'include_lower': True,
        'audit_mode': 'configuration_only',
        'business_context': {'required_management_services': ['ssh']},
    }
    payload.update(overrides)
    return payload


def finding(report, check_id):
    return next(item for item in report.findings if item.check_id == check_id)


def test_python_api_profiles_catalog_counts_and_configuration_provenance():
    payload = provider_request()
    response = analyze_request(payload)
    validate_response(response, audit_mode='configuration_only', benchmark=BENCHMARK_ID)
    report = response.audit
    # CIS matrix: 178 total, 119 Level 1, 59 Level 2; 148 automated and 30 manual.
    assert (report.scope.catalog_controls, len(report.findings)) == (178, 178)
    assert report.execution_counts == {'EXECUTED': 148, 'MANUAL': 30}
    assert report.scope.executed_controls == 148
    assert report.scope.manual_controls == 30
    assert report.scope.unevaluated_automatic_controls == 0
    assert finding(report, 'CIS-1.1').execution_status == 'MANUAL'

    level_one = analyze_request({**payload, 'profile_level': 1, 'include_lower': True})
    validate_response(level_one, audit_mode='configuration_only', benchmark=BENCHMARK_ID)
    assert len(level_one.audit.findings) == 119
    assert level_one.audit.execution_counts == {'EXECUTED': 102, 'MANUAL': 17}

    level_two_only = analyze_request({**payload, 'profile_level': 2, 'include_lower': False})
    validate_response(level_two_only, audit_mode='configuration_only', benchmark=BENCHMARK_ID)
    assert len(level_two_only.audit.findings) == 59
    assert level_two_only.audit.execution_counts == {'EXECUTED': 46, 'MANUAL': 13}

    bgp = finding(report, 'CIS-4.1.1')
    assert bgp.status.value == 'PASS'
    assert bgp.evidence
    fact_indexes = {int(e.json_pointer.split('/')[2]) for e in bgp.evidence}
    fact_paths = {tuple(response.normalized['facts'][index]['path']) for index in fact_indexes}
    assert any(path[:3] == ('protocols', 'bgp', 'group') for path in fact_paths)
    trace = next(item for item in response.provenance.findings if item['check_id'] == 'CIS-4.1.1')
    assert any(source['sources'] for source in [trace])
    for source in trace['sources']:
        assert list(source['configuration_path']) in [list(path) for path in fact_paths]
        assert source['source']['source_lines']
    serialized = response.model_dump_json()
    assert 'synthetic-only-key' not in serialized
    assert 'not-a-real-hash' not in serialized


def test_real_worker_http_catalog_analysis_and_benchmark_rejection(local_server):
    _, catalog = request_json(f'{local_server}/api/catalog?benchmark={BENCHMARK_ID}')
    _, manifest = request_json(f'{local_server}/api/manifest?benchmark={BENCHMARK_ID}')
    assert catalog['total_controls'] == 178
    assert catalog['automatic_evaluator_count'] == 148
    assert catalog['manual_control_count'] == 30
    assert catalog['automatic_without_evaluator_count'] == 0
    assert manifest['metadata']['benchmark_id'] == BENCHMARK_ID
    assert len(manifest['rules']) == 178

    status, body = request_json(f'{local_server}/api/analyze', provider_request())
    assert status == 200
    assert body['audit']['scope']['executed_controls'] == 148
    assert body['audit']['scope']['manual_controls'] == 30
    assert body['provenance']['version'] == 'junos-1.0.0'
    assert body['provenance']['findings']
    assert 'synthetic-only-key' not in json.dumps(body)
    assert 'not-a-real-hash' not in json.dumps(body)

    for invalid in (
        {**provider_request(), 'benchmark': 'UNKNOWN_BENCHMARK'},
        {**provider_request(), 'os_family': 'ios'},
        {**provider_request(), 'benchmark': 'CIS_IOS15_V4_1_1'},
    ):
        with pytest.raises(urllib.error.HTTPError) as caught:
            request_json(f'{local_server}/api/analyze', invalid)
        assert caught.value.code == 400


def test_candidate_and_partial_sources_do_not_promote_omission_to_pass():
    excerpt = (SCENARIOS / 'partial.set').read_text(encoding='utf-8')
    for source, completeness in (('candidate', 'complete'), ('committed', 'partial'), ('unknown', 'unknown')):
        response = analyze_request({
            'configuration': excerpt, 'os_family': 'junos', 'benchmark': BENCHMARK_ID,
            'configuration_source': source, 'input_completeness': completeness,
            'source_format': 'set', 'profile_level': 2, 'include_lower': True,
        })
        control = finding(response.audit, 'CIS-6.10.6')
        assert control.status.value == 'NEEDS_REVIEW'
        assert control.applicability != 'NOT_APPLICABLE'
        assert response.audit.profile['configuration_source'] == source
        assert response.audit.profile['source_completeness'] == completeness


def test_enriched_show_version_qualifies_default_only_for_matching_hostname():
    configuration = (SCENARIOS / 'enriched.conf').read_text(encoding='utf-8')
    capture = json.loads((SCENARIOS / 'enriched_version.json').read_text(encoding='utf-8'))[0]
    common = {
        'configuration': configuration, 'os_family': 'junos', 'benchmark': BENCHMARK_ID,
        'configuration_source': 'committed', 'input_completeness': 'complete',
        'source_format': 'hierarchical', 'profile_level': 2, 'include_lower': True,
    }
    baseline = analyze_request({**common, 'audit_mode': 'configuration_only'})
    assert finding(baseline.audit, 'CIS-6.6.1.2').status.value == 'NEEDS_REVIEW'

    enriched = analyze_request({**common, 'audit_mode': 'enriched', 'show_outputs': [capture]})
    result = finding(enriched.audit, 'CIS-6.6.1.2')
    assert result.status.value == 'PASS'
    assert enriched.operational_evidence.captures[0].status == 'SUCCESS'
    assert enriched.operational_evidence.captures[0].identity == 'MATCHED'
    assert result.operational_sources == (enriched.operational_evidence.captures[0].capture_id,)
    assert enriched.normalized['software_version'] is None
    validate_response(enriched, audit_mode='enriched', benchmark=BENCHMARK_ID)

    conflict_capture = {**capture, 'output': capture['output'].replace('OBS-LAB', 'OTHER-LAB')}
    conflict = analyze_request({**common, 'audit_mode': 'enriched', 'show_outputs': [conflict_capture]})
    assert finding(conflict.audit, 'CIS-6.6.1.2').status.value == 'NEEDS_REVIEW'
    assert conflict.operational_evidence.captures[0].identity == 'CONFLICT'


def test_cli_writes_redacted_json_html_and_zip_exports():
    scenario = SCENARIOS / 'provider_edge.conf'
    with tempfile.TemporaryDirectory(prefix='_juniper_cli_', dir=Path(__file__).resolve().parent) as temp_dir:
        temp = Path(temp_dir)
        output = temp / 'audit-output'
        completed = subprocess.run(
            [sys.executable, str(ROOT / 'audit_cli.py'), str(scenario), '--output', str(output),
             '--benchmark', BENCHMARK_ID, '--os-family', 'junos', '--configuration-source', 'committed',
             '--input-completeness', 'complete', '--source-format', 'hierarchical', '--profile-level', '2'],
            cwd=ROOT, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=120,
        )
        assert completed.returncode == 0, completed.stderr or completed.stdout
        archive_path = next(output.glob('*.zip'))
        with ZipFile(archive_path) as archive:
            assert set(archive.namelist()) == {'report.html', 'report.json', 'normalized.json', 'audit.json'}
            report_html = archive.read('report.html').decode('utf-8')
            normalized = json.loads(archive.read('normalized.json'))
            audit = json.loads(archive.read('audit.json'))
            all_exported = b''.join(archive.read(name) for name in archive.namelist())
        assert '<!doctype html>' in report_html.lower()
        assert 'CIS-4.1.1' in report_html
        assert audit['scope']['catalog_controls'] == 178
        assert audit['scope']['executed_controls'] == 148
        assert normalized['vendor'] == 'juniper'
        assert b'synthetic-only-key' not in all_exported
        assert b'not-a-real-hash' not in all_exported

        context_path = temp / 'context.json'
        context_path.write_text(json.dumps({'oob_management_interfaces': ['fxp0.0']}), encoding='utf-8')
        observations_path = SCENARIOS / 'enriched_version.json'
        enriched_output = temp / 'enriched-output'
        enriched_cli = subprocess.run(
            [sys.executable, str(ROOT / 'audit_cli.py'), str(SCENARIOS / 'enriched.conf'),
             '--output', str(enriched_output), '--benchmark', BENCHMARK_ID, '--os-family', 'junos',
             '--configuration-source', 'committed', '--input-completeness', 'complete',
             '--source-format', 'hierarchical', '--profile-level', '2', '--context', str(context_path),
             '--observations', str(observations_path)],
            cwd=ROOT, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=120,
        )
        assert enriched_cli.returncode == 0, enriched_cli.stderr or enriched_cli.stdout
        with ZipFile(next(enriched_output.glob('*.zip'))) as archive:
            assert set(archive.namelist()) == {'report.html', 'report.json', 'normalized.json', 'audit.json', 'operational_evidence.json'}
            enriched_html = archive.read('report.html').decode('utf-8')
            enriched_audit = json.loads(archive.read('audit.json'))
            evidence = json.loads(archive.read('operational_evidence.json'))
            enriched_archive = b''.join(archive.read(name) for name in archive.namelist())
        assert 'Audit enrichi' in enriched_html
        assert next(f for f in enriched_audit['findings'] if f['check_id'] == 'CIS-6.6.1.2')['status'] == 'PASS'
        assert evidence['captures'][0]['identity'] == 'MATCHED'
        assert b'Hostname: OBS-LAB' not in enriched_archive


def test_actual_junos_ui_script_uses_http_flow_provenance_and_exports(local_server):
    node = shutil.which('node')
    if node is None:
        pytest.skip('Node.js is required for the real-page JavaScript harness')
    environment = os.environ.copy()
    environment['UI_TEST_URL'] = local_server
    completed = subprocess.run(
        [node, str(UI_FLOW)], cwd=ROOT, env=environment,
        capture_output=True, text=True, encoding='utf-8', timeout=120,
    )
    assert completed.returncode == 0, completed.stderr or completed.stdout
    assert 'Juniper UI flow OK' in completed.stdout
