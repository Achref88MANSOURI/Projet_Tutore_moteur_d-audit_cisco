import json
from pathlib import Path

import pytest

from audit.cis import audit_cis_normalized
from audit.models import AUDIT_EXPORT_FINDING_FIELDS, export_audit_report
from cli import normalize
from webapp import _analysis_payload


CONFIGURATION = """\
hostname JSON-EXPORT-TEST
aaa new-model
aaa authentication login VTY local
ip ssh version 2
line vty 0 4
 login authentication VTY
 transport input ssh
end
"""


@pytest.fixture(scope='module')
def detailed_report():
    normalized = normalize(CONFIGURATION, os_family='ios')
    return audit_cis_normalized(
        normalized,
        profile_level=2,
        include_lower=True,
        input_completeness='complete',
        platform_family='ios',
    )


@pytest.fixture(scope='module')
def exported_report(detailed_report):
    return export_audit_report(detailed_report)


def test_every_exported_finding_has_exact_fields_in_contract_order(exported_report):
    expected = list(AUDIT_EXPORT_FINDING_FIELDS)
    assert exported_report['findings']
    assert all(list(finding) == expected for finding in exported_report['findings'])
    assert all(set(finding) == set(expected) for finding in exported_report['findings'])

    decoded = json.loads(json.dumps(exported_report, ensure_ascii=False))
    assert all(list(finding) == expected for finding in decoded['findings'])


def test_cumulative_export_keeps_all_88_controls_and_their_order(detailed_report, exported_report):
    assert detailed_report.scope is not None
    assert detailed_report.scope.eligible_controls == 88
    assert len(detailed_report.findings) == len(exported_report['findings']) == 88
    assert [item.check_id for item in detailed_report.findings] == [
        item['check_id'] for item in exported_report['findings']
    ]


def test_export_preserves_real_verdicts_and_applicability(detailed_report, exported_report):
    assert [
        (item.check_id, item.title, item.status.value, item.applicability)
        for item in detailed_report.findings
    ] == [
        (item['check_id'], item['title'], item['status'], item['applicability'])
        for item in exported_report['findings']
    ]


def test_projection_preserves_global_report_structure(detailed_report, exported_report):
    detailed = detailed_report.model_dump(mode='json')
    assert list(exported_report) == list(detailed)
    assert {key: value for key, value in exported_report.items() if key != 'findings'} == {
        key: value for key, value in detailed.items() if key != 'findings'
    }


def test_projection_does_not_mutate_dashboard_details_or_existing_exports(detailed_report):
    before = detailed_report.model_dump(mode='json')
    export_audit_report(detailed_report)
    after = detailed_report.model_dump(mode='json')

    assert after == before
    assert all(
        {'severity', 'reason', 'evidence', 'references', 'recommendation', 'execution_status'}
        <= set(finding)
        for finding in after['findings']
    )


def test_dashboard_payload_keeps_details_and_adds_compatible_export(detailed_report):
    class Response:
        audit = detailed_report

        @staticmethod
        def model_dump(*, mode):
            assert mode == 'json'
            return {
                'normalized': {'contract_version': 'unchanged'},
                'audit': detailed_report.model_dump(mode='json'),
                'provenance': {'state': 'AVAILABLE'},
            }

    payload = _analysis_payload(Response())

    assert payload['normalized'] == {'contract_version': 'unchanged'}
    assert payload['audit'] == detailed_report.model_dump(mode='json')
    expected_export = export_audit_report(detailed_report)
    expected_export['diagnostics'] = []
    assert payload['audit_export'] == expected_export
    assert payload['audit']['findings'][0]['reason']
    assert list(payload['audit_export']['findings'][0]) == list(AUDIT_EXPORT_FINDING_FIELDS)


def test_dashboard_consumes_detailed_report_and_json_button_consumes_projection():
    index = (Path(__file__).parents[1] / 'web' / 'index.html').read_text(encoding='utf-8')
    assert 'report = payload.audit' in index
    assert 'auditExport = acceptAuditExport(payload.audit_export, report)' in index
    assert "downloadJSON(auditExport, artifactName('json'))" in index
    assert "downloadJSON(report, 'audit-cis-level1-level2.json')" not in index
    assert "downloadJSON(normalized, normalizedArtifactName())" in index
    assert "link.download = normalizedArtifactName()" in index
    assert "function normalizedArtifactName() { return `${artifactBaseName()}-norm.json`; }" in index
    assert 'f.reason' in index and 'f.evidence' in index and 'f.execution_status' in index
