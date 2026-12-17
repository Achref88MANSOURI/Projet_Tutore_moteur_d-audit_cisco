"""Manual configuration/status pairs for the public Huawei V1.1 workflow."""
import json
from pathlib import Path
from zipfile import ZipFile

import pytest

from audit_cli import main
from huawei.audit_v1 import analyze_configuration
from huawei.audit_v1.catalogue import STATIC_BENCHMARK_ID, load_static_catalogue


CASES = json.loads((Path(__file__).parent / 'huawei_fixtures/autonomous/cases.json').read_text(encoding='utf-8'))


@pytest.mark.parametrize('name', CASES)
def test_independent_end_to_end(name):
    case = CASES[name]
    operation = analyze_configuration(case['configuration'])
    findings = {f.check_id: f for f in operation.audit.findings}
    assert set(findings) == set(load_static_catalogue())
    assert operation.audit.profile['benchmark'] == STATIC_BENCHMARK_ID
    assert {check: findings[check].status for check in case['expected']} == case['expected']
    for check, expected in case['expected'].items():
        if expected in ('PASS', 'FAIL'):
            assert any(o.status == expected and o.comparison_executed for o in findings[check].objects)
    assert operation.audit.source['model'] is operation.audit.source['release'] is None
    assert 'fixture-fake-secret' not in operation.audit.model_dump_json()
    assert 'fixture-fake-secret' not in json.dumps(operation.normalized)


@pytest.mark.parametrize('number', (2000, 2179, 2999))
def test_renaming_reordering_and_spacing_preserve_acl_verdict(number):
    block = f'acl number {number}\n rule 5 permit source 192.0.2.45 0\n#\n'
    link = f'ssh server acl {number}\n#\n'
    mutated = block.replace('acl number', 'acl   number')
    for text in (block+link, link+block, mutated+link, block+link+'info-center unrecognized\n'):
        audit = analyze_configuration(text).audit
        assert next(f for f in audit.findings if f.check_id == 'MP-25').status == 'PASS'


def test_vty_mix_retains_independent_failure_and_local_uncertainty():
    audit = analyze_configuration(CASES['vty_mixed_outcomes']['configuration']).audit
    target = next(f for f in audit.findings if f.check_id == 'MP-26')
    assert {o.object['index_ligne']: (o.status, o.reason) for o in target.objects if o.object} == {
        0: ('PASS', 'EXPECTED_VALUE_MET'), 1: ('FAIL', 'REQUIRED_ACL_BINDING_ABSENT'),
        2: ('NOT_VERIFIABLE', 'DEPENDENCY_LINES_UNRESOLVED')}


def test_cli_exports_matching_statuses_and_policy_restriction(tmp_path):
    source = tmp_path / 'sample.cfg'
    case = CASES['interdependent_ntp']
    source.write_text(case['configuration'], encoding='utf-8')
    args = [str(source), '--output', str(tmp_path / 'out'), '--os-family', 'huawei_vrp8',
            '--benchmark', STATIC_BENCHMARK_ID]
    assert main(args) == 0
    with ZipFile(next((tmp_path / 'out').glob('Audit_*.zip'))) as archive:
        assert archive.testzip() is None
        assert set(archive.namelist()) == {'normalized.json', 'audit.json', 'report.html', 'report.json'}
        audit = json.loads(archive.read('audit.json'))
        html = archive.read('report.html').decode()
        assert all(secret not in archive.read(member) for member in archive.namelist()
                   for secret in (b'fixture-fake-secret',))
        for finding in audit['findings']:
            assert f'data-check-id="{finding["check_id"]}" data-status="{finding["status"]}"' in html
    with pytest.raises(SystemExit) as error:
        main([*args, '--huawei-policy', 'unused.json'])
    assert error.value.code == 2
