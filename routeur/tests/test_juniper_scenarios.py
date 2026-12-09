"""Independent spot checks for the six synthetic Junos scenarios.

Expected samples cite the control-matrix PDF pages and explain the configuration
facts needed. Aggregate verdict counts are recorded as observed diagnostics,
not used as a claim that every result in the catalog is normatively correct.
"""

import json
from pathlib import Path

import pytest

from juniper import BENCHMARK_ID
from webapp import analyze


ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = ROOT / 'tests' / 'juniper_fixtures' / 'scenarios'
RESULTS_PATH = ROOT / 'docs' / 'juniper' / 'SCENARIO_RESULTS.json'
RESULTS = json.loads(RESULTS_PATH.read_text(encoding='utf-8'))


def analyze_scenario(scenario):
    fixture = SCENARIOS / Path(scenario['fixture']).name
    return analyze(
        fixture.read_text(encoding='utf-8'), os_family='junos', benchmark=BENCHMARK_ID,
        configuration_source=scenario['configuration_source'],
        input_completeness=scenario['input_completeness'], source_format=scenario['source_format'],
        profile_level=2, include_lower=True, business_context=scenario['business_context'],
    )


def audit_finding(report, check_id):
    return next(item for item in report['findings'] if item['check_id'] == check_id)


@pytest.mark.parametrize(
    'scenario_name', ['provider_edge', 'core', 'oob', 'partial', 'groups_instances'],
)
def test_scenario_normative_samples_and_recorded_observations(scenario_name):
    scenario = RESULTS['scenarios'][scenario_name]
    response = analyze_scenario(scenario)
    audit = response['audit']

    # The catalogue contains 178 controls. Other verdicts remain a diagnostic snapshot.
    assert len(audit['findings']) == 178
    observed = scenario['observed']
    assert len(audit['findings']) == observed['finding_count']
    assert audit['counts'] == observed['status_counts']

    for expected in scenario['expected_samples']:
        actual = audit_finding(audit, expected['check_id'])['status']
        assert actual == expected['status'], (
            f"{scenario_name} {expected['check_id']} (CIS PDF pages {expected['pdf_pages']}): "
            f"{expected['basis']}"
        )
        assert observed['samples'][expected['check_id']] == actual

    if scenario_name == 'groups_instances':
        instance_names = {
            fact['path'][1] for fact in response['normalized']['facts']
            if len(fact['path']) > 1 and fact['path'][0] == 'routing-instances'
        }
        assert instance_names == {'BLUE', 'RED'}

    # Stored output contains only the public normalized/audit contract.
    serialized = json.dumps(response, ensure_ascii=False)
    assert 'synthetic-only-key' not in serialized
    assert 'not-a-real-hash' not in serialized


def test_enriched_scenario_compares_configuration_only_with_matching_capture():
    scenario = RESULTS['scenarios']['enriched']
    fixture = SCENARIOS / Path(scenario['fixture']).name
    configuration = fixture.read_text(encoding='utf-8')
    common = {
        'os_family': 'junos', 'benchmark': BENCHMARK_ID,
        'configuration_source': scenario['configuration_source'],
        'input_completeness': scenario['input_completeness'],
        'source_format': scenario['source_format'], 'profile_level': 2, 'include_lower': True,
    }
    before = analyze(configuration, **common, audit_mode='configuration_only')
    captures = json.loads((SCENARIOS / Path(scenario['capture_fixture']).name).read_text(encoding='utf-8'))
    after = analyze(configuration, **common, audit_mode='enriched', show_outputs=captures)

    control = scenario['expected_samples'][0]
    before_status = audit_finding(before['audit'], control['check_id'])['status']
    after_status = audit_finding(after['audit'], control['check_id'])['status']
    assert before_status == control['before'], f"CIS {control['check_id']} PDF pages {control['pdf_pages']}"
    assert after_status == control['after'], (
        f"CIS {control['check_id']} PDF pages {control['pdf_pages']}: {control['basis']}"
    )

    observed = scenario['observed']
    assert len(before['audit']['findings']) == observed['finding_count']
    assert before['audit']['counts'] == observed['before_counts']
    assert after['audit']['counts'] == observed['after_counts']
    assert observed['samples'][control['check_id']] == {'before': before_status, 'after': after_status}
    capture = after['operational_evidence']['captures'][0]
    assert (capture['status'], capture['identity']) == (
        observed['capture']['status'], observed['capture']['identity'],
    )
