"""Observe existing BGP resolver calls without changing their return values."""
import json
from pathlib import Path
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'routeur'))
from juniper.normalize import normalize
from juniper.audit import audit_configuration
from juniper import rules
from juniper.evaluation import View


def main():
    folder = ROOT / 'Junos_6_tests/03_pe_bgp_multi_voisins'
    scenario = json.loads((folder / 'scenario.json').read_text(encoding='utf-8'))
    raw = (folder / scenario['input_file']).read_text(encoding='utf-8')
    document = normalize(raw, input_completeness=scenario['input_completeness'],
                         source_kind=scenario['configuration_source'], format=scenario['source_format'],
                         platform=scenario['platform_assumed'].lower())
    records = []
    current = None
    original_has = View.has
    original_secret = rules._effective_secret
    original_first = rules._first_effective

    def observed_has(view, *prefix):
        value = original_has(view, *prefix)
        if current is not None and prefix in current['candidate_paths']:
            current['actual_queries'].append({'path': list(prefix), 'state': value})
        return value

    def identity(paths):
        first = paths[0]
        if first[:3] == ('protocols', 'bgp', 'group') and 'neighbor' in first:
            index = first.index('neighbor')
            return first[3], first[index + 1]
        return None

    def observed_secret(view, iterable):
        nonlocal current
        paths = tuple(iterable)
        target = identity(paths)
        if not target:
            return original_secret(view, paths)
        record = {'group': target[0], 'address': target[1], 'candidate_paths': paths, 'actual_queries': []}
        current = record
        try:
            value = original_secret(view, paths)
        finally:
            current = None
        record['authentication_key_present'] = value
        selected = next((q['path'] for q in record['actual_queries'] if q['state'] is not False), None)
        record['key_source'] = ('neighbor' if selected and 'neighbor' in selected else 'group' if selected else None)
        records.append(record)
        return value

    types = {}
    def observed_first(view, iterable):
        paths = tuple(iterable)
        value = original_first(view, paths)
        target = identity(paths)
        if target and paths[0][-1] == 'type':
            types[target] = value[0] if value[1] is True else None
        return value

    with patch.object(View, 'has', observed_has), patch.object(rules, '_effective_secret', observed_secret), patch.object(rules, '_first_effective', observed_first):
        report = audit_configuration(document, profile_level=2, include_lower=True)
    assert len(report.findings) == 178
    # The expected peer list is opened only after the observed audit has finished.
    expected = json.loads((folder / 'expected.json').read_text(encoding='utf-8'))['facts_semantic_oracle']['bgp_neighbors']
    actual = {(r['group'], r['address']): r for r in records}
    comparisons = []
    for peer in expected:
        key = peer['group'], peer['address']
        observed = actual[key]
        observed['type'] = types[key]
        for field, value in peer.items():
            comparisons.append({'group': key[0], 'address': key[1], 'field': field,
                                'expected': value, 'observed': observed[field], 'correct': observed[field] == value})
    assert len(actual) == 3 and len(comparisons) == 14 and all(r['correct'] for r in comparisons)
    result = {'method': 'Observation-only wrappers, original functions called once with the same paths and return values unchanged',
              'stage': 'audit resolution; not counted as materialized normalization facts',
              'oracle_supplied_to_engine': False, 'records': records, 'comparisons': comparisons,
              'aggregate_4_1_1': next(f.status.value for f in report.findings if f.check_id == 'CIS-4.1.1')}
    target = ROOT / 'Junos_6_tests_results/LAB-03/bgp_audit_trace.json'
    target.write_text(json.dumps(result, ensure_ascii=True, indent=2) + '\n', encoding='utf-8')
    print('BGP: 3 peers traced; 14 expected attributes matched at audit resolution; aggregate FAIL')


if __name__ == '__main__':
    main()
