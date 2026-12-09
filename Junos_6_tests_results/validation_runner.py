"""Independent J13.1 runner. All writes stay under this newly created results folder.

Expected files are read by comparison only. The engine receives raw configuration
and declared scenario metadata. It never receives an oracle or expected verdict.
"""
from collections import Counter, defaultdict
import argparse
import csv
import hashlib
import json
from pathlib import Path
import re
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
OUT = Path(__file__).resolve().parent
CORPUS = ROOT / 'Junos_6_tests'
sys.path.insert(0, str(ROOT / 'routeur'))
from semantic_adapter import compare_oracle, consumer_compatibility

REDACTIONS = {}


def register_secrets(text):
    for match in re.finditer(r'(?:encrypted-password|authentication-key)\s+(?:"([^"]+)"|([^\s;]+))', text):
        REDACTIONS[match[1] or match[2]] = '[REDACTED]'
    for value in re.findall(r'<encrypted-password>([^<]+)</encrypted-password>', text):
        REDACTIONS[value] = '[REDACTED]'
    names = re.findall(r'\bcommunity\s+([^\s;{]+)', text)
    names += re.findall(r'<community>\s*<name>([^<]+)</name>', text)
    for name in names:
        REDACTIONS[name] = 'community-' + hashlib.sha256(name.encode()).hexdigest()[:12]
    for match in re.finditer(r'\blogin message\s+"([^"]*)"', text):
        REDACTIONS[match[1]] = '[PRESENT-MASKED]'


def safe(value):
    if hasattr(value, 'model_dump'):
        value = value.model_dump(mode='json')
    if isinstance(value, dict):
        return {str(k): safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [safe(v) for v in value]
    if isinstance(value, str):
        for source, replacement in sorted(REDACTIONS.items(), key=lambda item: -len(item[0])):
            value = value.replace(source, replacement)
    return value


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(safe(value), ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


def write_csv(path, rows):
    names = list(dict.fromkeys(k for row in rows for k in row))
    with path.open('w', encoding='utf-8-sig', newline='') as stream:
        writer = csv.DictWriter(stream, names)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: json.dumps(safe(v), ensure_ascii=False) if isinstance(v, (dict, list, tuple))
                             else safe(v) for k, v in row.items()})


def context_from_scenario(scenario):
    from juniper.models import BusinessContext
    source = scenario['business_context']
    return BusinessContext(role=source['device_role'],
                           oob_management_interfaces=(source['management_interface'],),
                           approved_management_networks=(source['management_subnet'],))


def audit_rows(expected, report, document, lab, scenario):
    observed = {f.check_id.removeprefix('CIS-'): f for f in report.findings}
    rows = []
    for item in expected['expected_findings']:
        finding = observed[item['cis_id']]
        status = finding.status.value
        evidence = []
        for e in finding.evidence:
            parts = e.json_pointer.split('/')
            assert len(parts) == 4 and parts[1] == 'facts' and parts[3] == 'path'
            fact = document.facts[int(parts[2])]
            assert e.observed_value == ' '.join(fact.path)
            evidence.append({'json_pointer': e.json_pointer, 'observed_value': e.observed_value,
                             'source': fact.source.model_dump(mode='json')})
        target = item['expected']
        category = 'MATCH' if target == status else (
            'FALSE_PASS' if target == 'FAIL' and status == 'PASS' else
            'FALSE_FAIL' if target == 'PASS' and status == 'FAIL' else
            'INDETERMINATE' if target in ('PASS', 'FAIL') and status == 'NEEDS_REVIEW' else
            'POTENTIALLY_UNJUSTIFIED' if target == 'NEEDS_REVIEW' and status in ('PASS', 'FAIL') else
            'POTENTIAL_APPLICABILITY_ERROR' if target in ('PASS', 'FAIL') and status == 'NOT_APPLICABLE' else 'MISMATCH')
        rows.append({
            'lab': lab, 'scenario': scenario['scenario'], 'cis_id': item['cis_id'],
            'profile_selected': 'Level 2 including Level 1',
            'expected_applicability': item.get('applicability'),
            'observed_applicability': finding.applicability, 'expected': target, 'observed': status,
            'comparison': category, 'expected_reason': item['reason'],
            'cis_printed_page_start': item['cis_printed_page_start'],
            'engine_reason': finding.reason, 'execution_status': finding.execution_status,
            'expected_data_reference': lab + '/semantic_comparisons.json',
            'actual_data_used': evidence, 'evidence_pointer_validation': 'VALID',
            'absence_coverage': {'source': document.source_kind, 'completeness': document.input_completeness,
                                 'issues': [i.model_dump(mode='json') for i in document.issues]},
        })
    return rows


def run():
    from juniper import parser as parser_module
    import importlib
    normalizer = importlib.import_module('juniper.normalize')
    from juniper.audit import audit_configuration

    manifest = json.loads((CORPUS / 'manifest.json').read_text(encoding='utf-8'))
    inputs = []
    for number, entry in enumerate(manifest, 1):
        folder = CORPUS / entry['scenario']
        scenario = json.loads((folder / 'scenario.json').read_text(encoding='utf-8'))
        raw = (CORPUS / entry['config']).read_text(encoding='utf-8-sig')
        register_secrets(raw)
        inputs.append((f'LAB-{number:02}', entry, scenario, raw))
    parse_rows, normalized_rows, compared_audits, labs = [], [], [], []
    for lab, entry, scenario, raw in inputs:
        try:
            config_path = CORPUS / entry['config']
            start = time.perf_counter()
            # Automatic detection is inspected independently of the explicit API format.
            parsed = parser_module.parse(raw, source_file=config_path.name)
            parse_seconds = time.perf_counter() - start
            assert parsed.format == scenario['source_format'] == entry['format']

            internal_parse_seconds = 0.0
            original_parse = normalizer.parse
            input_equal = False
            def measured_parse(*args, **kwargs):
                nonlocal internal_parse_seconds, input_equal
                t = time.perf_counter()
                try:
                    actual = original_parse(*args, **kwargs)
                finally:
                    internal_parse_seconds += time.perf_counter() - t
                input_equal = actual.model_dump(mode='json') == parsed.model_dump(mode='json')
                return actual
            normalizer.parse = measured_parse
            start = time.perf_counter()
            try:
                document = normalizer.normalize(raw, input_completeness=scenario['input_completeness'],
                    source_kind=scenario['configuration_source'], format=scenario['source_format'],
                    platform=scenario['platform_assumed'].lower(), source_file=config_path.name)
            finally:
                normalizer.parse = original_parse
            normalization_wall = time.perf_counter() - start
            assert input_equal, 'The actual normalizer parser output differs from the independently captured output'
            context = context_from_scenario(scenario)
            start = time.perf_counter()
            report = audit_configuration(document, profile_level=scenario['profile_level'],
                                         include_lower=True, context=context)
            audit_seconds = time.perf_counter() - start
            assert len(report.findings) == len({f.check_id for f in report.findings}) == 178

            # Oracle files are accessed only after the producer has completed.
            expected = json.loads((CORPUS / entry['oracle']).read_text(encoding='utf-8'))
            ps = compare_oracle(expected['facts_semantic_oracle'], parsed, document, 'parse')
            ns = compare_oracle(expected['facts_semantic_oracle'], parsed, document, 'normalize')
            for stage, rows in [('parse', ps), ('normalize', ns)]:
                for row in rows:
                    row.update(lab=lab, stage=stage, scenario=scenario['scenario'])
            ars = audit_rows(expected, report, document, lab, scenario)
            compatibility = consumer_compatibility(document)
            # Masking is expected; disappearance of an otherwise comparable value is a loss.
            losses = [{'oracle_key': p['oracle_key'], 'parse_status': p['status'], 'normalize_status': n['status']}
                      for p, n in zip(ps, ns) if p['status'] == 'CORRECT'
                      and n['status'] in ('MISSING', 'INCORRECT', 'EXTRACTION_FALSE_POSITIVE')]
            target = OUT / lab
            write_json(target / 'parsed.json', parsed)
            write_json(target / 'normalized.json', document)
            write_json(target / 'audit.json', report)
            write_json(target / 'semantic_comparisons.json', {'parse': ps, 'normalization': ns})
            write_json(target / 'audit_comparison.json', ars)
            write_json(target / 'diagnostics.json', {
                'format_detected': parsed.format, 'format_declared': scenario['source_format'],
                'actual_normalizer_parser_matches_captured_output': input_equal,
                'normalization_issues': document.issues, 'consumer_path_incompatibilities': compatibility,
                'information_losses': losses,
                'interpretation': 'Native XML values may be semantically present while incompatible with the existing audit consumer.'})
            write_json(target / 'context_mapping.json', {
                'mapped': context, 'parameters': {'platform': scenario['platform_assumed'].lower(),
                    'source': scenario['configuration_source'], 'completeness': scenario['input_completeness'],
                    'format': scenario['source_format'], 'profile_level': scenario['profile_level'], 'include_lower': True},
                'unmapped': {'expected_ntp_and_syslog_hosts_external_to_device':
                            scenario['business_context']['expected_ntp_and_syslog_hosts_external_to_device'],
                            'boot_reachability_evidence': scenario['business_context']['boot_reachability_evidence']},
                'notes': ['No equivalent host-external boolean exists in BusinessContext; configured addresses remain the source.',
                          'No observation, boot evidence or assumed software version is manufactured.',
                          'OOB interface and approved subnet are scenario declarations, not measured network isolation.']})
            write_csv(target / 'parsing_comparison.csv', ps)
            write_csv(target / 'normalization_comparison.csv', ns)
            write_csv(target / 'audit_comparison.csv', ars)
            parse_rows.extend(ps); normalized_rows.extend(ns); compared_audits.extend(ars)
            labs.append({'lab': lab, 'scenario': scenario['scenario'], 'format': parsed.format,
                         'parsed_fact_count': len(parsed.facts), 'normalized_fact_count': len(document.facts),
                         'expected_facts': len(ps), 'parse_counts': dict(Counter(r['status'] for r in ps)),
                         'normalization_counts': dict(Counter(r['status'] for r in ns)),
                         'normalization_information_losses': len(losses),
                         'consumer_path_incompatibilities': len(compatibility),
                         'catalog_findings': len(report.findings), 'audit_counts': report.counts,
                         'verdict_comparisons': dict(Counter(r['comparison'] for r in ars)),
                         'timings_seconds': {'parse': parse_seconds,
                            'normalization_net': max(0, normalization_wall - internal_parse_seconds),
                            'normalizer_internal_parse': internal_parse_seconds,
                            'normalization_wall_including_reparse': normalization_wall, 'audit': audit_seconds,
                            'total_measured_stage_calls': parse_seconds + normalization_wall + audit_seconds,
                            'deduplicated_stage_sum_calculated':
                            parse_seconds + max(0, normalization_wall - internal_parse_seconds) + audit_seconds}})
            print(lab, 'facts', len(ps), 'audit', dict(Counter(r['comparison'] for r in ars)))
        except Exception as exc:
            diagnostic = {'lab': lab, 'scenario': scenario['scenario'], 'status': 'BLOCKED',
                          'error_type': type(exc).__name__,
                          'note': 'No raw exception/configuration serialized; remaining LABs continue.'}
            write_json(OUT / lab / 'execution_error.json', diagnostic)
            labs.append(diagnostic)
            print(lab, 'BLOCKED', type(exc).__name__)
    write_csv(OUT / 'parsing_comparison.csv', parse_rows)
    write_csv(OUT / 'normalization_comparison.csv', normalized_rows)
    write_csv(OUT / 'audit_comparison.csv', compared_audits)
    confusion = {key: {value: 0 for value in ('PASS', 'FAIL', 'NEEDS_REVIEW', 'NOT_APPLICABLE')}
                 for key in ('PASS', 'FAIL', 'NEEDS_REVIEW', 'NOT_APPLICABLE')}
    for row in compared_audits:
        confusion[row['expected']][row['observed']] += 1
    complete_run = len(compared_audits) == 85 and len({r['cis_id'] for r in compared_audits}) == 18
    summary = {'status': 'EXECUTED_PENDING_ADJUDICATION' if complete_run else 'EXECUTED_PARTIAL', 'labs': labs,
               'independent_verdict_expectations': len(compared_audits), 'distinct_controls': 18,
               'unannotated_catalog_results_excluded_from_accuracy': 6 * 178 - len(compared_audits),
               'expected_semantic_facts': len(parse_rows),
               'parse_counts': dict(Counter(r['status'] for r in parse_rows)),
               'normalization_counts': dict(Counter(r['status'] for r in normalized_rows)),
               'audit_raw_comparisons': dict(Counter(r['comparison'] for r in compared_audits)),
               'confusion_matrix_rows_expected_columns_observed': confusion,
               'notes': ['Raw verdict-label comparisons pending normative/evidence adjudication.',
                         'No expected file was supplied to a producer.',
                         'No inheritance is reimplemented by the comparison adapter.',
                         'Single observations; not a statistical performance benchmark.',
                         'Native values and audit-consumer compatibility are separate checks.',
                         'Normalization reparses unchanged raw input; the wrapper times and returns the genuine result.']}
    write_json(OUT / 'summary.json', summary)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', action='store_true')
    args = parser.parse_args()
    if args.run:
        run()
    else:
        print('Use --run after the independent corpus preflight. No application execution otherwise.')


if __name__ == '__main__':
    main()
