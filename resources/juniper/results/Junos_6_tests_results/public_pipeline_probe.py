"""Run real public Junos transactions with scenario data only, then inspect oracles."""
import json
from pathlib import Path
import re
import sys
from time import perf_counter

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE / 'routeur'))
from juniper.operation import analyze_request, validate_response
from validation_runner import register_secrets, safe


def main():
    corpus = BASE / 'Junos_6_tests'
    out = Path(__file__).resolve().parent
    records = []
    for number, item in enumerate(json.loads((corpus / 'manifest.json').read_text(encoding='utf-8')), 1):
        folder = corpus / item['scenario']
        scenario = json.loads((folder / 'scenario.json').read_text(encoding='utf-8'))
        raw = (corpus / item['config']).read_text(encoding='utf-8')
        context = scenario['business_context']
        payload = {
            'configuration': raw, 'os_family': 'junos', 'benchmark': 'CIS_JUNIPER_OS_V2_1_0',
            'profile_level': scenario['profile_level'], 'include_lower': True,
            'configuration_source': scenario['configuration_source'],
            'input_completeness': scenario['input_completeness'], 'source_format': scenario['source_format'],
            'platform': scenario['platform_assumed'].lower(), 'audit_mode': 'configuration_only',
            'business_context': {'role': context['device_role'],
                                 'oob_management_interfaces': [context['management_interface']],
                                 'approved_management_networks': [context['management_subnet']]},
        }
        start = perf_counter()
        response = analyze_request(payload)
        elapsed = perf_counter() - start
        validate_response(response, audit_mode='configuration_only', benchmark=payload['benchmark'])
        assert len(response.audit.findings) == 178
        # Never serialize the input payload. The public response is already masked;
        # additionally verify all nontrivial raw password/key literals before writing.
        text = response.model_dump_json(indent=2)
        secrets = []
        for match in re.finditer(r'(?:encrypted-password|authentication-key)\s+(?:"([^"]+)"|([^\s;]+))', raw):
            secrets.append(match[1] or match[2])
        secrets.extend(re.findall(r'<encrypted-password>([^<]+)</encrypted-password>', raw))
        assert not any(value in text for value in secrets if len(value) >= 8), 'Credential leak: do not serialize'
        register_secrets(raw)
        # A credential may also occur in a noncredential field (the XML corpus
        # reuses its community as hostname). Mask the export copy across fields.
        exported = safe(response.model_dump(mode='json'))
        target = out / f'LAB-{number:02}'
        target.mkdir(exist_ok=True)
        (target / 'public_response.json').write_text(json.dumps(exported, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        # Expected findings are first read AFTER completing the producing transaction.
        oracle = json.loads((folder / 'expected.json').read_text(encoding='utf-8'))
        observed = {f.check_id.removeprefix('CIS-'): f for f in response.audit.findings}
        comparisons = [{'cis_id': row['cis_id'], 'expected': row['expected'],
                        'observed': observed[row['cis_id']].status.value,
                        'reason': observed[row['cis_id']].reason,
                        'evidence': [e.model_dump(mode='json') for e in observed[row['cis_id']].evidence]}
                       for row in oracle['expected_findings']]
        records.append({'lab': f'LAB-{number:02}', 'scenario': item['scenario'],
                        'seconds_single_observation': elapsed,
                        'counts': response.audit.counts, 'comparisons': comparisons,
                        'issues': response.normalized['issues']})
        mismatches = [(r['cis_id'], r['expected'], r['observed']) for r in comparisons if r['expected'] != r['observed']]
        print(f'LAB-{number:02}: 178 findings; mismatches={mismatches}')
    (out / 'public_pipeline_results.json').write_text(json.dumps(safe(records), ensure_ascii=True, indent=2) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
