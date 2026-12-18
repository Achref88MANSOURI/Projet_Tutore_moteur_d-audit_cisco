"""V2.0.1 independent counterexamples, run through the public operation."""
import json
from pathlib import Path

import pytest

from huawei import analyze_configuration

CASES = json.loads((Path(__file__).resolve().parents[2]/
                    'huawei/validation/FINAL_VALIDATION/V2_0_1/NEW_TEST_CASES.json').read_text(encoding='utf8'))


@pytest.mark.parametrize('case',CASES)
def test_security_property(case):
    sample = CASES[case]
    op = analyze_configuration(sample['configuration'])
    report = op.audit
    results = {f['check_id']:f for f in report.findings}
    errors = {e['check_id'] for e in report.technical_errors}
    for cid,expected in sample['expected'].items():
        if expected=='ERROR':
            assert cid in errors and cid not in results
        else:
            assert cid not in errors and results[cid]['status']==expected
            assert not op.normalized['coverage']['line_status'].get('unknown')
            assert not op.normalized['coverage']['line_status'].get('invalid')
    assert 'NOT_VERIFIABLE' not in report.model_dump_json()
    for finding in report.findings:
        for evidence in finding['evidence']:
            ref = evidence['observed_value']
            statement = op.normalized['parsed']['statements'][int(evidence['json_pointer'].split('/')[-1])]
            _,section,number=ref['fact_pointer'].split('/')
            fact=op.normalized[section][int(number)]
            assert statement['command']==ref['syntax_key']
            assert statement['line']==ref['line'] and ref['line'] in fact['lines']
            assert fact['key']==ref['semantic_key']==ref['key']
            assert ref['origin'] and ref['transformation']
    if case.startswith('ntp-repeat-'):
        assert {3,4} <= {e['observed_value']['line'] for e in results['MP-31']['evidence']}
    if case in ('route-default','route-any','route-union','route-shadow','route-range'):
        count=results['CP-24']['objects'][0]['observed']['accepted']
        assert count=={'route-default':1,'route-any':8589934591,'route-union':8589934591,
                       'route-shadow':0,'route-range':510}[case]


def test_crypto_conflict_and_identical_provenance():
    for name in ('cipher-conflict','cipher-reverse','cipher-repeat'):
        op=analyze_configuration(CASES[name]['configuration'])
        value=op.normalized['semantic_resolution']['ssh_cipher']
        assert value['lines']==[3,4]
        assert value['origin']==('explicit' if name=='cipher-repeat' else 'conflict')


def test_named_dual_ntp_references_and_family():
    text = ('sysname Dual\nntp-service unicast-server 192.0.2.8\n'
            'ntp-service access peer ipv6 acl6-name V6 acl-name V4\n'
            'acl ipv6 name V6 number 2300\n rule 5 permit source 2001:db8:: 32\n rule 99 deny\n'
            'acl name V4 number 2300\n rule 99 deny\n rule 5 permit source 192.0.2.0 0.0.0.255\n')
    op=analyze_configuration(text)
    refs=[f for f in op.normalized['facts'] if f['key'].startswith('v1_ntp_dual_')]
    assert len(refs)==2 and {f['value']['target_line'] for f in refs}=={4,7}
    assert next(f['status'] for f in op.audit.findings if f['check_id']=='MP-31')=='PASS'
