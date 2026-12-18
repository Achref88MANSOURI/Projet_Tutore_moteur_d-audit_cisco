import copy
import json
from pathlib import Path

import pytest

from ios15_policy_cases import BASE, FIELDS, cases, request
from schemas.ios15_policy import SecurityPolicy


@pytest.mark.parametrize('value', [
    ['::1'], ['invalid'], ['10.0.0.1/24'], ['10.1.1.1', '10.1.1.1/32'],
    [True], [1], ['10.0.0.0/255.0.0.0'], '10.1.2.3', ['10.0.0.0/8'] * 129,
])
def test_strict(value):
    with pytest.raises(ValueError):
        SecurityPolicy.model_validate({FIELDS[0]: dict(values=value, complete=True)})


def test_model():
    q = request()
    p = SecurityPolicy.model_validate(q['security_policy'])
    from schemas.operational_evidence_v1 import SecurityContext
    context = SecurityContext.model_validate(q['security_context'])
    p.bind(BASE, context)
    with pytest.raises(ValueError):
        p.bind(BASE + '\n', context)
    for bad in ({'unknown': 1}, {'version':'2'}, {FIELDS[1]:dict(values=[], complete=1)},
                {FIELDS[3]:dict(values=['a.example'],complete=True)},
                {FIELDS[4]:dict(values=['unknown'],complete=True)}):
        with pytest.raises(ValueError):
            SecurityPolicy.model_validate(bad)
    for v in ({}, {FIELDS[1]:None}, {FIELDS[2]:dict(values=[], complete=False)}):
        assert SecurityPolicy.model_validate(v).supplied() == v
    with pytest.raises(ValueError):
        p.bind(BASE, context.model_copy(update={'snmp_notifications_required':False}))


def test_border():
    from audit.resolvers.policy_scope import border
    from parser.policy_coverage import qualify
    from schemas.operational_evidence_v1 import SecurityContext
    from web_analysis import analyze_request
    requests = cases()
    for k, _, expected, *_ in json.loads(Path(__file__).with_name('ios15_policy_oracle.json').read_text())['cases']:
        if not k.startswith('A') or k == 'A08':
            continue
        q = requests[k]
        q.pop('security_policy')
        doc = analyze_request(q).normalized
        context = SecurityContext.model_validate(q['security_context'])
        actual = border(doc, qualify(q['configuration'], doc), context, q['input_completeness']=='complete')
        assert actual[0] == expected, k


@pytest.mark.parametrize('key', ['A01','B02','C17','C02','D09','D02','E02','F03','F11'])
def test_predicates(key):
    from audit.ios15_policy import evaluate
    from parser.policy_coverage import qualify
    from web_analysis import analyze_request
    q = cases()[key]
    policy = SecurityPolicy.model_validate(q.pop('security_policy'))
    r = analyze_request(q)
    cp = evaluate(r.normalized, policy, r.operational_evidence, r.audit, qualify(q['configuration'],r.normalized))
    got = {row.control_id:row.reason for row in cp.results}
    if key=='A01':
        assert all(row.status=='PASS' for row in cp.results)
    for k,ids,reason,*_ in json.loads(Path(__file__).with_name('ios15_policy_oracle.json').read_text())['cases']:
        if k==key:
            assert all(got[i]==reason for i in ids.split())


def test_transaction_semantics():
    from web_analysis import (AnalysisResponse, analyze_request, validate_public_response,
                              validate_request, AnalysisInputError)
    from cis_operation import analyze
    q = request()
    original = validate_request(q)
    response = analyze_request(q)
    data = response.model_dump(mode='json')
    validate_public_response(AnalysisResponse.model_validate_json(json.dumps(data)), policy_request=original)
    other = analyze(BASE, **{k:v for k,v in q.items() if k!='configuration'})
    assert other.contextual_policy.results == response.contextual_policy.results
    assert data['audit']['scope']['manual_controls'] == 3
    for path, value in [
        ('results/0/evaluation_id','X'), ('results/0/control_id','1.2.4'),
        ('results/0',data['contextual_policy']['results'][1]), ('snapshot_id','a'*64),
        ('results/0/configuration_proofs',['/bad']), ('results/0/operational_sources',['unknown']),
        ('results/0/context_fields',['authorized_vty_sources']), ('results/0/status','FAIL'),
        ('needs/0/reason','MISSING'), ('security_policy/authorized_vty_sources/complete',False),
        ('audit/counts/PASS',data['audit']['counts']['PASS']+1), ('operation_id','a'*32),
        ('results/0/configuration_proofs',['/system/password']),
    ]:
        mutated = copy.deepcopy(data)
        parent = mutated if path.startswith('audit/') else mutated['contextual_policy']
        *keys, last = path.split('/')
        for key in keys:
            parent = parent[int(key) if key.isnumeric() else key]
        parent[int(last) if last.isnumeric() else last] = value
        with pytest.raises(ValueError):
            validate_public_response(AnalysisResponse.model_validate_json(json.dumps(mutated)), policy_request=original)
    for override in (dict(security_policy=None),dict(audit_mode='configuration_only'),
                     dict(os_family='iosxe'), dict(security_context=None),dict(configuration=BASE+' '),
                     dict(contextual_policy=data['contextual_policy'])):
        with pytest.raises(AnalysisInputError):
            validate_request({**q,**override})
    q.pop('security_policy')
    legacy = analyze_request(q).model_dump(mode='json')
    assert 'contextual_policy' not in legacy
    assert data['normalized']==legacy['normalized'] and data['audit']==legacy['audit']

