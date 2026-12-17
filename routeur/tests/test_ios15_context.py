"""Synthetic IOS 15 demo. Run as a module with PYTHONPATH=. to refresh compact results."""
from hashlib import sha256
import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from schemas.operational_evidence_v1 import SecurityContext
from show_parsers.transaction import ContextError
from web_analysis import AnalysisResponse, analyze_request, validate_public_response, validate_request

ROOT = Path(__file__).parent / 'fixtures' / 'ios15_context'
CFG = (ROOT / 'demo.cfg').read_text(encoding='utf-8')
WAN, LAN = 'GigabitEthernet0/0', 'GigabitEthernet0/1'
IDS = ('1.5.1', '1.5.7', '3.1.4', '3.2.2')


def context(name):
    return json.loads((ROOT / (name + '.json')).read_text(encoding='utf-8'))


def capture(command, filename):
    return dict(command=command, output=(ROOT / filename).read_text(encoding='utf-8'),
                declared_completeness='complete')


AGENT = capture('show snmp', 'show-snmp.txt')
HOST = capture('show snmp host', 'show-snmp-host.txt')
DISABLED = capture('show snmp', 'show-snmp-disabled.txt')


def analyze(ctx=None, cfg=CFG, captures=(), completeness='complete'):
    result = analyze_request(dict(configuration=cfg, os_family='ios', audit_mode='enriched',
                                  input_completeness=completeness, security_context=ctx,
                                  show_outputs=list(captures)))
    validate_public_response(AnalysisResponse.model_validate_json(result.model_dump_json()), audit_mode='enriched')
    return result


def findings(result):
    return {f.check_id[4:]: f for f in result.audit.findings}


def digest(value):
    return sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()


def project(result):
    return {cid: dict(status=f.status.value, applicability=f.applicability, reason=f.reason,
                      pointers=[p.json_pointer for p in f.evidence], captures=list(f.operational_sources))
            for cid, f in findings(result).items() if cid in IDS}


def scenarios():
    yield 'initial', analyze()
    for name in ('wan', 'risk', 'partial', 'none'):
        yield name, analyze(context(name), captures=(AGENT, HOST))
    yield 'disabled', analyze(context('none'), captures=(DISABLED,))


def test_demo_and_invariants():
    results = dict(scenarios())
    initial = results['initial']
    assert digest(initial.normalized) == '183497852a28bf67c11c2931e66772958a5ecb924ddada7edf6985a430f4e035'
    assert digest([(f.check_id, f.status.value, f.applicability) for f in initial.audit.findings]) == (
        'd33c80b9c3a55f03c1a2ee75e9d40b069d07578f48fad62f05caf06796dc1eb1')
    expected = {
        'initial': ('NEEDS_REVIEW',) * 3,
        'wan': ('NOT_APPLICABLE', 'PASS', 'PASS'),
        'risk': ('NOT_APPLICABLE', 'PASS', 'FAIL'),
        'partial': ('NEEDS_REVIEW',) * 3,
        'none': ('FAIL', 'NOT_APPLICABLE', 'NOT_APPLICABLE'),
        'disabled': ('PASS', 'NOT_APPLICABLE', 'NOT_APPLICABLE'),
    }
    for name, result in results.items():
        assert result.normalized == initial.normalized
        assert result.audit.scope == initial.audit.scope
        rows = findings(result)
        assert tuple(rows[c].status.value for c in IDS) == (*expected[name], 'NEEDS_REVIEW')
        assert rows['3.2.2'].execution_status == 'MANUAL'
        assert 'DEMO_ONLY' not in result.model_dump_json()
        if name not in ('initial', 'disabled'):
            assert [v for k, v in rows.items() if k not in IDS] == [
                v for k, v in findings(results['partial']).items() if k not in IDS]
    needs = initial.operational_evidence.needs
    fields = {key for n in needs if n.reason_code == 'CONTEXT_REQUIRED' for key in n.required_fields}
    assert fields == set(SecurityContext.model_fields) - {'snapshot_id'}
    assert 'IPv4 target count: 1.' in findings(results['wan'])['3.1.4'].reason
    assert {name: project(r) for name, r in results.items()} == json.loads(
        (ROOT / 'results.json').read_text(encoding='utf-8'))


@pytest.mark.parametrize('replacement,status', [
    ('any', 'FAIL'), ('unsupported', 'NEEDS_REVIEW'), ('rx', 'PASS'),
])
def test_modes_and_coverage(replacement, status):
    cfg = CFG.replace('via rx', 'via ' + replacement)
    ctx = dict(context('wan'), snapshot_id=sha256(cfg.encode()).hexdigest())
    assert findings(analyze(ctx, cfg))['3.1.4'].status.value == status


def test_partial_and_superset():
    result = analyze(context('wan'), completeness='partial')
    assert findings(result)['3.1.4'].status.value == 'NEEDS_REVIEW'
    assert findings(result)['1.5.7'].status.value == 'NEEDS_REVIEW'
    strict = CFG.replace(' description LAN', ' ip verify unicast source reachable-via rx')
    partial = dict(context('partial'), snapshot_id=sha256(strict.encode()).hexdigest())
    assert findings(analyze(partial, strict))['3.1.4'].status.value == 'PASS'
    bad = strict.replace('198.51.100.1', 'invalid')
    assert findings(analyze(cfg=bad))['3.1.4'].status.value == 'NEEDS_REVIEW'
    assert findings(analyze(context('wan')))['1.5.7'].status.value == 'NEEDS_REVIEW'
    loose = dict(context('risk'), external_interfaces=None)
    assert findings(analyze(loose))['3.1.4'].status.value == 'FAIL'


def test_reject_invalid_context():
    with pytest.raises(ValidationError):
        SecurityContext(**dict(context('wan'), external_interfaces=[WAN, WAN.lower()]))
    with pytest.raises(ValidationError):
        SecurityContext(**dict(context('wan'), high_risk_interfaces=None))
    with pytest.raises(ContextError):
        analyze(dict(context('wan'), external_interfaces=['GigabitEthernet0/9']))
    with pytest.raises(ContextError):
        analyze(context('wan'), CFG.replace('DEMO', 'CHANGED'))
    with pytest.raises(ContextError):
        analyze(dict(context('wan'), snapshot_id=None))
    with pytest.raises(ValueError):
        validate_request(dict(configuration=CFG, os_family='iosxe', benchmark='CIS_IOS_XE_17_V2_2_2',
                              audit_mode='enriched', security_context=context('wan')))


if __name__ == '__main__':
    output = {name: project(result) for name, result in scenarios()}
    (ROOT / 'results.json').write_text(json.dumps(output, indent=2) + '\n', encoding='utf-8')
