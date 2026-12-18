"""Blocking IOS 15 orchestration properties. All inputs are synthetic."""
from hashlib import sha256
from itertools import permutations

import pytest

from audit.cis import CISEvaluatorRegistry
from schemas.operational_evidence_v1 import CommandTarget, EvidenceNeed
from show_parsers.needs import aggregate_needs
from web_analysis import analyze_request, validate_public_response

CFG = """version 15.4
hostname R1
interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.0
 ip verify unicast source reachable-via rx
!
ip access-list standard ADMIN
 permit host 192.0.2.4
line vty 0 4
 access-class ADMIN in
!
no cdp run
ip ssh version 2
end
"""
DEPENDENT = set('1.1.5 1.2.8 1.2.11 2.1.1.1.3 2.1.1.1.4 2.1.1.1.5 2.1.1.2 2.1.2 2.1.3 2.2.1 2.2.3 2.2.5 3.1.1'.split())
CTX = dict(snapshot_id=sha256(CFG.encode()).hexdigest(), external_interfaces=['GigabitEthernet0/0'],
           high_risk_interfaces=[], interface_classification_complete=True)


def capture(command, output):
    return dict(command=command, output=output, declared_completeness='complete')


GOOD = capture('show version', 'Cisco IOS Software, C2900 Software, Version 15.4(3)M8, RELEASE SOFTWARE')
STALE = dict(GOOD, output=GOOD['output'].replace('15.4', '15.5'))
SSH = capture('show ip ssh', 'SSH Enabled - version 2.0\nAuthentication timeout: 60 secs; Authentication retries: 3')
LINES = capture('show line', 'Tty Typ Tx/Rx A Modem Roty AccO AccI Uses\n0 CTY - - - - - 0\n1 VTY - - - - - 0')


def run(*observations, context=None, cfg=CFG, mode='enriched', error=False):
    r = analyze_request(dict(configuration=cfg, audit_mode=mode, os_family='ios',
                             input_completeness='complete', show_outputs=list(observations),
                             security_context=context), official=False)
    validate_public_response(r, audit_mode=mode)
    if mode == 'enriched':
        assert len(r.audit.findings) == 90
        assert any(n.reason_code == 'INTERNAL_ERROR' for n in r.operational_evidence.needs) == error
    return r


def fs(r):
    return {f.check_id[4:]: f for f in r.audit.findings}


def needs(r, cid):
    return {n.reason_code for n in r.operational_evidence.needs if cid in n.controls}


def active(r):
    return {n.target.command for n in r.operational_evidence.needs if n.target}


def test_or01_06_07_08_09_12_19_23_cycle():
    initial = run()
    stale = run(STALE)
    for cid in DEPENDENT:
        f = fs(stale)[cid]
        assert (f.status.value, f.review_reason, f.operational_sources) == (
            'NEEDS_REVIEW', 'SOURCE_CONFLICT', ('capture-1',)), cid
    assert not active(stale)
    assert needs(stale, '3.1.4') == {'CONTEXT_REQUIRED', 'SOURCE_CONFLICT'}
    assert fs(stale)['3.1.4'].applicability == 'APPLICABILITY_UNKNOWN'
    scoped = run(STALE, context=CTX)
    assert not active(scoped)
    f = fs(scoped)['3.1.4']
    assert (f.status.value, f.applicability) == ('NEEDS_REVIEW', 'APPLICABLE')
    assert needs(scoped, '3.1.4') == {'SOURCE_CONFLICT'}
    fixed = run(GOOD, context=CTX)
    assert {'show line', 'show ip ssh'} <= active(fixed)
    assert fs(fixed)['3.1.4'].status.value == 'PASS'
    done = run(GOOD, SSH, LINES, context=CTX)
    repeat = run(GOOD, SSH, LINES, context=CTX)
    assert not {'show line', 'show ip ssh'} & active(done)
    assert done.audit.findings == repeat.audit.findings
    assert done.operational_evidence.needs == repeat.operational_evidence.needs
    for r in (initial, stale, scoped, fixed, done, repeat):
        assert r.normalized == initial.normalized
        for cid, f in fs(r).items():
            if f.status.value == 'NEEDS_REVIEW' and f.execution_status == 'EXECUTED':
                assert f.review_reason and needs(r, cid)


def test_or02_03_04_rejected_platform():
    for captures, diagnostic in [([GOOD, GOOD], 'DUPLICATE'),
                                 ([dict(GOOD, output='OTHER#show version\n'+GOOD['output'])], 'DEVICE_MISMATCH')]:
        r = run(*captures)
        for cid in DEPENDENT | {'3.1.4'}:
            f = fs(r)[cid]
            assert f.status.value == 'NEEDS_REVIEW' and f.review_reason != 'SOURCE_CONFLICT'
            assert diagnostic in f.reason and len(f.operational_sources) == len(captures)
    base = run()
    for output, status in [('% Invalid input', 'INVALID'), ('unrecognized format', 'UNSUPPORTED')]:
        r = run(capture('show version', output))
        c, = r.operational_evidence.captures
        assert c.result.status == status and not c.result.fields
        assert all(not f.operational_sources for f in r.audit.findings if f.status.value == 'PASS')
        assert [(f.status, f.applicability) for f in r.audit.findings] == [
            (f.status, f.applicability) for f in base.audit.findings]


def test_or05_21_provenance():
    results = []
    for caps in permutations((STALE, GOOD, SSH)):
        r = run(*caps)
        ids = {c.capture_id for c in r.operational_evidence.captures if c.target.command == 'show version'}
        assert len(ids) == 2
        for cid in DEPENDENT | {'3.1.4'}:
            assert set(fs(r)[cid].operational_sources) == ids
        results.append(([(f.status, f.applicability, f.review_reason) for f in r.audit.findings],
                        r.operational_evidence.needs))
    assert all(result == results[0] for result in results)


def test_or10_11_22_locality():
    r = run(GOOD, dict(SSH, output=SSH['output'].replace('2.0', '1.5')),
            capture('show cdp', 'Global CDP information:\n Sending CDP packets every 60 seconds\n Sending a holdtime value of 180 seconds'),
            capture('show logging', 'Syslog logging: enabled\nConsole logging: disabled\nTrap logging: disabled'))
    for cid in ('2.1.1.2', '2.1.2'):
        assert needs(r, cid) == {'SOURCE_CONFLICT'}
    assert not {'show cdp', 'show ip ssh', 'show logging'} & active(r)
    assert fs(r)['2.1.1.1.4'].status.value == fs(r)['2.2.1'].status.value == 'PASS'
    for cid in ('1.2.4', '1.2.5', '2.2.5'):
        assert needs(r, cid) == {'EVIDENCE_INSUFFICIENT'}
    assert 'show version' not in active(r)

def test_or14_semantic_mutations():
    r = run(STALE)
    b = r.operational_evidence
    need = next(n for n in b.needs if n.reason_code == 'SOURCE_CONFLICT')
    for update in [dict(controls=('1.99.99',)), dict(controls=('3.2.2',)), dict(controls=('1.2.4',)),
                   dict(reason_code='CAPTURE_REQUIRED', controls=('1.1.5',), required_fields=('timeout',),
                        target=CommandTarget(command='show line')),
                   dict(reason_code='CAPTURE_REQUIRED', controls=('1.1.5',), required_fields=('tty_inventory',),
                        target=CommandTarget(command='show line'))]:
        mutated = need.model_copy(update=update)
        with pytest.raises(ValueError):
            validate_public_response(r.model_copy(update={
                'operational_evidence': b.model_copy(update={'needs': (*b.needs, mutated)})}))
    with pytest.raises(ValueError):
        validate_public_response(r.model_copy(update={'operational_evidence': b.model_copy(update={'needs': ()})}))


def test_or15_configured_mode():
    r = run(mode='configuration_only')
    assert len(fs(r)) == 88 and r.operational_evidence is None
    assert all(not f.review_reason for f in r.audit.findings)


def test_or16_17_transport():
    def need(cid, field):
        return EvidenceNeed(reason_code='CAPTURE_REQUIRED', target=CommandTarget(command='show ip ssh'),
                            required_fields=(field,), controls=(cid,))
    one, two = need('2.1.1.1.4', 'timeout'), need('2.1.1.1.5', 'retries')
    merged, = aggregate_needs((one, two, one))
    assert merged.controls == ('2.1.1.1.4','2.1.1.1.5') and set(merged.required_fields) == {'timeout','retries'}
    saturated = run(*([GOOD] * 16))
    assert 'CONTEXT_REQUIRED' in needs(saturated, '3.1.4')
    r = run(*([capture('show cdp', '% Invalid input')] * 16))
    assert 'RESOURCE_LIMIT' in needs(r, '1.2.8') and 'show line' not in active(r)


def test_or18_exception(monkeypatch):
    orig = CISEvaluatorRegistry.get
    def broken(*args):
        raise RuntimeError('PRIVATE_CANARY')
    monkeypatch.setattr(CISEvaluatorRegistry, 'get', lambda registry, cid:
                        broken if cid == '1.1.5' else orig(registry, cid))
    r = run(STALE, error=True)
    assert needs(r, '1.1.5') == {'INTERNAL_ERROR'}
    assert 'PRIVATE_CANARY' not in r.model_dump_json()
