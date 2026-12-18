"""Acceptance oracles independent of the historical HTTP drivers."""
from types import SimpleNamespace
from itertools import product
from hashlib import sha256

from ios15_characterize import CFG, HOST, OFF, ON, cap
from web_analysis import AnalysisResponse, analyze_request, validate_public_response

from schemas.operational_evidence_v1 import CommandTarget, EvidenceNeed, SecurityContext
from show_parsers.needs import aggregate_needs, evidence_needs


def test_compatible_needs_and_limits():
    target = CommandTarget(command='show snmp')
    def request(cid, field, condition=None):
        return EvidenceNeed(reason_code='CAPTURE_REQUIRED', controls=(cid,), required_fields=(field,),
                            target=target, condition=condition)
    reasons = {cid: EvidenceNeed(controls=(cid,), reason_code=code) for cid, code in
               [('1.5.1', 'SOURCE_CONFLICT'), ('3.1.4', 'INVENTORY_INCOMPLETE')]}
    needs = evidence_needs(SimpleNamespace(findings=[], scope=None), SecurityContext(), reasons)
    assert needs == tuple(reasons.values())
    inputs = [request('1.5.1', 'a'), request('1.5.2', 'b'), request('1.5.1', 'a'),
              request('1.5.2', 'b', 'complete_inventory_required'), *needs]
    merged = aggregate_needs(inputs)
    assert len(merged) == 4 and merged[0].required_fields == ('a', 'b')
    assert merged[0].controls == ('1.5.1', '1.5.2')
    assert all(EvidenceNeed.model_validate_json(n.model_dump_json()) == n for n in merged)
    full = [SimpleNamespace(target=CommandTarget(command='show version'))] * 16
    assert aggregate_needs(inputs, full)[-1].reason_code == 'RESOURCE_LIMIT'
    many = [EvidenceNeed(reason_code='SOURCE_CONFLICT', controls=('3.1.4',),
                         required_fields=(f'f{i}',)) for i in range(129)]
    bounded = aggregate_needs(many)
    assert len(bounded) == 128 and bounded[-1].reason_code == 'RESOURCE_LIMIT'


def run(ctx=None, captures=(), cfg=CFG, completeness='complete'):
    r = analyze_request(dict(configuration=cfg, input_completeness=completeness,
                             audit_mode='enriched', security_context=ctx, show_outputs=list(captures)))
    validate_public_response(AnalysisResponse.model_validate_json(r.model_dump_json()), audit_mode='enriched')
    findings = {f.check_id[4:]: f for f in r.audit.findings}
    assert len(findings) == len(r.audit.findings) == 90
    assert {k for k,f in findings.items() if f.execution_status == 'MANUAL'} == {'3.1.2', '3.2.1', '3.2.2'}
    assert not any(n.reason_code == 'INTERNAL_ERROR' for n in r.operational_evidence.needs)
    return r, findings


def test_nine_business_answers():
    first = None
    for global_need, notifications in product((True, False, None), repeat=2):
        ctx = dict(snmp_required=global_need, snmp_notifications_required=notifications)
        r, fs = run(ctx, [cap(' community', OFF)])
        if first is None:
            first = r
        assert first.normalized == r.normalized
        assert [f for f in first.audit.findings if f.check_id not in ('CIS-1.5.1','CIS-1.5.7')] == [
            f for f in r.audit.findings if f.check_id not in ('CIS-1.5.1','CIS-1.5.7')]
        echo = r.operational_evidence.security_context
        assert (echo.snmp_required, echo.snmp_notifications_required) == (global_need, notifications)
        conflict = global_need is False and notifications is True
        disable = fs['1.5.1']
        expected = ('NEEDS_REVIEW' if conflict else 'NOT_APPLICABLE' if global_need or notifications
                    else 'PASS' if global_need is False else 'NEEDS_REVIEW')
        assert disable.status.value == expected
        assert disable.operational_sources == (('capture-1',) if expected == 'PASS' else ())
        host = fs['1.5.7']
        assert host.status.value == ('NOT_APPLICABLE' if notifications is False else 'NEEDS_REVIEW')
        assert host.applicability == ('APPLICABILITY_UNKNOWN' if notifications is None or conflict
                                      else 'APPLICABLE' if notifications else 'NOT_APPLICABLE')
        if conflict:
            assert host.review_reason == disable.review_reason == 'CONTEXT_REQUIRED'
        for cid in ('1.5.2','1.5.3'):
            assert fs[cid].status.value == 'NEEDS_REVIEW'
            assert fs[cid].review_reason == 'INVENTORY_INCOMPLETE'
        assert not any(n.target and n.target.command in ('show snmp', 'show snmp community')
                       for n in r.operational_evidence.needs)


def test_conflicting_agents_and_inactive_community():
    ctx = dict(snmp_required=False)
    for captures in ([cap('', ON), cap(' community', OFF)], [cap(' community', OFF), cap('', ON)]):
        r, fs = run(ctx, captures)
        for cid in ('1.5.1','1.5.6','1.5.8','1.5.10'):
            assert fs[cid].review_reason == 'SOURCE_CONFLICT'
            assert set(fs[cid].operational_sources) == {'capture-1','capture-2'}
    row = 'Community name: public\nCommunity Index: public\nCommunity SecurityName: public\nstorage-type: read-only inactive access-list: 10'
    r, fs = run(ctx, [cap(' community', row)])
    assert fs['1.5.3'].status.value == 'FAIL' and fs['1.5.2'].status.value == 'PASS'
    assert 'Community Index' not in r.model_dump_json()
    _, fs = run(ctx, [cap('', OFF)], CFG.replace('end', 'snmp-server community public rw\nend'))
    assert fs['1.5.1'].review_reason == 'SOURCE_CONFLICT'
    assert fs['1.5.3'].status.value == fs['1.5.4'].status.value == 'FAIL'


def test_host_property_conflict():
    cfg = CFG.replace('end', 'snmp-server host 192.0.2.8 traps version 2c TEST\nend')
    r, fs = run(dict(snmp_notifications_required=True), [cap(' host', HOST)], cfg)
    assert fs['1.5.7'].review_reason == 'SOURCE_CONFLICT'
    assert fs['1.5.7'].applicability == 'APPLICABLE'
    assert 'TEST' not in r.audit.model_dump_json()


def test_topology_qualification():
    from audit.resolvers.urpf import ambiguous_address, ipv4_candidate
    for method in ('other','static','unnumbered'):
        row = dict(ipv4=dict(assignment_method=method))
        assert not ipv4_candidate(row) and ambiguous_address(row)
    assert ipv4_candidate(dict(ipv4=dict(assignment_method='dhcp')))
    assert ipv4_candidate(dict(ipv4=dict(unnumbered_interface='Loopback0')))
    assert not ipv4_candidate(dict(kind='loopback', ipv4=dict(addresses=[{}])))
    name = 'GigabitEthernet0/0'
    strict = CFG.replace(' no ip address',' ip address 192.0.2.1 255.255.255.0\n ip verify unicast source reachable-via rx')
    def check(cfg, names, expected, app, captures=()):
        ctx = None if names is None else dict(snapshot_id=sha256(cfg.encode()).hexdigest(),
            external_interfaces=names, high_risk_interfaces=names, interface_classification_complete=True)
        r, fs = run(ctx,captures,cfg)
        f = fs['3.1.4']
        assert (f.status.value,f.applicability) == (expected,app)
        if captures:
            assert f.operational_sources == ('capture-1',) and f.review_reason == 'SOURCE_CONFLICT'
        return r.normalized
    unknown = 'APPLICABILITY_UNKNOWN'
    review = 'NEEDS_REVIEW'
    doc = check(strict,None,review,unknown)
    assert check(strict,[name],'PASS','APPLICABLE') == doc
    assert check(strict,[],'NOT_APPLICABLE','NOT_APPLICABLE') == doc
    check(CFG,[name],review,unknown)
    check(CFG,[],review,unknown)
    check(strict.replace('version 15.5\n',''),[name],review,'APPLICABLE')
    check(strict.replace('via rx','via unsupported'),[name],review,'APPLICABLE')
    check(strict.replace(' ip verify unicast source reachable-via rx',' shutdown'),[name],'FAIL','APPLICABLE')
    ver = dict(command='show version', output='Cisco IOS Software, C1900 Software (C1900-UNIVERSALK9-M), Version 15.4(3)M8, RELEASE SOFTWARE (fc2)\nR1 uptime is 1 day')
    for names in (None,[name],[]):
        assert check(strict,names,review,'APPLICABLE' if names else unknown,[ver]) == doc
