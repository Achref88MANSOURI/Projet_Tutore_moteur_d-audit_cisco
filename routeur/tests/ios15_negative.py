"""Additional reception checks for rejected, irrelevant and ambiguous inputs."""
from types import SimpleNamespace

import pytest

from audit.resolvers.snmp import SNMPInventory, pseudonym
from ios15_characterize import CFG, OFF, ON, cap
from schemas.operational_evidence_v1 import SecurityContext, SNMPHost
from show_parsers.transaction import bind_context
from test_ios15_consolidation import run


def test_equivalent_and_irrelevant_capture():
    ctx = {'snmp_required': False}
    first, a = run(ctx, [cap('', OFF)])
    second, b = run(ctx, [cap('', OFF), dict(command='show line', output='CANARY_IRRELEVANT')])
    assert a == b and first.normalized == second.normalized
    assert 'CANARY_IRRELEVANT' not in second.model_dump_json()
    _, c = run(ctx, [cap(' community', OFF)])
    assert [(f.status, f.applicability) for f in a.values()] == [(f.status, f.applicability) for f in c.values()]


def test_unusable_agent_captures_and_capacity():
    ctx = {'snmp_required': False}
    off = cap('', OFF)
    foreign = cap('', 'R2#show snmp\n' + OFF + '\nR2#')
    dated = [dict(off, collected_at=f'2026-01-0{i}T00:00:00Z') for i in (1,2)]
    for batch, diagnostic in [([foreign], 'DEVICE_MISMATCH'), (dated, 'DUPLICATE'),
                              ([off,cap('',ON)], 'CONFLICTING_OUTPUTS'), ([off]*16,'DUPLICATE')]:
        r, fs = run(ctx, batch)
        assert fs['1.5.1'].status.value == 'NEEDS_REVIEW'
        assert all(diagnostic in c.diagnostics for c in r.operational_evidence.captures)
        if batch == dated:
            assert all(c.time_relation == 'different_collection_times' for c in r.operational_evidence.captures)
        if len(batch)==16:
            assert any(n.reason_code=='RESOURCE_LIMIT' for n in r.operational_evidence.needs)
            assert all(not n.target or n.target.command=='show snmp' for n in r.operational_evidence.needs)


def test_endpoint_properties():
    endpoint = dict(destination='192.0.2.8', type='traps', version='3', security_level='priv',
                    community_or_user='fixture', udp_port=162)
    row = dict(destination='192.0.2.8', version='3', security_level='priv', notification_mode='traps',
               port=162, identity_present=True, user_id=pseudonym('fixture'))
    for mutation in ({}, {'notification_mode':'informs'}, {'security_level':'auth'}, {'port':163},
                     {'user_id':pseudonym('another')}, {'version':'2c'}):
        host = SNMPHost(**{**row,**mutation})
        capture = SimpleNamespace(target=SimpleNamespace(command='show snmp host'), diagnostics=(),
                                  qualified_completeness='complete', result=SimpleNamespace(value=lambda field:[host]))
        inv = SNMPInventory((capture,), SecurityContext(), True, {'hosts':[endpoint]})
        assert inv.host_conflict() == bool(mutation)


def test_context_error_causes():
    from hashlib import sha256
    cfg=CFG.replace(' no ip address',' ip address 192.0.2.1 255.255.255.0')
    row = {'name':'GigabitEthernet0/0'}
    context = dict(snapshot_id=sha256(cfg.encode()).hexdigest(), external_interfaces=[row['name']],
                   high_risk_interfaces=[],interface_classification_complete=True)
    for change, error in [({'external_interfaces':['GigabitEthernet9/9']},'Unknown or ambiguous'),
                          ({'external_interfaces':[row['name'],row['name'].lower()]},'Duplicate context'),
                          ({'snapshot_id':'0'*64},'Stale security'), ({'snapshot_id':None},'bound interface'),
                          ({'high_risk_interfaces':None},'Both selections')]:
        with pytest.raises(ValueError,match=error):
            bind_context({'interfaces':[row]},SecurityContext(**{**context,**change}),cfg,'complete')
