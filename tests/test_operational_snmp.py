"""Focused Phase 3 checks, using documented displays and synthetic mutations."""
import json
import threading
from urllib.request import Request, urlopen

import pytest

from schemas.operational_evidence_v1 import Capture
from show_parsers.inputs import RawCapture
from show_parsers.preflight import normalize_captures
from web_analysis import AnalysisResponse, analyze_request, validate_public_response

CFG = 'version 15.4\nhostname R1\n'
ENGINE = '80000009030000A38EB6F800'
OTHER_ENGINE = '00000009020000000C025808'


def user(algorithm='AES128', name='monitor', engine=ENGINE):
    return (f'User name: {name}\nEngine ID: {engine}\n'
            'storage-type: nonvolatile active access-list: 10\n'
            f'Authentication Protocol: SHA\nPrivacy Protocol: {algorithm}\nGroup-name: G')


def community(name='COMMUNITY_CANARY', acl='10'):
    return (f'Community name: {name}\nCommunity Index: {name}\nCommunity SecurityName: {name}\n'
            f'storage-type: read-only active access-list: {acl}')


def group(level='priv', context='<no context specified>'):
    return (f'groupname: G security model:v3 {level}\ncontextname: {context}\n'
            'readview: VIEW writeview: <no writeview specified>\n'
            'notifyview: <no notifyview specified>\nrow status: active access-list: 10')


HOST = ('Notification host: 192.0.2.8 udp-port: 162 type: inform\n'
        'user: HOST_COMMUNITY_CANARY security model: v2c\ntraps: 00001000.00000000.00000000')
AGENT = 'Chassis: C1\n0 SNMP packets input\n0 SNMP packets output\nSNMP logging: disabled'


def raw(command, output, completeness='complete'):
    return dict(command=command, output=output, declared_completeness=completeness)


def capture(command, output, completeness='complete'):
    c, = normalize_captures((RawCapture(**raw(command, output, completeness)),), 'R1')
    assert Capture.model_validate_json(c.model_dump_json()) == c
    return c


def run(*captures, configuration=CFG, context=None, mode='enriched'):
    r = analyze_request(dict(configuration=configuration + '\nend\n', audit_mode=mode,
                             input_completeness='complete', show_outputs=list(captures),
                             security_context=context), official=False)
    validate_public_response(AnalysisResponse.model_validate_json(r.model_dump_json()), audit_mode=mode)
    assert not any(n.reason_code == 'INTERNAL_ERROR' for n in r.operational_evidence.needs) if r.operational_evidence else True
    return r


def finding(r, cid):
    return next(f for f in r.audit.findings if f.check_id == 'CIS-' + cid)


@pytest.mark.parametrize('algorithm', ['AES128', 'AES192', 'AES256', 'DES', '3DES', 'None', 'AES512'])
def test_user_algorithms_and_typed_roundtrip(algorithm):
    c = capture('show snmp user', user(algorithm))
    row, = c.result.value('users')
    assert row.privacy_protocol == {'None': 'NONE', 'AES512': 'UNKNOWN'}.get(algorithm, algorithm)
    assert c.qualified_completeness == ('partial' if algorithm == 'AES512' else 'complete')
    assert row.acl.state == 'present' and row.acl.name == '10'


def test_variants_missing_fields_duplicates_and_homonyms():
    body = user().replace('Group-name', 'Group name').replace('storage-type: nonvolatile active access-list: 10',
                                                            'storage-type: nonvolatile\nRowstatus: active')
    assert capture('show snmp user', body).qualified_completeness == 'complete'
    missing = body.replace('Privacy Protocol: AES128\n', '')
    c = capture('show snmp user', missing)
    assert c.result.value('users')[0].privacy_protocol == 'UNKNOWN'
    assert c.qualified_completeness != 'complete'
    assert capture('show snmp user', body + '\nPrivacy Protocol: DES').result.status == 'INVALID'
    assert capture('show snmp user', body + '\n' + body).result.status == 'INVALID'
    rows = capture('show snmp user', user() + '\n' + user('DES', engine=OTHER_ENGINE)).result.value('users')
    assert len(rows) == 2 and rows[0].user_id == rows[1].user_id and rows[0].engine_id != rows[1].engine_id


def test_other_adapters_and_secrets():
    c = capture('show snmp community', community())
    assert c.qualified_completeness == 'complete'
    assert 'COMMUNITY_CANARY' not in c.model_dump_json() and 'access' not in type(c.result.value('communities')[0]).model_fields
    g = capture('show snmp group', group() + '\n' + group(context='CTX'))
    assert g.qualified_completeness == 'complete' and len(g.result.value('groups')) == 2
    h = capture('show snmp host', HOST)
    assert h.qualified_completeness == 'complete'
    assert h.result.value('hosts')[0].notification_mode == 'informs'
    assert 'HOST_COMMUNITY_CANARY' not in h.model_dump_json()
    e = capture('show snmp engineID', f'Local SNMP engineID: {ENGINE}\nRemote Engine ID IP-addr Port\n{OTHER_ENGINE} 192.0.2.8 162')
    assert e.result.value('local_engine') == ENGINE and len(e.result.value('remote_engines')) == 1
    assert e.qualified_completeness == 'complete'


@pytest.mark.parametrize('command', ['show snmp user', 'show snmp engineid', 'show snmp community', 'show snmp group', 'show snmp host', 'show snmp'])
def test_empty_or_unrecognized_is_never_absence(command):
    for text in ('', 'arbitrary text'):
        c = capture(command, text)
        assert c.qualified_completeness != 'complete' and c.result.status != 'EMPTY_CONFIRMED'


@pytest.mark.parametrize('algorithm,completeness,expected', [
    ('AES128', 'complete', 'PASS'), ('AES256', 'unknown', 'NEEDS_REVIEW'),
    ('DES', 'partial', 'FAIL'), ('None', 'complete', 'FAIL'), ('AES512', 'complete', 'NEEDS_REVIEW'),
])
def test_user_audit_boundaries(algorithm, completeness, expected):
    r = run(raw('show snmp user', user(algorithm), completeness))
    assert finding(r, '1.5.10').status.value == expected
    assert finding(r, '1.5.10').operational_sources == ('capture-1',)


def test_user_conflicts_and_independent_violation():
    cfg = CFG + 'snmp-server user monitor G v3 auth sha AUTH_CANARY priv aes 128 PRIV_CANARY\n'
    r = run(raw('show snmp user', user('DES')), configuration=cfg)
    assert finding(r, '1.5.10').status.value == 'NEEDS_REVIEW'
    r = run(raw('show snmp user', user('DES') + '\n' + user('DES', name='other')), configuration=cfg)
    assert finding(r, '1.5.10').status.value == 'FAIL'
    assert all(token not in r.model_dump_json() for token in ('AUTH_CANARY', 'PRIV_CANARY'))
    r = run(configuration=CFG + 'snmp-server group G v3 priv\n')
    assert finding(r, '1.5.10').status.value == 'NEEDS_REVIEW'


@pytest.mark.parametrize('required,agent,expected', [
    (False, '%SNMP agent not enabled', 'PASS'), (False, AGENT, 'FAIL'),
    (False, '0 SNMP packets input', 'NEEDS_REVIEW'), (True, AGENT, 'NOT_APPLICABLE'),
    (None, '%SNMP agent not enabled', 'NEEDS_REVIEW'),
])
def test_business_need_and_agent(required, agent, expected):
    r = run(raw('show snmp', agent), context={'snmp_required': required})
    assert finding(r, '1.5.1').status.value == expected
    if agent == '%SNMP agent not enabled':
        assert finding(r, '1.5.10').status.value == 'NOT_APPLICABLE'


def test_communities_groups_acl_and_notifications():
    cfg = CFG + 'access-list 10 permit host 192.0.2.8\n'
    r = run(raw('show snmp community', community('public')), raw('show snmp group', group()),
            raw('show snmp host', HOST), configuration=cfg, context={'snmp_notifications_required': True})
    assert finding(r, '1.5.3').status.value == 'FAIL'
    assert finding(r, '1.5.2').status.value == 'PASS'
    for cid in ('1.5.5', '1.5.6', '1.5.7', '1.5.9'):
        assert finding(r, cid).status.value == 'PASS'
    r = run(raw('show snmp group', group('auth')), context={'snmp_notifications_required': False})
    assert finding(r, '1.5.9').status.value == 'FAIL'
    assert finding(r, '1.5.7').status.value == 'NOT_APPLICABLE'


def test_rejected_capture_needs_and_agent_conflict():
    r = run(raw('show snmp user', user() + '\nPrivacy Protocol: DES'))
    assert finding(r, '1.5.10').status.value == 'NEEDS_REVIEW'
    assert any(n.target and n.target.command == 'show snmp user' for n in r.operational_evidence.needs)
    r = run(raw('show snmp', '%SNMP agent not enabled'), configuration=CFG + 'snmp-server community CFG_CANARY ro\n',
            context={'snmp_required': False})
    assert finding(r, '1.5.1').status.value == 'NEEDS_REVIEW'


def test_implicit_community_inventory_and_group_contradiction():
    initial = run()
    assert finding(initial, '1.5.3').status.value == 'NEEDS_REVIEW'
    assert any(n.target and n.target.command == 'show snmp community' for n in initial.operational_evidence.needs)
    cfg = CFG + 'snmp-server group G v3 auth\n'
    r = run(raw('show snmp group', group('priv')), configuration=cfg)
    assert finding(r, '1.5.9').status.value == 'NEEDS_REVIEW'
    # Agent state is usable as technical applicability, never business usage.
    r = run(raw('show snmp', '%SNMP agent not enabled'))
    assert finding(r, '1.5.6').status.value == 'NOT_APPLICABLE'
    assert finding(r, '1.5.8').operational_sources == ('capture-1',)


def test_observed_acl_does_not_erase_independent_configured_violation():
    cfg = CFG + 'snmp-server community CFG_CANARY ro\naccess-list 10 permit host 192.0.2.8\n'
    r = run(raw('show snmp community', community()), configuration=cfg)
    assert finding(r, '1.5.5').status.value == 'FAIL'


def test_notification_identity_and_repeated_group_are_not_positive_proofs():
    r = run(raw('show snmp host', HOST.replace('user: HOST_COMMUNITY_CANARY ', '')),
            context={'snmp_notifications_required': True})
    assert finding(r, '1.5.7').status.value == 'NEEDS_REVIEW'
    cfg = CFG + 'snmp-server group G v3 priv\n'
    r = run(raw('show snmp group', group()), raw('show snmp group', group('auth')), configuration=cfg)
    assert finding(r, '1.5.9').status.value == 'NEEDS_REVIEW'


def test_snmp_observations_remain_operation_bound():
    from dataclasses import replace
    from datetime import datetime, timezone
    from audit.configuration_facts import ConfigurationEvidence, ConfigurationFacts
    from show_parsers.inputs import SupplementInput
    from show_parsers.transaction import OperationalTransaction
    document = {'system': {'identity': {'hostname': 'R1'}}}
    operation = 'a' * 32
    config = ConfigurationEvidence._create(document, operation_id=operation, declared_os_family='ios',
                                          received_at=datetime.now(timezone.utc), facts=ConfigurationFacts())
    tx = OperationalTransaction.from_raw(document, config, SupplementInput(
        audit_mode='enriched', show_outputs=[raw('show snmp user', user())]))
    bundle = tx.project(document, operation)
    assert bundle.captures[0].result.value('users')[0].privacy_protocol == 'AES128'
    with pytest.raises(ValueError):
        replace(tx, _observations=bundle.model_copy(update={'captures': ()})).project(document, operation)
    cold = ConfigurationEvidence.model_validate_json(config.model_dump_json())
    with pytest.raises(ValueError):
        OperationalTransaction.from_raw(document, cold, SupplementInput(audit_mode='enriched'))


def test_http_worker_initial_enrichment_exports_and_scope():
    from webapp import Handler, LocalServer
    with LocalServer(('127.0.0.1', 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            def post(payload):
                request = Request(f'http://127.0.0.1:{server.server_port}/api/analyze',
                                  data=json.dumps(payload).encode(), headers={'Content-Type': 'application/json'})
                with urlopen(request, timeout=60) as response:
                    assert response.status == 200
                    body = response.read().decode()
                data = json.loads(body)
                export = data.pop('audit_export')
                data.pop('duration_ms')
                dto = AnalysisResponse.model_validate_json(json.dumps(data))
                validate_public_response(dto, audit_mode=payload['audit_mode'])
                assert len(export['findings']) == len(dto.audit.findings)
                assert 'COMMUNITY_CANARY' not in body
                return dto
            payload = dict(configuration=CFG + 'end\n', input_completeness='complete', audit_mode='configuration_only')
            config = post(payload)
            assert len(config.audit.findings) == 88 and config.audit.execution_counts['EXECUTED'] == 85
            payload['audit_mode'] = 'enriched'
            initial = post(payload)
            assert len(initial.audit.findings) == 89 and initial.audit.execution_counts['EXECUTED'] == 86
            assert initial.audit.execution_counts['MANUAL'] == 3
            assert any(n.target and n.target.command == 'show snmp user' for n in initial.operational_evidence.needs)
            payload.update(security_context={'snmp_required': False}, show_outputs=[
                raw('show snmp', '%SNMP agent not enabled'), raw('show snmp user', user()),
                raw('show snmp community', community()), raw('show snmp host', HOST)])
            enriched = post(payload)
            assert finding(enriched, '1.5.1').status.value == 'PASS'
            assert finding(enriched, '1.5.10').status.value == 'PASS'
            assert {c.control_id for c in enriched.audit.scope.excluded_controls} == {'2.1.1.1.3'}
            # Captures remain client-owned and must be sent again with each analysis.
            repeat = post(payload)
            assert finding(repeat, '1.5.10').status == finding(enriched, '1.5.10').status
        finally:
            server.shutdown()
            thread.join(timeout=5)
