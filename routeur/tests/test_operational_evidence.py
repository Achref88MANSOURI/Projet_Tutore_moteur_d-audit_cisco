"""Phase 1 boundaries. Adapter success is exercised only with synthetic test doubles."""
from datetime import datetime, timezone
import json

import pytest

from audit.configuration_facts import ConfigurationEvidence, ConfigurationFacts
from schemas.operational_evidence_v1 import (
    MAX_CAPTURE_BYTES, MAX_CAPTURES, ObservedField, OperationalPointer, ParserResult,
)
from show_parsers import preflight
from show_parsers.inputs import RawCapture, SupplementInput
from show_parsers.preflight import normalize_captures
from show_parsers.registry import Adapter
from show_parsers.transaction import OperationalTransaction
from web_analysis import (
    AnalysisInputError, AnalysisInputTooLarge, AnalysisResponse,
    analyze_request, validate_public_response, validate_request,
)

CONFIG = 'hostname R1\nversion 15.4\nend\n'
CANARY = 'private-capture-canary'


def enriched(*captures, **kwargs):
    return dict(configuration=CONFIG, audit_mode='enriched', show_outputs=list(captures), **kwargs)


def raw(output, command='show line', **kwargs):
    return dict(command=command, output=output, declared_completeness='complete', **kwargs)


@pytest.mark.parametrize('input_data,code', [
    (raw(''), 'EMPTY_OUTPUT'),
    (raw('R1#show line\nrow\n--MoRe--\x08'), 'PAGINATED'),
    (raw('R1#show line | begin 2\nrow'), 'FILTERED'),
    (raw('row', 'show line | include anything'), 'FILTERED'),
    (raw('row\n...'), 'TRUNCATED'),
    (raw('% Invalid input detected'), 'CLI_ERROR'),
    (raw('R1#show version\nrow'), 'COMMAND_MISMATCH'),
    (raw('R1#show line\nrow\nR1#show line'), 'MULTIPLE_COMMANDS'),
    (raw('R2#show line\nrow'), 'DEVICE_MISMATCH'),
    (raw('a\x1b[2Jb'), 'TERMINAL_CONTROL'),
    (raw('%SNMP agent not enabled', 'show snmp'), 'NO_ADAPTER'),
])
def test_unqualified_inputs(input_data, code):
    # This phase-1 boundary explicitly simulates an absent adapter. The live
    # registry now implements all IOS commands, including show snmp.
    registry = {**preflight.REGISTRY, 'show snmp': None} if code == 'NO_ADAPTER' else None
    capture, = normalize_captures((RawCapture(**input_data),), 'R1', registry=registry)
    assert code in capture.diagnostics
    assert capture.qualified_completeness != 'complete'
    assert not capture.result.fields and not capture.result.exhaustive


def test_target_identity_time_and_conflicts():
    inputs = [raw('\ufeffR1#show line 2\r\n\x1b[31mrow\x1b[0m\r\nR1#', 'show line 2',
                  collected_at='2026-01-01T12:00:00Z'),
              raw('different', 'show line 2', collected_at='2026-01-02T12:00:00Z'),
              raw('row', 'show line 3')]
    a, b, c = normalize_captures(tuple(RawCapture(**v) for v in inputs), 'R1')
    assert a.identity == 'hostname_matches' and b.identity == 'unverified'
    assert a.scope == 'line' and a.target.arguments == ('2',)
    assert a.time_relation == b.time_relation == 'different_collection_times'
    assert a.diagnostics == b.diagnostics == ('CONFLICTING_OUTPUTS',)
    assert c.result.status == 'UNSUPPORTED' and c.time_relation == 'undated'
    same = RawCapture(**raw('table'))
    assert all('DUPLICATE' in x.diagnostics for x in normalize_captures((same, same), None))


@pytest.mark.parametrize('payload', [
    enriched(raw('x', 'show line; reload')),
    enriched(raw('x', 'show ip interface brief')),
    enriched(raw('x', 'show line\nshow snmp')),
    enriched(raw('x', collected_at='2026-02-31T12:00:00Z')),
    enriched(raw('x', collected_at='2026-04-05T10:00:00+00:99')),
    enriched(raw('x', collected_at='2026-02-01T12:00:00')),
    enriched(dict(**raw(CANARY), result={'status': 'SUCCESS'})),
    enriched(security_context={'snmp_required': 'true'}),
    enriched(security_context={'high_risk_interfaces': ['Gi0/1', 'gi0/1']}),
    enriched(operational_evidence={'operation_id': '0' * 32}),
    dict(configuration=CONFIG, show_outputs=[raw('x')]),
    enriched(*([raw('x')] * (MAX_CAPTURES + 1))),
])
def test_rejects_invalid_requests_without_raw_values(payload):
    with pytest.raises(AnalysisInputError) as exc:
        validate_request(payload)
    assert CANARY not in str(exc.value)


def test_request_byte_quotas():
    item = raw('é' * (MAX_CAPTURE_BYTES // 2))
    validate_request(enriched(*([item] * 4)))
    for items in ([raw(item['output'] + 'é')], [item] * 5):
        with pytest.raises(AnalysisInputTooLarge):
            validate_request(enriched(*items))


def test_configuration_only_and_enriched_public_results():
    old = analyze_request(dict(configuration=CONFIG), official=False)
    result = analyze_request(enriched(raw(CANARY), security_context={'external_interfaces': []}),
                             official=False)
    assert 'operational_evidence' not in old.model_dump()
    assert old.normalized == result.normalized and old.diagnostics == result.diagnostics
    assert len(old.audit.findings) == 88 and len(result.audit.findings) == 90
    before = {f.check_id for f in old.audit.findings}
    assert {f.check_id for f in result.audit.findings} - before == {'CIS-1.5.1', 'CIS-2.1.1.1.3'}
    # Compare at equal scope. The malformed TTY capture cannot decide a verdict.
    clean = analyze_request(enriched(security_context={'external_interfaces': []}), official=False)
    assert [(f.status, f.applicability) for f in clean.audit.findings] == [
        (f.status, f.applicability) for f in result.audit.findings]
    assert result.operational_evidence.security_context.external_interfaces == ()
    assert result.operational_evidence.security_context.high_risk_interfaces is None
    encoded = result.model_dump_json()
    assert CANARY not in encoded
    validate_public_response(AnalysisResponse.model_validate_json(encoded))
    needs = result.operational_evidence.needs
    assert len([n for n in needs if n.target and n.target.command == 'show line']) == 1
    assert set(next(n.controls for n in needs if n.reason_code == 'MANUAL_CONTROL')) == {'3.1.2','3.2.1','3.2.2'}
    assert not any(n.target and n.target.arguments for n in needs)
    assert next(n for n in needs if 'snmp_required' in n.required_fields).controls == ('1.5.1',)
    assert not any(n.target and n.target.command == 'show snmp' for n in needs)


def test_library_and_isolated_worker_entry_points():
    import cis_operation
    import webapp
    args = dict(audit_mode='enriched', show_outputs=[raw(CANARY)])
    library = cis_operation.analyze(CONFIG, official=False, **args)
    wire = webapp.analyze(CONFIG, **args)
    assert wire['operational_evidence']['captures'] == library.operational_evidence.model_dump(mode='json')['captures']
    assert 'operational_evidence' not in wire['audit_export'] and CANARY not in json.dumps(wire)


def test_sealed_transaction_and_typed_pointer(monkeypatch):
    from types import SimpleNamespace
    fact = ObservedField(name='idle_exec_seconds', coverage='OBSERVED', value=0)
    result = ParserResult(status='SUCCESS', fields=(fact,))
    monkeypatch.setattr(preflight, 'REGISTRY', {'show line': Adapter(lambda *_: result, 'synthetic-v1')})
    document = {'system': {'identity': {'hostname': 'R1'}}}
    op = 'a' * 32
    config = ConfigurationEvidence._create(document, operation_id=op, declared_os_family='ios',
                                          received_at=datetime.now(timezone.utc), facts=ConfigurationFacts())
    request = SupplementInput(audit_mode='enriched', show_outputs=[raw('R1#show line 1\nfixture', 'show line 1')])
    tx = OperationalTransaction.from_raw(document, config, request, SimpleNamespace(findings=[], scope=None), {})
    view = tx.project(document, op)
    assert view.captures[0].qualified_completeness == 'unknown'
    pointer = OperationalPointer(operation_id=op, source='operational', capture_id='capture-1',
                                 json_pointer='/result/fields/0/value', observed_value=0)
    assert tx.validates_pointer(document, op, pointer)
    for edit in (dict(observed_value=False), dict(capture_id='capture-2'), dict(operation_id='b' * 32)):
        assert not tx.validates_pointer(document, op, pointer.model_copy(update=edit))
    with pytest.raises(ValueError):
        tx.project(document, 'b' * 32)
    with pytest.raises(ValueError):
        tx.project({}, op)
    from dataclasses import replace
    with pytest.raises(ValueError):
        replace(tx, _observations=view.model_copy(update={'captures': ()})).project(document, op)
    cold_config = ConfigurationEvidence.model_validate_json(config.model_dump_json())
    with pytest.raises(ValueError):
        OperationalTransaction.from_raw(document, cold_config, request, SimpleNamespace(), {})
    config._expires = 0
    with pytest.raises(ValueError):
        tx.project(document, op)


def test_parser_contract_and_failure(monkeypatch):
    for kwargs in [dict(status='EMPTY_CONFIRMED'), dict(status='PARTIAL', exhaustive=True)]:
        with pytest.raises(ValueError):
            ParserResult(**kwargs)
    with pytest.raises(ValueError):
        ObservedField(name='idle_exec_seconds', coverage='UNKNOWN', value=0)
    false = ObservedField(name='snmp_agent_enabled', coverage='OBSERVED', value=False)
    assert false.value is False
    def broken(*_):
        raise RuntimeError(CANARY)
    for adapter, status, qualified in (
            (broken, 'INVALID', 'unknown'),
            (lambda *_: ParserResult(status='EMPTY_CONFIRMED', exhaustive=True), 'EMPTY_CONFIRMED', 'complete')):
        monkeypatch.setattr(preflight, 'REGISTRY', {'show snmp': Adapter(adapter, 'synthetic-v1')})
        item, = normalize_captures((RawCapture(**raw('fixture', 'show snmp')),), None)
        assert item.result.status == status and item.qualified_completeness == qualified
        assert CANARY not in item.model_dump_json()


def test_qa_adapter_error_is_local_and_interface_case_is_canonical(monkeypatch):
    bad = ParserResult(status='SUCCESS', fields=(
        ObservedField(name='snmp_agent_enabled', coverage='OBSERVED', value=True),))
    monkeypatch.setattr(preflight, 'REGISTRY', {
        'show line': Adapter(lambda *_: bad, 'synthetic-v1'), 'show ip interface': None})
    captures = [raw('fixture'), raw('R1#show ip interface gi0/1\nfirst', 'show ip interface Gi0/1'),
                raw('second', 'show ip interface gi0/1')]
    a, b, c = normalize_captures(tuple(RawCapture(**v) for v in captures), 'R1')
    assert (a.result.status, a.diagnostics) == ('INVALID', ('PARSER_ERROR',))
    assert b.target == c.target and b.diagnostics == c.diagnostics == ('CONFLICTING_OUTPUTS',)


def test_structured_reasons_from_evaluator_branches(monkeypatch):
    from audit.cis import CISEvaluatorRegistry
    original = CISEvaluatorRegistry.get
    def failed(*args):
        raise ValueError(CANARY)
    def lookup(registry, control_id):
        return failed if control_id == '1.1.5' else original(registry, control_id)
    monkeypatch.setattr(CISEvaluatorRegistry, 'get', lookup)
    request = enriched()
    request['configuration'] = 'hostname R1\nip ssh time-out 90\nend\n'
    result = analyze_request(request, official=False)
    reasons = {n.reason_code: n.controls for n in result.operational_evidence.needs}
    assert reasons['INTERNAL_ERROR'] == ('1.1.5',)
    assert reasons['NORMATIVE_AMBIGUITY'] == ('2.1.1.1.4',)
    assert CANARY not in result.model_dump_json()


def test_http_transaction_roundtrip_and_rejection():
    import http.client
    import threading
    from webapp import Handler, LocalServer

    def post(server, payload):
        thread = threading.Thread(target=server.handle_request, daemon=True)
        thread.start()
        connection = http.client.HTTPConnection(*server.server_address, timeout=60)
        try:
            connection.request('POST', '/api/analyze', json.dumps(payload), {'Content-Type': 'application/json'})
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()
            thread.join(timeout=5)

    with LocalServer(('127.0.0.1', 0), Handler) as server:
        code, body = post(server, enriched(raw(CANARY), security_context={'high_risk_interfaces': ['Gi0/1']}))
        assert code == 200 and CANARY.encode() not in body
        result = json.loads(body)
        assert result['operational_evidence']['security_context']['high_risk_interfaces'] == ['Gi0/1']
        assert result['operational_evidence']['captures'][0]['result']['status'] == 'UNSUPPORTED'
        code, body = post(server, enriched(raw(CANARY), operational_evidence=result['operational_evidence']))
        assert code == 400 and CANARY.encode() not in body
