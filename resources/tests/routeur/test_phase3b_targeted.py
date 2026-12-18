"""Bounded G/H/I/L corrections; external V2 corpus and oracles are read-only."""
import json
import os
from pathlib import Path
import threading
from urllib.request import Request, urlopen

import pytest
from pydantic import ValidationError

from cli import normalize, normalize_with_provenance
from normalizer.common.validation import IncompleteReferenceError
from normalizer.domains.acl import decode_options, port
from normalizer.engine import NormalizationEngine
from parser.inventory import inventory
from parser.routing_coverage import bgp_password_independent
from parser.run_ttp import extract
from schemas.router_contract_v1 import ACLEntry, router_contract_v1_schema
from web_analysis import AnalysisResponse, analyze_request, validate_public_response

CORPUS = Path(os.environ.get('PHASE3B_CORPUS',
    r'C:\Users\achre\Downloads\PHASE3_VALIDATION_G_L_V2_AUTOMATISE\PHASE3_VALIDATION_G_L_V2'))


@pytest.fixture(scope='module')
def labs():
    if not CORPUS.is_dir():
        pytest.skip('Read-only independent V2 corpus unavailable; set PHASE3B_CORPUS')
    return {lab: (CORPUS / f'LAB-{lab}' / 'running-config.cfg').read_text(encoding='utf-8-sig')
            for lab in ('G', 'H', 'I', 'L')}


def source_line(result, pointer):
    proof = result.source_map
    entry = next(e for e in proof.entries if e.json_pointer == pointer)
    contributions = {c.contribution_id: c for c in proof.contributions}
    captures = {c.capture_id: c for c in proof.captures}
    return {captures[contributions[c].capture_id].source_line for c in entry.contribution_ids}


def test_bootp_aliases_and_historical_port_operators():
    assert port('eq bootpc', 'udp').start == 68
    assert port('eq bootps', '17').start == 67
    assert port('eq ssh', 'tcp').start == 22
    assert port('range www https', 'tcp').end == 443
    for op in ('eq', 'neq', 'lt', 'gt'):
        assert port(f'{op} domain', 'udp').operator == op
    for value, protocol in [('eq unknown-port', 'udp'), ('eq bootpc', 'tcp'), ('eq 53', 'icmp'),
                            ('range 80 79', 'tcp'), ('eq 65536', 'tcp'), ('eq 80 extra', 'tcp'),
                            ('range 80', 'tcp'), ('invalid 80', 'tcp')]:
        with pytest.raises(ValueError):
            port(value, protocol)


@pytest.mark.parametrize('suffix,type_,code', [
    ('echo-reply', 0, None), ('echo log', 8, None), ('port-unreachable', 3, 3),
    ('network-unknown', 3, 6), ('3 1 log-input time-range OFFICE', 3, 1), ('255 255', 255, 255),
])
def test_icmp_decodes_only_established_selectors(suffix, type_, code):
    options = decode_options(suffix, 'icmp')
    assert (options['icmp_type'], options['icmp_code']) == (type_, code)
    entry = ACLEntry(action='permit', protocol='icmp', **options)
    assert ('icmp_code' in entry.model_dump()) == (code is not None)


def test_icmp_unknown_invalid_and_strict_contract():
    for suffix, protocol in [('unknown-icmp', 'icmp'), ('echo-reply extra', 'icmp'),
                             ('echo-reply 0', 'icmp'), ('echo echo-reply', 'icmp'),
                             ('256', 'icmp'), ('3 256', 'icmp'), ('echo', 'tcp'),
                             ('echo', 'icmp6'), ('echo fragments', 'icmp'),
                             ('established', 'icmp'), ('log log-input', 'icmp'),
                             ('log log', 'icmp'), ('time-range', 'icmp')]:
        with pytest.raises(ValueError):
            decode_options(suffix, protocol)
    assert 'icmp_type' not in ACLEntry(action='permit', protocol='ip').model_dump()
    for fields in ({'icmp_type': True}, {'icmp_type': '0'}, {'icmp_type': 256}, {'icmp_code': 3}):
        with pytest.raises(ValidationError):
            ACLEntry(action='permit', protocol='icmp', **fields)
    with pytest.raises(ValidationError):
        ACLEntry(action='permit', protocol='tcp', icmp_type=0)


def test_icmp_removal_matches_type_code_and_preserves_original_bindings():
    cfg = ('ip access-list extended ICMP\n 10 permit icmp any any echo\n'
           ' 20 permit icmp any any echo-reply log\n 30 permit icmp any any 3 1\n'
           ' 40 permit icmp any any 3 3\n no permit icmp any any echo-reply log\n'
           ' no permit icmp any any 3 1\nend\n')
    result = normalize_with_provenance(cfg, official=False)
    entries = result.normalized['security']['acls'][0]['entries']
    assert [(e['sequence'], e['icmp_type'], e.get('icmp_code')) for e in entries] == [(10, 8, None), (40, 3, 3)]
    assert source_line(result, '/security/acls/0/entries/0/icmp_type') == {2}
    assert source_line(result, '/security/acls/0/entries/1/icmp_code') == {5}
    result.source_map.validate_links(result.normalized, document_id=result.document_id)


def test_failed_acl_options_remain_unqualified_and_reference_guard_is_active():
    cfg = 'ip access-list extended BAD\n permit icmp any any echo-reply unknown\n'
    engine = NormalizationEngine(extract(cfg, official=False))
    engine.run()
    assert engine.validation[2]['fields']['options'] == 'unvalidated'
    assert not engine.is_complete(2)
    attached = cfg + 'interface Ethernet0/0\n ip access-group BAD in\nend\n'
    with pytest.raises(IncompleteReferenceError):
        normalize(attached, official=False)
    with pytest.raises(IncompleteReferenceError):
        normalize(attached.replace('permit icmp any any echo-reply unknown', 'permit udp any eq unknown-port any'), official=False)


def test_dscp_ipv4_direct_scope_validation_and_historical_match():
    for command, expected in [('match ip dscp ef', 'ipv4'), ('match dscp ef', None)]:
        doc = normalize('class-map match-any VOICE\n ' + command + '\nend\n', official=False)
        match, = doc['qos']['class_maps'][0]['matches']
        assert (match['kind'], match['value'], match['address_family']) == ('dscp', 'ef', expected)
    for cfg in ('match ip dscp ef\n', 'policy-map P\n match ip dscp ef\n',
                'class-map match-any VOICE\n unknown-mode\n  match ip dscp ef\n'):
        assert not any(r['rule'] == 'advanced_qos_match_dscp_ipv4' for r in extract(cfg, official=False)['records'].values())
    invalid = ('class-map match-any VOICE\n match ip dscp invalid\npolicy-map P\n class VOICE\n'
               '  priority percent 20\ninterface Ethernet0/0\n service-policy output P\nend\n')
    with pytest.raises(IncompleteReferenceError):
        normalize(invalid, official=False)


def independent(command, context='direct', declaration=True):
    cfg = 'router bgp 65001\n'
    if declaration:
        cfg += ' neighbor 198.51.100.1 remote-as 65002\n'
    cfg += (' ' + command + '\n') if context == 'direct' else (' ' + context + '\n  ' + command + '\n')
    nodes = inventory(cfg)
    return bgp_password_independent(nodes[max(nodes)], nodes, 'bgp')


@pytest.mark.parametrize('context', ['direct', 'address-family ipv4', 'address-family ipv4 unicast', 'address-family ipv4 vrf MGMT'])
def test_bgp_exact_policy_forms_on_known_peers(context):
    for command in ('neighbor 198.51.100.1 prefix-list OWN-PREFIX in',
                    'neighbor 198.51.100.1 prefix-list OWN-PREFIX out',
                    'neighbor 198.51.100.1 maximum-prefix 5 80 restart 5'):
        assert independent(command, context)


def test_bgp_unknown_operands_contexts_and_authentication_never_qualified():
    commands = [
        'neighbor 198.51.100.1 prefix-list P both', 'neighbor 198.51.100.1 prefix-list P in unknown',
        'neighbor 198.51.100.1 maximum-prefix 0 80 restart 5',
        'neighbor 198.51.100.1 maximum-prefix 5 101 restart 5',
        'neighbor 198.51.100.1 maximum-prefix 5 80 restart 0',
        'neighbor 198.51.100.1 maximum-prefix 5 80 restart 65536',
        'neighbor 198.51.100.1 maximum-prefix 5 80 restart 5 unknown',
        'neighbor 198.51.100.1 password unknown-extension',
        'neighbor 198.51.100.1 inherit peer-session MISSING',
        'bgp listen range 198.51.100.0/24 peer-group DYNAMIC',
    ]
    assert all(not independent(c) for c in commands)
    command = 'neighbor 198.51.100.1 prefix-list P in'
    assert not independent(command, declaration=False)
    for context in ('address-family invented', 'address-family ipv4 unknown', 'unknown-mode'):
        assert not independent(command, context)
    assert not independent(command.replace('198.51.100.1', '198.51.100.0/24'))


def test_bgp_resolver_still_blocks_unknown_authentication_and_retains_inheritance():
    cfg = ('hostname R1\nrouter bgp 65001\n neighbor 198.51.100.1 remote-as 65002\n'
           ' address-family ipv4\n  neighbor 198.51.100.1 activate\n'
           '  neighbor 198.51.100.1 prefix-list P in\nend\n')
    result = analyze_request(dict(configuration=cfg, input_completeness='complete'), official=False)
    finding = next(f for f in result.audit.findings if f.check_id == 'CIS-3.3.4.1')
    assert (finding.status.value, finding.applicability) == ('FAIL', 'APPLICABLE')
    issues = result.normalized['routing']['integrity_issues']
    assert any(i['reason'] == 'UNRECOGNIZED' and i.get('bgp_password_independent') for i in issues)
    result = analyze_request(dict(configuration=cfg.replace('end\n', '  neighbor 198.51.100.1 password 9 SYNTHETIC_UNSUPPORTED\nend\n'),
                                  input_completeness='complete'), official=False)
    finding = next(f for f in result.audit.findings if f.check_id == 'CIS-3.3.4.1')
    assert finding.status.value == 'NEEDS_REVIEW'
    group = ('hostname R1\nrouter bgp 65001\n neighbor PG peer-group\n neighbor PG remote-as 65002\n'
             ' neighbor PG password 0 SYNTHETIC_SECRET\n neighbor 198.51.100.1 peer-group PG\n'
             ' address-family ipv4\n  neighbor 198.51.100.1 activate\n  neighbor PG prefix-list P in\nend\n')
    result = analyze_request(dict(configuration=group, input_completeness='complete'), official=False)
    assert next(f for f in result.audit.findings if f.check_id == 'CIS-3.3.4.1').status.value == 'PASS'
    assert 'SYNTHETIC_SECRET' not in result.model_dump_json()


@pytest.mark.parametrize('lab', ['G', 'H', 'L'])
def test_corpus_objects_references_and_provenance(labs, lab):
    result = normalize_with_provenance(labs[lab], official=False)
    doc = result.normalized
    assert result.source_map is not None
    result.source_map.validate_links(doc, document_id=result.document_id)
    if lab in ('G', 'H'):
        name = 'STUDENT-IN' if lab == 'G' else 'INTERNET-IN'
        index, acl = next((i, a) for i, a in enumerate(doc['security']['acls']) if a['name'] == name)
        entries = acl['entries']
        assert len(entries) == (5 if lab == 'G' else 4)
        if lab == 'G':
            assert (entries[0]['source_port']['operator'], entries[0]['source_port']['start'],
                    entries[0]['destination_port']['operator'], entries[0]['destination_port']['start']) == ('eq', 68, 'eq', 67)
            assert source_line(result, f'/security/acls/{index}/entries/0/source_port/start') == {108}
        else:
            assert entries[2]['icmp_type'] == 0 and 'icmp_code' not in entries[2]
            assert source_line(result, f'/security/acls/{index}/entries/2/icmp_type') == {60}
        assert any(name in (interface.get('acl_ingress') or []) for interface in doc['interfaces'])
    else:
        qos = doc['qos']
        voice = next(c for c in qos['class_maps'] if c['name'] == 'VOICE')
        assert voice['matches'] == [{'kind': 'dscp', 'value': 'ef', 'address_family': 'ipv4'}]
        policy = next(p for p in qos['policy_maps'] if p['name'] == 'WAN-QOS')
        assert any(c['name'] == 'VOICE' and {'kind': 'priority_percent', 'value': 20} in c['actions'] for c in policy['classes'])
        assert any(c['name'] == 'class-default' and {'kind': 'fair_queue', 'value': True} in c['actions'] for c in policy['classes'])
        assert any(a['policy_name'] == 'WAN-QOS' and a['direction'] == 'egress' for a in qos['attachments'])


def test_corpus_bgp_missing_password_is_fail_applicable(labs):
    result = analyze_request(dict(configuration=labs['I'], input_completeness='complete'), official=False)
    finding = next(f for f in result.audit.findings if f.check_id == 'CIS-3.3.4.1')
    assert (finding.status.value, finding.applicability) == ('FAIL', 'APPLICABLE')
    backup = next(peer for scope in result.routing_resolution.scopes if scope.protocol == 'bgp' and scope.afi == 'ipv4'
                  for peer in scope.relations if peer.subject == '198.51.100.1')
    assert backup.enabled.value is True and backup.authentication.secret.value is False
    issues = [i for i in result.normalized['routing']['integrity_issues'] if i['protocol'] == 'bgp']
    assert {(i['source_line'], i['reason'], i.get('bgp_password_independent')) for i in issues} == {
        (90, 'UNRECOGNIZED', True), (91, 'UNRECOGNIZED', True), (93, 'UNRECOGNIZED', True)}


def test_published_schema_is_generated_schema():
    published = (Path(__file__).resolve().parents[3] / 'routeur') / 'schemas/router_contract_v1.schema.json'
    assert json.loads(published.read_text(encoding='utf-8')) == router_contract_v1_schema()


def test_http_corpus_qos_and_88_90_scope(labs):
    from webapp import Handler, LocalServer
    with LocalServer(('127.0.0.1', 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for mode, count in [('configuration_only', 88), ('enriched', 90)]:
                payload = dict(configuration=labs['L'], os_family='ios', input_completeness='complete', audit_mode=mode)
                request = Request(f'http://127.0.0.1:{server.server_port}/api/analyze',
                                  data=json.dumps(payload).encode(), headers={'Content-Type': 'application/json'})
                with urlopen(request, timeout=60) as response:
                    assert response.status == 200
                    body = json.loads(response.read())
                assert len(body.pop('audit_export')['findings']) == count
                body.pop('duration_ms')
                dto = AnalysisResponse.model_validate_json(json.dumps(body))
                validate_public_response(dto, audit_mode=mode)
                assert len(dto.audit.findings) == count
                assert any(c['name'] == 'VOICE' for c in dto.normalized['qos']['class_maps'])
        finally:
            server.shutdown()
            thread.join(timeout=5)
