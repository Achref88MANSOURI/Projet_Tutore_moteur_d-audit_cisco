"""Public boundaries protect credentials reused outside their original roles."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
from xml.sax.saxutils import escape
from zipfile import ZipFile

import pytest

from juniper.audit import audit_configuration
from juniper.models import JunosConfiguration
from juniper.normalize import normalize
from juniper.operation import analyze_request, validate_response


SECRET = 'Synth-J142-@&<opaque>'
SET_OPAQUE = 'set interfaces fxp0 unit 0 family inet dhcp vendor-id'
SET_COMMUNITY = 'set snmp community'


def payload(raw, **kwargs):
    return dict(configuration=raw, os_family='junos', **kwargs)


def policy_values(response):
    return [row['path'][-1] for row in response.normalized['facts']
            if 'vendor-id' in row['path'] or 'opaque-field' in row['path']]


@pytest.mark.parametrize('format', ['set', 'hierarchical', 'xml'])
def test_opaque_exports_and_provenance(format):
    raw = {
        'set': f'{SET_COMMUNITY} "{SECRET}" authorization read-only\n{SET_OPAQUE} "{SECRET}-suffix"',
        'hierarchical': f'snmp {{ community "{SECRET}" {{ authorization read-only; }} }} '
                        f'interfaces {{ fxp0 {{ unit 0 {{ family inet {{ dhcp {{ vendor-id "prefix-{SECRET}"; }} }} }} }} }}',
        'xml': f'<configuration><snmp><community><name>{escape(SECRET)}</name><authorization>read-only</authorization>'
               f'</community></snmp><interfaces><interface><name>fxp0</name><unit><name>0</name><family><inet>'
               f'<dhcp><vendor-id>prefix-{escape(SECRET)}-suffix</vendor-id></dhcp>'
               '</inet></family></unit></interface></interfaces></configuration>',
    }[format]
    response = analyze_request(payload(raw, source_format=format))
    validate_response(response)
    assert policy_values(response) and all(SECRET not in value for value in policy_values(response))
    assert SECRET not in response.model_dump_json()
    assert any('vendor-id' in source['configuration_path']
               for row in response.provenance.findings for source in row['sources'])
    doc = normalize(raw, format=format)
    assert any(SECRET in part for fact in doc.facts for part in fact.path)
    assert SECRET not in doc.model_dump_json()


def test_unknown_slots_inactive_groups_and_overlaps():
    first, second, third, short = 'prefix-overlap', 'overlap-suffix', 'Q' * 80, 'ZQ'
    raw = f'''{SET_COMMUNITY} {first} authorization read-only
set groups KNOWN snmp community {second} authorization read-only
set groups KNOWN system syslog file logs any info
set apply-groups KNOWN
set groups UNUSED snmp community {third} authorization read-only
{SET_COMMUNITY} {short} authorization read-only
deactivate snmp community {short}
{SET_OPAQUE} {first}-suffix
set chassis opaque-field before-prefix-overlap-suffix-after
set chassis opaque-field prefix-{third}-{short}-suffix
set chassis opaque-field prefix{short}suffix
'''
    response = analyze_request(payload(raw))
    validate_response(response)
    for raw_secret in (first, second, third, short):
        assert raw_secret not in response.model_dump_json()
    opaque = policy_values(response)
    assert len(opaque) == 4 and all(value.startswith('[opaque-') for value in opaque)


def test_data_roles_with_syntax_and_presence_marker_names():
    raw = f'''{SET_COMMUNITY} ssh authorization read-only
{SET_COMMUNITY} "[configured]" authorization read-only
set system host-name "[configured]"
set system root-authentication encrypted-password another-password
set system services ssh root-login deny
set routing-instances ssh instance-type vrf
set system syslog host 192.0.2.50 routing-instance ssh
set interfaces fxp0 unit 0 family inet filter input ssh
'''
    response = analyze_request(payload(raw))
    validate_response(response)
    paths = [row['path'] for row in response.normalized['facts']]
    assert ['system', 'services', 'ssh', 'root-login', 'deny'] in paths
    assert ['system', 'root-authentication', 'encrypted-password', '[configured]'] in paths
    assert response.normalized['common']['system']['identity']['hostname'] != '[configured]'
    assert all(row[-1] != 'ssh' for row in paths if row[-2] in ('routing-instance', 'input'))
    assert all(row[1] != 'ssh' for row in paths if row[0] == 'routing-instances')


@pytest.mark.parametrize('reverse', [False, True])
def test_alias_chosen_independently_of_credential_declaration_order(reverse):
    declarations = [f'{SET_COMMUNITY} alias-test-token authorization read-only',
                    'set system root-authentication encrypted-password alias-test-token',
                    'set system login user alias-test-token class read-only',
                    'set system host-name alias-test-token']
    raw = '\n'.join(reversed(declarations) if reverse else declarations)
    response = analyze_request(payload(raw))
    paths = [row['path'] for row in response.normalized['facts']]
    community = next(path[2] for path in paths if path[:2] == ['snmp', 'community'])
    user = next(path[3] for path in paths if path[:3] == ['system', 'login', 'user'])
    assert community == user == response.normalized['common']['system']['identity']['hostname']


def test_invalid_unregistered_observation_and_open_mapping_keys():
    secret = 'Synth-UnknownCapture-Token'
    raw = (f'{SET_COMMUNITY} {secret} authorization read-only\n'
           f'set system host-name {secret}\n{SET_OPAQUE} embedded-{secret}')
    captures = [
        dict(command=secret, output='unsupported', source_file=secret, captured_at=secret),
        dict(command='show version', output=f'Hostname: {secret}\nModel: vmx\nJunos: {secret}'),
    ]
    response = analyze_request(payload(raw, audit_mode='enriched', show_outputs=captures))
    validate_response(response, audit_mode='enriched')
    invalid, supported = response.operational_evidence.captures
    assert invalid.status == 'INVALID' and invalid.command == '[unsupported command omitted]'
    assert supported.identity == 'MATCHED'
    assert secret not in response.model_dump_json()
    document = normalize(raw, source_file=secret)
    document.common['extensions'] = {secret: {'identity': secret}}
    exported = document.model_dump(mode='json')
    assert exported['common']['extensions'] and secret not in json.dumps(exported)


def test_uri_userinfo_does_not_enter_the_process_url_cache():
    from urllib.parse import urlsplit

    encoded, decoded = 'SYNTH-URI%3Apass', 'SYNTH-URI:pass'
    raw = (f'set system archival configuration archive-sites "scp://user:{encoded}@backup.example/path"\n'
           f'{SET_OPAQUE} {encoded}-to-{decoded}')
    before = urlsplit.cache_info()
    document = normalize(raw)
    assert urlsplit.cache_info() == before
    public = document.model_dump_json()
    assert encoded not in public and decoded not in public


def test_opaque_cli_json_html_zip_before_harness(tmp_path):
    raw = f'{SET_COMMUNITY} "{SECRET}" authorization read-only\n{SET_OPAQUE} "{SECRET}-vendor"'
    config = tmp_path / 'input.set'
    config.write_text(raw, encoding='utf-8')
    root = (Path(__file__).resolve().parents[3] / 'routeur')
    run = subprocess.run([sys.executable, str(root / 'audit_cli.py'), str(config), '--output',
                          str(tmp_path / 'out'), '--os-family', 'junos',
                          '--benchmark', 'CIS_JUNIPER_OS_V2_1_0'],
                         capture_output=True, timeout=90)
    assert run.returncode == 0 and SECRET.encode() not in run.stdout + run.stderr
    archive_path = next((tmp_path / 'out').glob('*.zip'))
    assert SECRET not in archive_path.name
    with ZipFile(archive_path) as archive:
        assert set(archive.namelist()) == {'normalized.json', 'audit.json', 'report.html', 'report.json'}
        for name in archive.namelist():
            assert SECRET.encode() not in archive.read(name)
            assert escape(SECRET).encode() not in archive.read(name)


def test_opaque_http_and_invalid_request():
    from threading import Thread
    from urllib.error import HTTPError
    from urllib.request import Request, urlopen
    from webapp import Handler, LocalServer

    secret = 'Synth-Http-Opaque-J142'
    raw = f'{SET_COMMUNITY} {secret} authorization read-only\n{SET_OPAQUE} {secret}-vendor'
    server = LocalServer(('127.0.0.1', 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def request(body):
        return Request(f'http://127.0.0.1:{server.server_port}/api/analyze',
                       data=json.dumps(body).encode(), headers={'Content-Type': 'application/json'})

    try:
        with urlopen(request(payload(raw)), timeout=60) as response:
            public = response.read()
        assert secret.encode() not in public and b'vendor-id' in public
        with pytest.raises(HTTPError) as error:
            urlopen(request(payload(raw, business_context={secret: raw})), timeout=60)
        assert error.value.code == 400 and secret.encode() not in error.value.read()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_audit_rechecks_producer_seal_for_every_transaction():
    raw = 'set system host-name pristine\nset system services ssh root-login allow'
    document = normalize(raw)
    audit_configuration(document)
    exported = JunosConfiguration.model_validate(document.model_dump(mode='json'))
    with pytest.raises(ValueError, match='producing operation'):
        audit_configuration(exported)
    document.facts[0].annotations['extra'] = 'tampered'
    with pytest.raises(ValueError, match='producing operation'):
        audit_configuration(document)


def test_policy_and_evidence_are_local_to_each_concurrent_transaction():
    secret = 'Synth-J142-Isolated'
    peer = 'set interfaces fxp0 unit 0 family inet dhcp vendor-id '
    guarded = f'{peer}{secret}-vendor\n{SET_COMMUNITY} {secret} authorization read-only'
    unrelated = f'{peer}{secret}-vendor\n{SET_COMMUNITY} other-credential authorization read-only'
    with ThreadPoolExecutor(max_workers=4) as pool:
        responses = list(pool.map(analyze_request, map(payload, [guarded, unrelated] * 3)))
    for index, response in enumerate(responses):
        validate_response(response)
        assert (secret in response.model_dump_json()) == bool(index % 2)


def test_mid_audit_mutation_does_not_reuse_a_stale_index(monkeypatch):
    from juniper.rules import AUTOMATED_RULES
    raw = f'set system host-name pristine\n{SET_COMMUNITY} public authorization read-only'
    document = normalize(raw, source_kind='committed', input_completeness='complete')
    expected = audit_configuration(document).model_dump(mode='json')
    original = AUTOMATED_RULES['3.8']

    def mutate_original(view):
        document.facts[1].annotations['common_name_match'] = False
        return original(view)

    monkeypatch.setitem(AUTOMATED_RULES, '3.8', mutate_original)
    assert audit_configuration(document).model_dump(mode='json') == expected
    with pytest.raises(ValueError, match='producing operation'):
        audit_configuration(document)
