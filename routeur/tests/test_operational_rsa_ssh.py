"""Phase 4 technical checks: synthetic public keys only, no private-key export."""
from dataclasses import replace
from datetime import datetime, timezone
import json
from tests.original_fixtures import original_fixture
import threading
from urllib.request import Request, urlopen
from zipfile import ZipFile

from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import pytest

from audit.configuration_facts import ConfigurationEvidence, ConfigurationFacts
from schemas.operational_evidence_v1 import Capture, OperationalPointer
from show_parsers.inputs import RawCapture, SupplementInput
from show_parsers.preflight import normalize_captures
from show_parsers.transaction import OperationalTransaction
from web_analysis import AnalysisResponse, analyze_request, validate_public_response

RSA = 'show crypto key mypubkey rsa'
SSH = 'show ip ssh'
IDS = ('2.1.1.1.3', '2.1.1.1.4', '2.1.1.1.5', '2.1.1.2')
CFG = 'version 15.4\nhostname R1\nip ssh rsa keypair-name SSH-KEY\n'


@pytest.fixture(scope='module')
def public_keys():
    # Only public DER is retained. Generated private objects are never serialized.
    return {bits: rsa.generate_private_key(public_exponent=65537, key_size=bits).public_key().public_bytes(
        Encoding.DER, PublicFormat.SubjectPublicKeyInfo) for bits in (1024, 2048, 3072)}


def block(data, name='SSH-KEY', announced=None, usage='General Purpose Key'):
    header = ('% Key pair was generated at: 10:00:00 UTC Nov 29 2026\n'
              f'Key name: {name}\nKey type: RSA KEYS' + (f' {announced} bits' if announced else '') +
              f'\n Storage Device: private-config\n Usage: {usage}\n Key is not exportable.\n')
    return header + (' Key Data:\n  ' + data.hex(' ', 4) + '\n' if data is not None else '')


def ssh(version='2.0', timeout=60, retries=3, enabled=True):
    return f'SSH {"Enabled" if enabled else "Disabled"} - version {version}\nAuthentication timeout: {timeout} secs; Authentication retries: {retries}'


def raw(command, text, complete='complete'):
    return dict(command=command, output=text, declared_completeness=complete)


def capture(command, text, complete='complete'):
    c, = normalize_captures((RawCapture(**raw(command, text, complete)),), 'R1')
    assert Capture.model_validate_json(c.model_dump_json()) == c
    return c


def run(*captures, configuration=CFG, completeness='complete'):
    result = analyze_request(dict(configuration=configuration + '\nend\n', audit_mode='enriched',
        input_completeness=completeness, show_outputs=list(captures)), official=False)
    validate_public_response(AnalysisResponse.model_validate_json(result.model_dump_json()), audit_mode='enriched')
    assert len(result.audit.findings) == 90 and result.audit.execution_counts['EXECUTED'] == 87
    assert not any(n.reason_code == 'INTERNAL_ERROR' for n in result.operational_evidence.needs)
    return result


def finding(result, cid):
    return next(f for f in result.audit.findings if f.check_id == 'CIS-' + cid)


def requests_rsa(result):
    return any(n.target and n.target.command == RSA and IDS[0] in n.controls
               for n in result.operational_evidence.needs)


@pytest.mark.parametrize('bits', [1024, 2048, 3072])
def test_rsa_der_size_and_no_raw_key_projection(public_keys, bits):
    c = capture(RSA, block(public_keys[bits]))
    key, = c.result.value('rsa_keys')
    assert key.decoded_bits == bits and key.announced_bits is None
    assert key.decode_state == 'VALID_DER' and key.size_consistency == 'consistent'
    assert c.qualified_completeness == 'complete'
    assert public_keys[bits].hex() not in c.model_dump_json()


def test_rsa_metadata_usage_conflict_and_invalid_der(public_keys):
    c = capture(RSA, block(public_keys[2048], announced=1024))
    assert c.result.value('rsa_keys')[0].size_consistency == 'conflict'
    for data in (public_keys[2048][:-1], public_keys[2048] + b'\x00', b'\x00' + public_keys[2048][1:]):
        row, = capture(RSA, block(data, announced=2048)).result.value('rsa_keys')
        assert row.decoded_bits is None and row.decode_state != 'VALID_DER'
    non_rsa = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    assert capture(RSA, block(non_rsa)).result.value('rsa_keys')[0].decode_state == 'NON_RSA'
    declared = capture(RSA, block(None, announced=2048))
    assert declared.result.value('rsa_keys')[0].decode_state == 'ABSENT'
    assert declared.qualified_completeness != 'complete'
    twin = block(public_keys[2048], usage='Signature Key') + block(public_keys[1024], usage='Encryption Key')
    assert len(capture(RSA, twin).result.value('rsa_keys')) == 2
    assert capture(RSA, block(public_keys[2048]) * 2).result.status == 'INVALID'
    locked = block(public_keys[2048]).replace('Key is not exportable.', '*** The key is protected and LOCKED. ***\nKey is exportable. Redundancy enabled.')
    row, = capture(RSA, locked).result.value('rsa_keys')
    assert row.protection == 'locked' and row.exportable is True
    assert capture(RSA, '-----BEGIN RSA PRIVATE KEY-----\nPRIVATE_CANARY').result.status == 'INVALID'


@pytest.mark.parametrize('version', ['1.5', '1.99', '2.0'])
def test_ssh_exact_version_and_algorithm_extras(version):
    c = capture(SSH, ssh(version) + '\nAuthentication methods:publickey,password\n'
        'Hostkey Algorithms:ssh-rsa\nEncryption Algorithms:aes128-ctr\n'
        'MAC Algorithms:hmac-sha2-256\nKEX Algorithms:diffie-hellman-group14-sha1\n'
        'Minimum expected Diffie Hellman key size : 4096 bits')
    assert c.result.value('ssh_version') == version
    assert c.result.value('timeout') == 60 and c.result.value('retries') == 3
    assert '4096' not in c.model_dump_json()


def test_missing_fields_disabled_and_out_of_domain():
    c = capture(SSH, 'SSH Enabled - version 2.0')
    assert c.result.value('timeout') is None and c.result.value('retries') is None
    for text in (ssh(enabled=False), '%SSH has not been enabled', '%Please create RSA keys to enable SSH.'):
        assert capture(SSH, text).result.value('enabled') is False
    for text in (ssh(timeout=121), ssh(retries=6), ssh() + '\nSSH Disabled - version 1.5'):
        assert capture(SSH, text).result.status == 'INVALID'


def test_documented_ssh_extras_and_partial_configuration():
    extra = ('\nIOS Keys in SECSH format(ssh-rsa, base64 encoded): LABEL\n'
             'Modulus Size : 2048 bits\nssh-rsa AAAAB3NzaC1yc2EAAAADAQAB\n'
             'IOS Keys in SECSH format(ssh-ec, base64 encoded): NONE')
    c = capture(SSH, ssh() + extra)
    assert c.result.status == 'SUCCESS'
    assert 'LABEL' not in c.model_dump_json() and 'AAAAB3' not in c.model_dump_json()
    r = run(raw(SSH, ssh() + extra), completeness='partial')
    assert tuple(finding(r, cid).status.value for cid in IDS[1:]) == ('PASS',) * 3
    disabled = ('SSH Disabled - version 1.99\n'
                '%Please create RSA keys to enable SSH (and of atleast 768 bits for SSH v2).\n'
                'Authentication timeout: 120 secs; Authentication retries: 3\n'
                'IOS Keys in SECSH format(ssh-rsa, base64 encoded): NONE')
    c = capture(SSH, disabled)
    assert c.result.status == 'SUCCESS' and c.result.value('enabled') is False
    assert c.result.value('rsa_keys_absent') is None
    r = run(raw(SSH, disabled))
    assert finding(r, IDS[0]).status.value == 'NEEDS_REVIEW'
    assert not any(n.target and n.target.command == SSH for n in r.operational_evidence.needs)


def test_preflight_is_still_command_specific(public_keys):
    for command, text in ((RSA, '%Please create RSA keys to enable SSH.'),
                          (SSH, '% Key pair was generated at: 10:00:00 UTC Nov 29 2026'),
                          (SSH, '% Invalid input detected')):
        assert 'CLI_ERROR' in capture(command, text).diagnostics
    for text, code in ((block(public_keys[2048]) + '\n--More--', 'PAGINATED'),
                       ('R2#show crypto key mypubkey rsa\n' + block(public_keys[2048]) + '\nR2#', 'DEVICE_MISMATCH'),
                       (block(public_keys[2048]) + '\nR1#show ip ssh', 'MULTIPLE_COMMANDS')):
        c = capture(RSA, text)
        assert code in c.diagnostics and not c.result.fields
    assert 'FILTERED' in capture(RSA + ' | include Key', block(public_keys[2048])).diagnostics
    assert capture(RSA, '').result.status == 'INVALID'


@pytest.mark.parametrize('bits,expected', [(1024, 'FAIL'), (2048, 'PASS'), (3072, 'PASS')])
def test_explicit_rsa_selection(public_keys, bits, expected):
    result = run(raw(RSA, block(public_keys[bits])))
    assert finding(result, IDS[0]).status.value == expected
    assert finding(result, IDS[0]).operational_sources == ('capture-1',)


def test_weak_selected_key_other_keys_and_usage_are_not_substituted(public_keys):
    result = run(raw(RSA, block(public_keys[1024]) + block(public_keys[3072], name='PKI-KEY') +
                         block(public_keys[3072], name='SSH-KEY.server')))
    assert finding(result, IDS[0]).status.value == 'FAIL'
    for text in (block(public_keys[2048], usage='Signature Key') + block(public_keys[1024], usage='Encryption Key'),
                 block(public_keys[2048], announced=1024), block(public_keys[2048][:-1], announced=2048),
                 block(None, announced=2048)):
        assert finding(run(raw(RSA, text)), IDS[0]).status.value == 'NEEDS_REVIEW'
    assert finding(run(raw(RSA, block(public_keys[2048], name='OTHER'))), IDS[0]).status.value == 'FAIL'
    assert finding(run(raw(RSA, block(public_keys[2048])), configuration='hostname R1'), IDS[0]).status.value == 'NEEDS_REVIEW'
    assert finding(run(raw(SSH, '%Please create RSA keys to enable SSH.')), IDS[0]).status.value == 'FAIL'
    assert finding(run(raw(SSH, '%Please create RSA keys to enable SSH.', 'partial')), IDS[0]).status.value == 'NEEDS_REVIEW'
    assert finding(run(raw(SSH, '%SSH has not been enabled')), IDS[0]).status.value == 'NEEDS_REVIEW'


@pytest.mark.parametrize('rewrite', ['no ip ssh rsa keypair-name', 'no ip ssh rsa keypair-name SSH-KEY',
                                   'default ip ssh rsa keypair-name', 'ip ssh rsa keypair-name SSH-KEY unknown'])
def test_key_selection_rewrites_revoke_old_positive_proof(public_keys, rewrite):
    r = run(raw(RSA, block(public_keys[2048])), configuration=CFG + rewrite + '\n')
    assert finding(r, IDS[0]).status.value == 'NEEDS_REVIEW'
    if 'unknown' not in rewrite:
        assert r.normalized['system']['management']['ssh']['rsa_keypair_name'] is None


def test_selection_context_and_qualified_later_rewrite(public_keys):
    r = run(raw(RSA, block(public_keys[2048])), configuration=CFG + 'no ip ssh rsa keypair-name OTHER\n')
    assert finding(r, IDS[0]).status.value == 'NEEDS_REVIEW'
    cfg = 'hostname R1\nip ssh rsa keypair-name SSH-KEY unknown\nip ssh rsa keypair-name SSH-KEY\n'
    assert finding(run(raw(RSA, block(public_keys[2048])), configuration=cfg), IDS[0]).status.value == 'PASS'
    cfg = 'hostname R1\ninterface Ethernet0/0\n ip ssh rsa keypair-name SSH-KEY\n'
    assert finding(run(raw(RSA, block(public_keys[2048])), configuration=cfg), IDS[0]).status.value == 'NEEDS_REVIEW'


def test_generation_history_is_not_operational_key_presence():
    r = run(configuration=CFG + 'crypto key generate rsa general-keys modulus 2048\n')
    assert finding(r, IDS[0]).status.value == 'NEEDS_REVIEW'
    assert any(n.target and n.target.command == RSA for n in r.operational_evidence.needs)


@pytest.mark.parametrize('version,timeout,retries,expected', [
    ('2.0', 60, 3, ('PASS', 'PASS', 'PASS')),
    ('1.99', 120, 5, ('NEEDS_REVIEW', 'FAIL', 'FAIL')),
    ('1.5', 0, 4, ('NEEDS_REVIEW', 'FAIL', 'FAIL')),
])
def test_ssh_control_domains_and_normative_needs(version, timeout, retries, expected):
    r = run(raw(SSH, ssh(version, timeout, retries)))
    assert tuple(finding(r, cid).status.value for cid in IDS[1:]) == expected
    if timeout in (0, 120):
        assert any(n.reason_code == 'NORMATIVE_AMBIGUITY' and IDS[1] in n.controls for n in r.operational_evidence.needs)
        assert not any(n.target and n.target.command == SSH for n in r.operational_evidence.needs)


def test_conflicting_config_show_and_disabled_service():
    cfg = CFG + 'ip ssh version 2\nip ssh time-out 60\nip ssh authentication-retries 3\n'
    r = run(raw(SSH, ssh('1.99', 120, 5)), configuration=cfg)
    assert all(finding(r, cid).status.value == 'NEEDS_REVIEW' for cid in IDS[1:])
    assert all(finding(r, cid).evidence and finding(r, cid).operational_sources for cid in IDS[1:])
    disabled = run(raw(SSH, ssh(enabled=False)), configuration=cfg)
    assert finding(disabled, IDS[3]).status.value == 'NEEDS_REVIEW'
    assert all(finding(disabled, cid).status.value == 'PASS' for cid in IDS[1:3])
    unknown = run(raw(SSH, 'SSH Enabled - version 2.0'))
    assert finding(unknown, IDS[1]).status.value == 'NEEDS_REVIEW'
    assert finding(unknown, IDS[2]).status.value == 'NEEDS_REVIEW'
    assert finding(unknown, IDS[3]).status.value == 'PASS'


@pytest.mark.parametrize('version,observed,expected', [
    (1, None, 'FAIL'), (2, None, 'NEEDS_REVIEW'),
    (1, '1.5', 'FAIL'), (2, '2.0', 'PASS'),
    (2, '1.99', 'NEEDS_REVIEW'), (1, '2.0', 'NEEDS_REVIEW'),
    (None, '1.99', 'FAIL'), (None, '1.5', 'FAIL'), (None, '2.0', 'PASS'),
])
def test_ssh_version_configured_and_observed_matrix(version, observed, expected):
    config = CFG + (f'ip ssh version {version}\n' if version is not None else '')
    captures = [raw(SSH, ssh(observed))] if observed is not None else []
    f = finding(run(*captures, configuration=config), IDS[3])
    assert f.status.value == expected
    if version == 1 and observed is None:
        assert f.applicability == 'APPLICABLE'
        assert 'configured' in f.reason and 'SSH activation is unknown' in f.reason
        assert not f.operational_sources
        assert any(e.json_pointer == '/system/management/ssh/version' and e.observed_value == 1
                   for e in f.evidence)


@pytest.mark.parametrize('rewrite', ['no ip ssh version 1', 'ip ssh version 3'])
def test_ssh_v1_rewrite_does_not_prove_configured_violation(rewrite):
    r = run(configuration=CFG + 'ip ssh version 1\n' + rewrite + '\n')
    assert finding(r, IDS[3]).status.value == 'NEEDS_REVIEW'


@pytest.mark.parametrize('observations', [
    ('% Invalid input detected',),
    (ssh('1.5') + '\nSSH Enabled - version 2.0',),
    (ssh('1.5'), ssh('2.0')),
])
def test_ssh_rejected_capture_is_not_an_absent_capture(observations):
    r = run(*(raw(SSH, output) for output in observations), configuration=CFG + 'ip ssh version 1\n')
    f = finding(r, IDS[3])
    assert f.status.value == 'NEEDS_REVIEW' and f.operational_sources
    assert all(not c.result.fields for c in r.operational_evidence.captures)


def test_rsa_missing_selected_key_checks_ssh_state(public_keys):
    data = block(public_keys[3072], name='OTHER-KEY')
    r = run(raw(RSA, data), raw(SSH, ssh()))
    f = finding(r, IDS[0])
    assert f.status.value == 'NEEDS_REVIEW' and 'disagree' in f.reason
    assert f.operational_sources == ('capture-1', 'capture-2')
    assert not requests_rsa(r)
    f = finding(run(raw(RSA, data)), IDS[0])
    assert f.status.value == 'FAIL' and f.operational_sources == ('capture-1',)
    assert 'qualified complete inventory' in f.reason
    assert finding(run(raw(RSA, data, 'partial')), IDS[0]).status.value == 'NEEDS_REVIEW'
    r = run(raw(RSA, block(public_keys[2048])), raw(SSH, '%Please create RSA keys to enable SSH.'))
    assert finding(r, IDS[0]).status.value == 'NEEDS_REVIEW'


@pytest.mark.parametrize('bits,truncate,completeness,expected', [
    (1024, None, 'partial', 'FAIL'), (1024, 'other', 'complete', 'FAIL'),
    (2048, None, 'partial', 'NEEDS_REVIEW'), (2048, 'other', 'complete', 'NEEDS_REVIEW'),
    (1024, 'selected', 'complete', 'NEEDS_REVIEW'),
])
def test_rsa_selected_key_proof_in_partial_inventory(public_keys, bits, truncate, completeness, expected):
    der = public_keys[bits]
    output = block(der[:-1] if truncate == 'selected' else der)
    if truncate == 'other':
        output += block(public_keys[3072][:-1], name='OTHER-KEY')
    r = run(raw(RSA, output, completeness))
    f = finding(r, IDS[0])
    c, = r.operational_evidence.captures
    assert c.qualified_completeness == 'partial'
    assert f.status.value == expected and f.operational_sources == (c.capture_id,)
    assert requests_rsa(r) == (expected == 'NEEDS_REVIEW')
    if expected == 'FAIL':
        selected = next(key for key in c.result.value('rsa_keys') if key.key_name == 'SSH-KEY')
        assert selected.decode_state == 'VALID_DER' and selected.decoded_bits == 1024
        assert any(e.json_pointer == '/system/management/ssh/rsa_keypair_name'
                   and e.observed_value == selected.key_name for e in f.evidence)


def test_rsa_unknown_key_metadata_cannot_supply_individual_proof(public_keys):
    selected = block(public_keys[1024]).replace('Key type: RSA KEYS', 'Key type: EC KEYS')
    other = block(public_keys[3072][:-1], name='OTHER-KEY')
    r = run(raw(RSA, selected + other))
    assert finding(r, IDS[0]).status.value == 'NEEDS_REVIEW'
    assert r.operational_evidence.captures[0].result.value('rsa_keys') is None
    assert requests_rsa(r)


@pytest.mark.parametrize('reject', ['pagination', 'duplicate_row', 'duplicate_capture', 'conflicting_captures'])
def test_rsa_rejected_capture_cannot_supply_individual_proof(public_keys, reject):
    weak = block(public_keys[1024])
    outputs = {
        'pagination': [weak + '\n--More--'],
        'duplicate_row': [weak * 2],
        'duplicate_capture': [weak, weak],
        'conflicting_captures': [weak, block(public_keys[3072])],
    }[reject]
    r = run(*(raw(RSA, output) for output in outputs))
    assert finding(r, IDS[0]).status.value == 'NEEDS_REVIEW' and requests_rsa(r)
    assert all(not c.result.fields for c in r.operational_evidence.captures)


def test_rsa_needs_distinguish_selection_from_collectable_inventory(public_keys):
    qualified = block(public_keys[1024])
    unrelated = block(public_keys[3072], name='OTHER-KEY')
    homonyms = block(public_keys[1024], usage='Signature Key') + block(public_keys[2048], usage='Encryption Key')
    for config, data in ((CFG, homonyms), ('hostname R1\n', qualified), ('hostname R1\n', qualified + unrelated)):
        r = run(raw(RSA, data), configuration=config)
        assert finding(r, IDS[0]).status.value == 'NEEDS_REVIEW'
        assert r.operational_evidence.captures[0].qualified_completeness == 'complete'
        assert not requests_rsa(r)
        assert not any(n.reason_code == 'NORMATIVE_AMBIGUITY' and IDS[0] in n.controls
                       for n in r.operational_evidence.needs)
    assert requests_rsa(run())
    assert requests_rsa(run(raw(RSA, '% Invalid input detected')))
    assert requests_rsa(run(raw(RSA, block(None, announced=2048))))


def test_typed_rsa_pointers_and_transaction_seal(public_keys):
    doc = {'system': {'identity': {'hostname': 'R1'}}}
    op = 'a' * 32
    config = ConfigurationEvidence._create(doc, operation_id=op, declared_os_family='ios',
        received_at=datetime.now(timezone.utc), facts=ConfigurationFacts())
    tx = OperationalTransaction.from_raw(doc, config, SupplementInput(audit_mode='enriched',
        show_outputs=[raw(RSA, block(public_keys[2048])), raw(SSH, ssh())]))
    pointer = OperationalPointer(operation_id=op, source='operational', capture_id='capture-1',
        json_pointer='/result/fields/0/value/0/decoded_bits', observed_value=2048)
    assert tx.validates_pointer(doc, op, pointer)
    assert not tx.validates_pointer(doc, op, pointer.model_copy(update={'observed_value': 1024}))
    assert not tx.validates_pointer(doc, op, pointer.model_copy(update={'capture_id': 'capture-2'}))
    assert not tx.validates_pointer(doc, op, pointer.model_copy(update={'json_pointer': '/result/fields/0/value/0/raw'}))
    view = tx.project(doc, op)
    with pytest.raises(ValueError):
        replace(tx, _observations=view.model_copy(update={'captures': ()})).project(doc, op)
    cold = ConfigurationEvidence.model_validate_json(config.model_dump_json())
    with pytest.raises(ValueError):
        OperationalTransaction.from_raw(doc, cold, SupplementInput(audit_mode='enriched'))
    with pytest.raises(ValueError):
        SupplementInput(audit_mode='enriched', operational_evidence=view.model_dump(mode='json'))


def test_supplied_zip_examples_are_data_not_independent_oracles():
    path = original_fixture('PHASE4_EXEMPLES_RSA_SSH.zip')
    if not path.is_file():
        pytest.skip('Optional user-supplied Phase 4 format examples absent')
    with ZipFile(path) as z:
        for label, expected in [('A', ('PASS', 'PASS', 'PASS', 'PASS')),
                                ('B', ('FAIL', 'NEEDS_REVIEW', 'FAIL', 'FAIL'))]:
            prefix = f'PHASE4_EXEMPLES_RSA_SSH/EXEMPLE-{label}/'
            cfg = z.read(prefix + 'configuration_extrait.txt').decode('utf-8-sig')
            caps = [raw(command, z.read(prefix + filename).decode('utf-8-sig')) for command, filename in
                    [(RSA, 'show_crypto_key_mypubkey_rsa.txt'), (SSH, 'show_ip_ssh.txt')]]
            r = run(*caps, configuration=cfg)
            assert tuple(finding(r, cid).status.value for cid in IDS) == expected


def test_http_scope_exports_and_public_serialization(public_keys):
    from webapp import Handler, LocalServer, get_catalog_metadata
    metadata = get_catalog_metadata()['audit_profile']
    assert (metadata['enriched_eligible_controls'], metadata['enriched_automatic_controls'],
            metadata['enriched_level_1_controls'], metadata['enriched_level_2_controls']) == (90, 87, 53, 37)
    with LocalServer(('127.0.0.1', 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for mode, count, weak_and_v1 in [('configuration_only', 88, False), ('enriched', 90, False),
                                              ('enriched', 90, True)]:
                payload = dict(configuration=CFG + 'end\n', os_family='ios', input_completeness='complete', audit_mode=mode)
                if weak_and_v1:
                    payload['configuration'] = CFG + 'ip ssh version 1\nend\n'
                    payload['show_outputs'] = [raw(RSA, block(public_keys[1024]), 'partial')]
                elif mode == 'enriched':
                    payload['show_outputs'] = [raw(RSA, block(public_keys[2048])), raw(SSH, ssh())]
                request = Request(f'http://127.0.0.1:{server.server_port}/api/analyze', data=json.dumps(payload).encode(),
                                  headers={'Content-Type': 'application/json'})
                with urlopen(request, timeout=60) as response:
                    assert response.status == 200
                    body = json.loads(response.read())
                exported = body.pop('audit_export')
                body.pop('duration_ms')
                dto = AnalysisResponse.model_validate_json(json.dumps(body))
                validate_public_response(dto, audit_mode=mode)
                assert len(dto.audit.findings) == len(exported['findings']) == count
                assert dto.audit.execution_counts == {'EXECUTED': count - 3, 'NO_EVALUATOR': 0, 'MANUAL': 3}
                if mode == 'enriched':
                    assert not dto.audit.scope.excluded_controls
                    assert 'Key Data' not in json.dumps(body)
                    if weak_and_v1:
                        rsa_finding = finding(dto, IDS[0])
                        version_finding = finding(dto, IDS[3])
                        assert rsa_finding.status.value == version_finding.status.value == 'FAIL'
                        assert rsa_finding.operational_sources == ('capture-1',)
                        assert not version_finding.operational_sources
                        assert not requests_rsa(dto)
                        exported_status = {f['check_id']: f['status'] for f in exported['findings']}
                        assert exported_status[rsa_finding.check_id] == exported_status[version_finding.check_id] == 'FAIL'
                    else:
                        assert tuple(finding(dto, cid).status.value for cid in IDS) == ('PASS',) * 4
        finally:
            server.shutdown()
            thread.join(timeout=5)
