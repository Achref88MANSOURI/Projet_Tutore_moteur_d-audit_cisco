"""Detect cross-field secret reuse in memory; persist only masked diagnostics."""
import hashlib
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'routeur'))
from juniper.operation import analyze_request
from validation_runner import register_secrets, safe


def main():
    folder = ROOT / 'Junos_6_tests/06_supervision_xml'
    raw = (folder / 'configuration.xml').read_text(encoding='utf-8')
    tree = ET.fromstring(raw)
    name = tree.findtext('./system/host-name')
    community = tree.findtext('./snmp/community/name')
    assert name == community
    # No expected file, substituted configuration or precomputed evidence enters this call.
    response = analyze_request({'configuration': raw, 'os_family': 'junos',
        'configuration_source': 'committed', 'input_completeness': 'complete',
        'source_format': 'xml', 'platform': 'vmx', 'profile_level': 2, 'include_lower': True})
    data = response.model_dump(mode='json')
    pointers = []
    def visit(value, pointer=''):
        if isinstance(value, dict):
            for key, child in value.items():
                visit(child, pointer + '/' + key)
        elif isinstance(value, list):
            for index, child in enumerate(value):
                visit(child, pointer + '/' + str(index))
        elif isinstance(value, str) and community in value:
            pointers.append(pointer)
    visit(data)
    assert data['normalized']['common']['system']['identity']['hostname'] == community
    assert pointers
    register_secrets(raw)
    # Persist and remask existing validation copies only; never modify corpus/app.
    out = Path(__file__).resolve().parent
    for path in out.rglob('*'):
        if path.is_file() and path.suffix in ('.json', '.csv', '.md'):
            text = path.read_text(encoding='utf-8-sig')
            masked = safe(text)
            if text != masked:
                path.write_text(masked, encoding='utf-8')
    diagnosis = {
        'lab': 'LAB-06', 'status': 'CONFIRMED',
        'credential_literal_sha256': hashlib.sha256(community.encode()).hexdigest(),
        'raw_value_persisted': False, 'input_roles_equal': ['hostname', 'SNMP community'],
        'configuration_lines': {'hostname': 5, 'community': 101},
        'public_response_unmasked_occurrence_count': len(pointers), 'public_response_pointers': pointers,
        'masked_community_path_present': any(f.path[:2] == ('snmp', 'community') and f.path[2].startswith('community-')
                                              for f in __import__('juniper.normalize', fromlist=['normalize']).normalize(raw).facts),
        'responsible': {'file': 'routeur/juniper/normalize.py', 'symbol': '_redact',
                        'description': 'Contextual redaction pseudonymizes the community path but preserves its literal in other fields.'},
        'priority': 'P0', 'category': 'EVIDENCE_ERROR',
        'scope': 'Confidentiality of public exports when a secret is repeated as a hostname or other nonsensitive-looking value.',
        'note': 'No real credential disclosed; corpus is synthetic. The harness now masks known corpus credential literals across exported copies. Application source remains unchanged.',
        'regression_recommended': 'Repeat one credential in hostname/description/banner; assert its literal is absent from the entire serialized public response, without manufacturing a compliance result.'}
    (out / 'secret_masking_diagnosis.json').write_text(json.dumps(diagnosis, indent=2) + '\n', encoding='utf-8')
    print('Confirmed cross-field credential exposure; raw literals masked in validation copies; pointers:', len(pointers))


if __name__ == '__main__':
    main()
