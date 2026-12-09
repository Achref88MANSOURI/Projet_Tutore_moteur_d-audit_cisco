"""Independent corpus checks; never imports or executes the application."""
import csv
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import shlex
import xml.etree.ElementTree as ET

BASE = Path(__file__).resolve().parents[1]
CORPUS = BASE / 'Junos_6_tests'
OUT = Path(__file__).resolve().parent


def lexical_balance(text):
    stack = []
    quoted = escaped = False
    for char in text:
        if escaped:
            escaped = False
        elif char == '\\' and quoted:
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif not quoted and char in '{[':
            stack.append(char)
        elif not quoted and char in '}]':
            if not stack or stack.pop() != {'}': '{', ']': '['}[char]:
                return False
    return not quoted and not stack


def main():
    manifest = json.loads((CORPUS / 'manifest.json').read_text(encoding='utf-8'))
    with (CORPUS / 'expected_controls.csv').open(encoding='utf-8-sig', newline='') as stream:
        csv_rows = list(csv.DictReader(stream))
    csv_keys = {(r['scenario'], r['cis_id']): r['expected'] for r in csv_rows}
    assert len(csv_keys) == len(csv_rows) == 85
    assert len({r['cis_id'] for r in csv_rows}) == 18
    report = {'phase': 'A', 'application_executed': False, 'scenario_count': len(manifest),
              'verdict_expectations': len(csv_rows), 'distinct_controls': 18, 'labs': []}
    for number, entry in enumerate(manifest, 1):
        folder = CORPUS / entry['scenario']
        scenario = json.loads((folder / 'scenario.json').read_text(encoding='utf-8'))
        expected = json.loads((CORPUS / entry['oracle']).read_text(encoding='utf-8'))
        raw = (CORPUS / entry['config']).read_text(encoding='utf-8')
        assert scenario['source_format'] == entry['format']
        assert scenario['input_file'] == Path(entry['config']).name
        expectations = expected['expected_findings']
        assert len(expectations) == entry['expectations']
        assert len({r['cis_id'] for r in expectations}) == len(expectations)
        for row in expectations:
            assert csv_keys[(entry['scenario'], row['cis_id'])] == row['expected']
        if entry['format'] == 'xml':
            root = ET.fromstring(raw)
            assert root.tag == 'configuration'
            syntax = 'XML well-formed by independent stdlib parser'
        elif entry['format'] == 'set':
            for line in raw.splitlines():
                words = shlex.split(line)
                assert words and words[0] in {'set', 'deactivate'}
                assert len(words) >= 3
            syntax = 'set/deactivate records tokenized independently; balanced quoting'
        else:
            assert lexical_balance(raw)
            syntax = 'independent brace/bracket/quote balance; manual statement inspection'
        addresses = re.findall(r'(?<![A-Za-z0-9])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,3})?', raw)
        for address in addresses:
            ipaddress.ip_interface(address) if '/' in address else ipaddress.ip_address(address)
        for address in re.findall(r'2001:db8:[0-9a-fA-F:]+/\d+', raw):
            ipaddress.ip_interface(address)
        report['labs'].append({
            'lab': f'LAB-{number:02}', 'scenario': entry['scenario'], 'format': entry['format'],
            'configuration_sha256': hashlib.sha256(raw.encode()).hexdigest(),
            'line_count': len(raw.splitlines()), 'syntax_check': syntax,
            'ip_literals_checked': len(addresses), 'expectations': len(expectations),
            'metadata_mapping_review': 'source/complete/profile/format explicit; vMX is a declared synthetic assumption',
            'manual_structure_review': 'interface units, next-hop subnets and references inspected; negative cases intentional',
            'limitations': ['No Junos commit check or hardware validation',
                            'Synthetic credentials are not validated authentication material',
                            'Expected oracle remains subject to targeted normative review'],
        })
    report['sources'] = [
        {'subject': 'XML syslog contents/facility and severity',
         'url': 'https://www.juniper.net/documentation/en_US/day-one-books/archive/DO_Navigating_Junos_XML_Hierarchy.pdf',
         'scope': 'Official XML hierarchy examples; no general version qualification'},
        {'subject': 'SNMP XML client-address-list structure',
         'url': 'https://www.netconfcentral.org/modules/junos-conf-snmp/2019-01-01/source/raw/',
         'scope': 'Juniper-authored YANG mirror, revision description 21.3R1.9; not a schema validation of 18.3R1.9'},
    ]
    (OUT / 'corpus_review.json').write_text(json.dumps(report, ensure_ascii=True, indent=2) + '\n', encoding='utf-8')
    print('Phase A static checks: 6 configurations, 85 expectations, 18 controls; no application call')


if __name__ == '__main__':
    main()
