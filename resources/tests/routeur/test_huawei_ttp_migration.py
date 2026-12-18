"""Static checks and real TTP acceptance gates; never emulate TTP."""
import ast
import json
import re
from pathlib import Path
from xml.etree import ElementTree as ET
import pytest
from huawei.catalog import RULES, BY_ID
from huawei.ttp_engine import load_templates, extract_candidates, TTPError, TEMPLATE_DIR
from huawei import parse_huawei

MIGRATION = TEMPLATE_DIR.parent.parent / '../resources/huawei/documentation/TTP_MIGRATION_MANIFEST.json'

def test_catalog_and_template_inventory():
    manifest, dispatch, templates = load_templates()
    # Original migration inventory plus the exact-release H16 additions.
    assert len(RULES) == len(BY_ID) == len(manifest) == 203
    assert len(templates) == 11
    migration = json.loads(MIGRATION.read_text(encoding='utf-8'))
    seen = set()
    for filename, body in templates.items():
        root = ET.fromstring('<template>'+body+'</template>')
        variables = {}
        for line in root.find('vars').text.strip().splitlines():
            key, literal = line.split('=', 1)
            variables[key.strip()] = ast.literal_eval(literal.strip())
        for group in root.findall('group'):
            command = group.attrib['name'].removesuffix('*')
            assert command not in seen
            seen.add(command)
            assert group.attrib['method'] == 'table'
            entry = migration[command]
            assert entry['template'] == filename
            assert entry['context'] == BY_ID[command].context
            rows = group.text.strip().splitlines()
            assert len(rows) == len(entry['variants'])
            for row, parts in zip(rows, entry['variants']):
                prefix = 'VRPROW '+entry['context']+' {{ row_id | re("ROW_NUMBER") }} '
                assert row.startswith(prefix) and row.endswith(' VRPEND')
                actual = row[len(prefix):-7]
                expected = ''
                # Compare literal segments and capture regex values without invoking TTP.
                for name, pattern in parts:
                    if name == 'literal':
                        assert actual.startswith(pattern)
                        actual = actual[len(pattern):]
                    else:
                        match = re.match(r'\{\{ (\w+) \| re\("(\w+)"\) \}\}', actual)
                        assert match and match.group(1) == name
                        assert variables[match.group(2)] == pattern
                        re.compile(pattern)
                        actual = actual[match.end():]
                assert not actual
    assert seen == set(BY_ID)


def test_missing_ttp_is_explicit(monkeypatch):
    import sys
    monkeypatch.setitem(sys.modules, 'ttp', None)
    with pytest.raises(TTPError, match='TTP_DEPENDENCY_MISSING'):
        parse_huawei('sysname LAB\nreturn')


def test_real_ttp_candidates():
    # This is an acceptance test, not a static simulation. No skip.
    rows = [(1,'sysname LAB'),(2,'interface LoopBack0'),
            (3,'ip address 192.0.2.1 32'),(4,'ip address 192.0.2.1 32 garbage'),
            (5,'acl number 2000'),(6,'rule 10 deny source any'),
            (7,'idle-timeout 5 30'),(8,'idle-timeout 5')]
    matches = extract_candidates(rows)
    for line, context, command in [(1,'root','hostname'),(2,'root','interface'),(3,'interface','ipv4'),(5,'root','acl'),(6,'acl','acl_any'),(7,'vty','vty_timeout'),(8,'vty','vty_timeout')]:
        assert [r.id for r,a in matches[(line,context)]] == [command]
    assert not matches.get((4,'interface'))
    assert matches[(3,'interface')][0][1]['address'] == '192.0.2.1'
    assert matches[(7,'vty')][0][1]['seconds'] == '30'


def test_real_ttp_context_and_no_fallback():
    result = parse_huawei('sysname LAB\ninterface LoopBack0\n ip address 192.0.2.1 32\n#\nip address 192.0.2.2 32\nreturn')
    assert result.statements[2].command == 'ipv4'
    assert result.statements[4].status == 'unknown'
    assert result.statements[2].parents == (2,)
