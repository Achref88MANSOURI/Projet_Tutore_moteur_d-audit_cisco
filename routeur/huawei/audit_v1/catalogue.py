"""Load the supplied catalogue without duplicating its normative metadata."""
from collections import Counter
from functools import lru_cache
import json
from pathlib import Path

BENCHMARK_ID = 'huawei-netengine-v1.0'
STATIC_BENCHMARK_ID = 'huawei-netengine-v1.1'
BENCHMARK_IDS = (BENCHMARK_ID, STATIC_BENCHMARK_ID)
CATALOGUE = Path(__file__).resolve().parents[3] / 'Huawei_Audit_Control_Catalog_V1'
STATIC_CATALOGUE = CATALOGUE.with_name('Huawei_Audit_Control_Catalog_V1_1')


@lru_cache(maxsize=1)
def load_static_catalogue():
    data = json.loads((STATIC_CATALOGUE / 'CONTROL_CATALOG.json').read_text(encoding='utf-8'))
    original, _, _ = load_catalogue()
    if (data['benchmark'] != STATIC_BENCHMARK_ID
            or list(data['controls']) != [row['control_id'] for row in original]):
        raise ValueError('HUAWEI_STATIC_CATALOGUE_MISMATCH')
    return data['controls']


@lru_cache(maxsize=1)
def load_catalogue():
    def read(name):
        return json.loads((CATALOGUE / (name + '.json')).read_text(encoding='utf-8-sig'))

    controls = read('CONTROL_CATALOG')
    policies = read('POLICY_PARAMETERS')['controls']
    commands = read('COMMAND_INVENTORY')
    by_id = {row['command_id']: row for row in commands}
    if len(controls) != 69 or len({c['control_id'] for c in controls}) != 69:
        raise ValueError('HUAWEI_CATALOG_CONTROL_IDS')
    if len(by_id) != 126 or len({(r['syntax'], r['cli_context']) for r in commands}) != 126:
        raise ValueError('HUAWEI_CATALOG_COMMAND_IDS')
    if Counter(c['core_classification'] for c in controls) != {'CORE-A': 13, 'CORE-B': 56}:
        raise ValueError('HUAWEI_CATALOG_CLASSES')
    if set(policies) != {c['control_id'] for c in controls if c['core_classification'] == 'CORE-B'}:
        raise ValueError('HUAWEI_CATALOG_POLICY_IDS')
    for c in controls:
        for command in c['cli_commands'] + c['dependencies']['relations']:
            original = by_id.get(command['command_id'])
            if original is None or (command['syntax'], command['view']) != (
                original['syntax'], original['cli_context']
            ) or c['control_id'] not in original['controls']:
                raise ValueError('HUAWEI_CATALOG_COMMAND_REFERENCE')
        schema = {p['name'] for p in policies.get(c['control_id'], ())}
        comparison = c['expected_values']
        if comparison['source'] == 'policy' and comparison['operand'].removeprefix('$') not in schema:
            raise ValueError('HUAWEI_CATALOG_POLICY_REFERENCE')
    return controls, policies, commands
