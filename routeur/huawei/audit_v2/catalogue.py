"""Independent V2 requirements. Historical identifiers are trace links only."""
import json
from functools import lru_cache
from pathlib import Path

ID = 'huawei-netengine-v2.0'
DIRECTORY = Path(__file__).resolve().parents[3] / 'Huawei_Audit_Control_Catalog_V2'
VERDICTS = ('PASS', 'FAIL', 'NOT_APPLICABLE', 'UNKNOWN')


@lru_cache(maxsize=1)
def catalogue():
    data = json.loads((DIRECTORY / 'CONTROL_CATALOG.json').read_text(encoding='utf8'))
    controls = {control['id']: control for control in data['controls']}
    if data['benchmark'] != ID or len(controls) != len(data['controls']) or not controls:
        raise ValueError('HUAWEI_V2_CATALOGUE_INVALID')
    return controls


@lru_cache(maxsize=1)
def defaults():
    data = json.loads((DIRECTORY / 'HUAWEI_DEFAULTS_REGISTRY.json').read_text(encoding='utf8'))
    if data['benchmark'] != ID:
        raise ValueError('HUAWEI_V2_REGISTRY_INVALID')
    return {entry['id']: entry['native'] for entry in data['behaviors'] if entry['native'] is not None}
