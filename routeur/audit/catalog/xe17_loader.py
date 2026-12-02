"""Source-derived catalogue. No runtime PDF dependency or CLI parsing."""
import json
from pathlib import Path
from collections import Counter
import re

BENCHMARK_ID = 'CIS_IOS_XE_17_V2_2_2'
LEGACY_ID = 'CIS_IOS15_V4_1_1'
XE17_SCOPE_ID = BENCHMARK_ID + '_RUNNING_CONFIG'
XE17_ENRICHED_SCOPE_ID = BENCHMARK_ID + '_ENRICHED'
XE17_PROFILE_NAME = 'CIS IOS XE 17 v2.2.2 Level 1 + Level 2'


class BenchmarkMismatch(ValueError):
    pass


def require_version_family(version, major):
    match = re.match(r'^([0-9]+)(?:[.\s]|$)', version or '')
    if match and int(match[1]) != major:
        raise BenchmarkMismatch(f'Le référentiel sélectionné exige une version {major}.x.')


def check_version(version):
    require_version_family(version, 17)
    return bool(re.fullmatch(r'17\.[0-9]+(?:\.[0-9]+[a-zA-Z]?)?', version or ''))


NATIVE_IDS = frozenset({'1.1.5','1.2.9','1.2.10','1.3.4','1.5.7','1.5.8','2.1.1.1.4','2.2.1','2.2.8'})


class CISIOSXE17Catalog:
    def __init__(self):
        payload = json.loads(Path(__file__).with_name('cis_iosxe17_v2_2_2.json').read_text(encoding='utf-8'))
        self.metadata = payload['metadata']
        self.controls = payload['controls']
        ids = [c['id'] for c in self.controls]
        if self.metadata['benchmark_id'] != BENCHMARK_ID or len(ids) != 84 or len(set(ids)) != 84:
            raise ValueError('Invalid XE17 catalogue identity')
        if Counter(c['strategy'] for c in self.controls) != {'shared':42,'native':9,'manual':33}:
            raise ValueError('Invalid XE17 implementation inventory')
        if Counter((c['profile_level'],c['assessment']) for c in self.controls) != {('Level 1','Automated'):51,('Level 1','Manual'):24,('Level 2','Manual'):9}:
            raise ValueError('Invalid XE17 profile inventory')
        if {c['id'] for c in self.controls if c['strategy']=='native'} != NATIVE_IDS:
            raise ValueError('Invalid native control mapping')
        if any(not re.fullmatch(r'[1-3](?:\.[0-9]+){2,4}', c['id'])
               or c['family'] != '.'.join(c['id'].split('.')[:2])
               or (c['strategy'] == 'manual') != (c['assessment'] == 'Manual')
               or type(c['page']) is not int or c['page'] < 1
               for c in self.controls):
            raise ValueError('Invalid XE17 control metadata')
        shared = [c['legacy_id'] for c in self.controls if c['strategy']=='shared']
        if any(not x for x in shared) or len(shared) != len(set(shared)):
            raise ValueError('Ambiguous shared mapping')
        self._lookup = {c['id']:c for c in self.controls}

    def control(self, control_id):
        return self._lookup[control_id]

    def controls_for_profile(self, level, *, include_lower=True):
        if type(level) is not int or level not in (1,2) or type(include_lower) is not bool:
            raise ValueError('Invalid profile')
        return [c for c in self.controls if (int(c['profile_level'][-1]) <= level if include_lower else int(c['profile_level'][-1]) == level)]
