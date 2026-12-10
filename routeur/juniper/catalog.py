"""One versioned source of truth: the locally analysed CIS data matrix."""
from collections import Counter
import json
from pathlib import Path
from . import BENCHMARK_ID

MATRIX_PATH=Path(__file__).resolve().parents[1]/'docs'/'juniper'/'CIS_CONTROL_MATRIX.json'


def controls(profile_level=2,include_lower=True):
    if type(profile_level) is not int or profile_level not in (1,2) or type(include_lower) is not bool:
        raise ValueError('Invalid Juniper profile selection')
    matrix=json.loads(MATRIX_PATH.read_text(encoding='utf-8'))
    rows=matrix['controls']
    if len(rows)!=178 or len({r['id'] for r in rows})!=178:
        raise ValueError('Juniper catalogue must contain exactly 178 unique recommendations')
    if Counter(r['cis_assessment_type'] for r in rows)!={'Automated':148,'Manual':30}:
        raise ValueError('CIS assessment classification mismatch')
    if any(r['benchmark_version']!='2.1.0' or not r['pdf_pages'] for r in rows):raise ValueError('Untraceable catalogue')
    selected=tuple(r for r in rows if int(r['profile'][-1])==profile_level or include_lower and int(r['profile'][-1])<profile_level)
    return tuple({**r,'implementation_automation':'PARTIAL',
                  'automation_limitation':'No qualified boot-time OOB/DNS evidence adapter; configured boot-server remains NEEDS_REVIEW'}
                 if r['id']=='6.7.3' else r for r in selected)


def metadata():
    rows=controls()
    return {'benchmark_id':BENCHMARK_ID,'benchmark_version':'2.1.0','title':'CIS Juniper OS Benchmark','published':'2020-11-23',
            'vendor':'juniper','os_family':'junos','recommendations':178,'automated':148,'manual':30,
            'historically_tested':['MX240 / Junos 15.1R7','vMX / Junos 18.3R1.9'],
            'classification':{domain:dict(Counter(r['cis_assessment_type'] for r in rows if r['id'].split('.')[0]==domain)) for domain in '123456'}}
