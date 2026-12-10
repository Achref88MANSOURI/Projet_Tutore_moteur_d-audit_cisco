"""Verify persisted public DTOs and artifact syntax without exposing secrets."""
import json
from pathlib import Path
import re
import sys

OUT=Path(__file__).resolve().parent
ROOT=OUT.parent
sys.path.insert(0,str(ROOT/'routeur'))
from juniper.normalize import normalize
from juniper.operation import validate_response
from web_analysis import AnalysisResponse


def main():
    jsons=list(OUT.rglob('*.json'))
    for p in jsons:json.loads(p.read_text(encoding='utf-8-sig'))
    for number in range(1,7):
        value=json.loads((OUT/f'LAB-{number:02}/public_response.json').read_text(encoding='utf-8'))
        validate_response(AnalysisResponse.model_validate(value),audit_mode='configuration_only')
    candidates=set()
    for item in json.loads((ROOT/'Junos_6_tests/manifest.json').read_text(encoding='utf-8')):
        raw=(ROOT/'Junos_6_tests'/item['config']).read_text(encoding='utf-8-sig')
        doc=normalize(raw)
        candidates.update(v for v in doc._export_policy.replacements if len(v)>=8 and
                          not re.fullmatch(r'(?:community|user|secret)-[a-f0-9]{24}',v))
    checked=0; violations=[]
    for p in OUT.rglob('*'):
        if p.suffix not in ('.json','.csv','.md','.html','.xml','.log'):continue
        data=p.read_bytes()
        text=data.decode('utf-16' if data[:2] in (b'\xff\xfe',b'\xfe\xff') else 'utf-8-sig',errors='replace')
        count=sum(text.count(value) for value in candidates)
        checked+=1
        if count:violations.append({'file':str(p.relative_to(OUT)),'occurrences':count})
    result={'json_files_valid':len(jsons),'persisted_public_responses_valid':6,
            'artifact_files_scanned':checked,'scope':'Nontrivial corpus credential literals of length >=8, plus the separate complete LAB-06 probe; not a universal secret detector',
            'credential_occurrences':sum(v['occurrences'] for v in violations),'violations':violations}
    (OUT/'artifact_verification.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(result))
    assert not violations,'Credential occurrence in artifact; literals intentionally omitted'


if __name__=='__main__':main()
