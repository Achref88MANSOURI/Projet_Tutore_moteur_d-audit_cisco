"""Compare old synthetic scenario outcomes by identity on frozen/current code."""
import json
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
PROGRAM=r'''
import json
from pathlib import Path
from juniper.operation import analyze_request
data=json.loads(Path('docs/juniper/SCENARIO_RESULTS.json').read_text(encoding='utf-8'))
out={}
for name,s in data['scenarios'].items():
    raw=(Path('tests/juniper_fixtures/scenarios')/Path(s['fixture']).name).read_text(encoding='utf-8')
    p=dict(configuration=raw,os_family='junos',configuration_source=s['configuration_source'],
           input_completeness=s['input_completeness'],source_format=s['source_format'],
           business_context=s.get('business_context'),profile_level=2,include_lower=True)
    modes=['configuration_only','enriched'] if name=='enriched' else ['configuration_only']
    for mode in modes:
        p['audit_mode']=mode
        if mode=='enriched':p['show_outputs']=json.loads((Path('tests/juniper_fixtures/scenarios')/Path(s['capture_fixture']).name).read_text(encoding='utf-8'))
        r=analyze_request(p)
        out[name+'/'+mode]={'counts':r.audit.counts,'outcomes':{f.check_id:[f.status.value,f.applicability] for f in r.audit.findings}}
print(json.dumps(out))
'''


def main():
    before=ROOT/'tmp/j132-baseline/source/routeur'
    after=ROOT/'routeur'
    datasets=[]
    for folder in (before,after):
        result=subprocess.run([sys.executable,'-c',PROGRAM],cwd=folder,capture_output=True,text=True,encoding='utf-8',timeout=120)
        assert result.returncode==0,'Scenario producer failed; raw error omitted'
        datasets.append(json.loads(result.stdout))
    before_data,after_data=datasets
    results={}
    allowed={'CIS-6.10.6','CIS-6.10.8','CIS-6.10.9','CIS-6.12.6'}
    for key,b in before_data.items():
        a=after_data[key]
        changed={cid:{'before':value,'after':a['outcomes'][cid]} for cid,value in b['outcomes'].items() if a['outcomes'][cid]!=value}
        unexpected={cid:value for cid,value in changed.items() if cid not in allowed}
        if unexpected:print(json.dumps({'case':key,'unreviewed':unexpected},indent=2))
        assert not unexpected,'Unreviewed scenario regression'
        results[key]={'pairs':len(b['outcomes']),'before_counts':b['counts'],'after_counts':a['counts'],'changes':changed}
    (ROOT/'Junos_6_tests_results_J13_2/scenario_non_regression.json').write_text(json.dumps(results,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({k:list(v['changes']) for k,v in results.items()},indent=2))


if __name__=='__main__':main()
