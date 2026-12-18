import csv, hashlib, json, subprocess, xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
OUT=Path(__file__).resolve().parent
SNAP=Path(__file__).resolve().parents[2]/'tmp'/'j132-baseline'/'source'
CORPUS=SNAP/'Junos_6_tests'
HIST=SNAP/'Junos_6_tests_results'
def digest(p): return hashlib.sha256(p.read_bytes()).hexdigest()
with (OUT/'audit_comparison.csv').open(encoding='utf-8-sig',newline='') as f: audits=list(csv.DictReader(f))
with (OUT/'parsing_comparison.csv').open(encoding='utf-8-sig',newline='') as f: parses=list(csv.DictReader(f))
with (OUT/'normalization_comparison.csv').open(encoding='utf-8-sig',newline='') as f: norms=list(csv.DictReader(f))
counts=Counter(r['comparison'] for r in audits)
privacy=json.loads((HIST/'secret_masking_diagnosis.json').read_text(encoding='utf-8'))
root=ET.parse(OUT/'baseline_tests.xml').getroot()
suite=root.find('testsuite') if root.tag=='testsuites' else root
suite_stats={k:int(suite.attrib.get(k,0)) for k in ('tests','failures','errors','skipped')}
failures=[]
for case in suite.iter('testcase'):
    f=case.find('failure')
    if f is not None: failures.append({'id':case.attrib.get('classname','')+'::'+case.attrib.get('name',''),'message':f.attrib.get('message','')[:240]})
corpus_files=sorted(p for p in CORPUS.rglob('*') if p.is_file())
hist_names=['summary.json','VALIDATION_REPORT.md','ROOT_CAUSE_ANALYSIS.md','validation_runner.py','semantic_adapter.py','secret_masking_diagnosis.json']
history_hashes={n:digest(HIST/n) for n in hist_names if (HIST/n).is_file()}
summary={'status':'PRE_CORRECTION_BASELINE_REPRODUCED','head':'1712ffc7aeaf8ddc98de827650a086b76a7dce62','branch':'main','workspace_clean_before_snapshot':True,'snapshot':'tmp/j132-baseline/source','corpus_file_count':len(corpus_files),'corpus_sha256_by_relative_path':{str(p.relative_to(CORPUS)).replace('\\','/'):digest(p) for p in corpus_files},'j13_1_history_sha256':history_hashes,'staging':{'labs':6,'expectations':len(audits),'comparison_counts':dict(counts),'label_matches':counts['MATCH'],'false_pass':sum(r['comparison']=='FALSE_PASS' for r in audits),'false_fail':counts['FALSE_FAIL'],'indeterminate':counts['INDETERMINATE'],'parse_units':len(parses),'normalization_units':len(norms),'reported_parse_correct':'81/92','reported_normalization_correct':'86/92'},'public_transaction':{'labs':6,'findings_each':178,'unmasked_occurrences_lab06':privacy['public_response_unmasked_occurrence_count'],'secret_literal_persisted_in_this_summary':False},'pytest_command':'python -m pytest -q --tb=short --junitxml=<Junos_6_tests_results_J13_2/baseline/baseline_tests.xml> tests','pytest':suite_stats,'pytest_failures':failures,'root_collection_attempt':{'command':'python -m pytest -q --tb=short','collection_errors':2,'report':'baseline_tests_full_collection_attempt.xml'}}
(OUT/'baseline_summary.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
all_snap=sorted(p for p in SNAP.rglob('*') if p.is_file())
(OUT/'snapshot_manifest.json').write_text(json.dumps({'head':summary['head'],'files':len(all_snap),'sha256_by_relative_path':{str(p.relative_to(SNAP)).replace('\\','/'):digest(p) for p in all_snap}},indent=2)+'\n',encoding='utf-8')
print(json.dumps({'staging':summary['staging'],'pytest':suite_stats,'corpus_files':len(corpus_files),'snapshot_files':len(all_snap)},indent=2))
