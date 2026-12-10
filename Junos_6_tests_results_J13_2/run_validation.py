"""J13.2 campaign: reuse the immutable J13.1 comparator; no oracle enters engine.

Run from repository root with .venv/Scripts/python.exe. Historical metric units
are retained, and effective BGP comparisons are reported separately.
"""
from collections import Counter
import copy
import csv
import hashlib
import importlib
import json
from pathlib import Path
import re
import sys
import subprocess
from xml.etree import ElementTree as ET

OUT=Path(__file__).resolve().parent
ROOT=OUT.parent
HISTORY=ROOT/'Junos_6_tests_results'
sys.path[:0]=[str(ROOT/'routeur'),str(HISTORY)]
import validation_runner as runner
from juniper.models import Fact
from juniper.operation import analyze_request,validate_response


def write(name,value):
    # Application responses and campaign metadata are already public. Preserve
    # them byte-for-value; no harness masking may hide an application leak.
    (OUT/name).write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')


def projected_audit_rows(expected,report,document,lab,scenario):
    # Evidence now refers to public paths, while audit consumes original private
    # identities. Only the comparison copy changes, after the producer finished.
    public=document.model_dump(mode='json')
    comparison=document.model_copy(update={'facts':tuple(Fact.model_validate(row) for row in public['facts'])})
    return ORIGINAL_AUDIT_ROWS(expected,report,comparison,lab,scenario)


ORIGINAL_AUDIT_ROWS=runner.audit_rows


def main():
    runner.OUT=OUT
    runner.audit_rows=projected_audit_rows
    summary=runner.run()
    assert summary['independent_verdict_expectations']==85
    historic_norm=copy.deepcopy(summary['normalization_counts'])
    extended=[]; parity=[]; privacy=[]
    manifest=json.loads((ROOT/'Junos_6_tests/manifest.json').read_text(encoding='utf-8'))
    for number,entry in enumerate(manifest,1):
        folder=ROOT/'Junos_6_tests'/entry['scenario']
        scenario=json.loads((folder/'scenario.json').read_text(encoding='utf-8'))
        raw=(ROOT/'Junos_6_tests'/entry['config']).read_text(encoding='utf-8-sig')
        context=runner.context_from_scenario(scenario).model_dump(mode='json')
        response=analyze_request(dict(configuration=raw,os_family='junos',profile_level=scenario['profile_level'],
            include_lower=True,configuration_source=scenario['configuration_source'],
            input_completeness=scenario['input_completeness'],source_format=scenario['source_format'],
            platform=scenario['platform_assumed'].lower(),business_context=context))
        validate_response(response,audit_mode='configuration_only')
        public=response.model_dump(mode='json')
        # Actual response is tested before any harness masking or persistence.
        if number==6:
            secret=ET.fromstring(raw).findtext('.//snmp/community/name')
            text=response.model_dump_json()
            count=text.count(secret)
            privacy.append({'lab':'LAB-06','literal_occurrences_in_actual_public_response':count,
                            'checked_before_harness_masking':True})
            assert count==0,'Synthetic credential exposure; do not write public response'
        lab=f'LAB-{number:02}'
        write(lab+'/public_response.json',public)
        staged=json.loads((OUT/lab/'audit.json').read_text(encoding='utf-8'))
        fields=lambda findings:[(f['check_id'],f['status'],f['applicability']) for f in findings]
        assert fields(staged['findings'])==fields(public['audit']['findings'])
        parity.append({'lab':lab,'pairs':len(response.audit.findings),'equal':True})
        comparisons=json.loads((OUT/lab/'semantic_comparisons.json').read_text(encoding='utf-8'))
        rows=copy.deepcopy(comparisons['normalization'])
        for row in rows:
            m=re.fullmatch(r'bgp_neighbors\[([^/]+)/([^\]]+)\]\.(.+)',row['oracle_key'])
            if not m or row['status']!='UNRESOLVED':continue
            group,address,field=m.groups()
            peers=[p for p in response.normalized['effective_bgp'] if not p['scope'] and p['group']==group and p['address']==address]
            if len(peers)!=1:continue
            peer=peers[0]
            actual=peer.get('authentication_key_source' if field=='key_source' else field)
            if actual is None:continue
            row.update(observed=actual,status='CORRECT' if type(actual) is type(row['expected']) and actual==row['expected'] else 'INCORRECT',
                       rationale='Materialized reusable BGP semantic record, matched by scope/group/address; no resolver in adapter',
                       effective_fact_reference=f'/effective_bgp/{response.normalized["effective_bgp"].index(peer)}',
                       evidence_pointers=peer['evidence_pointers'],provenance_available=bool(peer['evidence_pointers']))
        extended.extend(rows)
        write(lab+'/normalization_extended.json',rows)
    runner.write_csv(OUT/'normalization_extended.csv',extended)
    write('public_api_parity.json',parity)
    write('secret_masking_diagnosis.json',privacy)
    before=json.loads((HISTORY/'summary.json').read_text(encoding='utf-8'))
    counts=summary['audit_raw_comparisons']
    summary.update(status='VALIDATED_PENDING_FINAL_NON_REGRESSION',
        before={'parse_correct':81,'normalization_correct':86,'comparable_facts':92,
                'matches':74,'matches_without_reasoning_anomaly':73,'false_pass':0,'false_fail':1,
                'unexpected_reviews':10,'lab06_secret_occurrences':21},
        after={'parse_correct':summary['parse_counts'].get('CORRECT',0),
               'normalization_correct_original_method':historic_norm.get('CORRECT',0),
               'normalization_correct_extended_bgp':Counter(r['status'] for r in extended).get('CORRECT',0),
               'comparable_facts':92,'matches':counts.get('MATCH',0),'false_pass':counts.get('FALSE_PASS',0),
               'false_fail':counts.get('FALSE_FAIL',0),'unexpected_reviews':counts.get('INDETERMINATE',0),
               'legitimate_reviews':summary['confusion_matrix_rows_expected_columns_observed']['NEEDS_REVIEW']['NEEDS_REVIEW'],
               'lab06_secret_occurrences':privacy[0]['literal_occurrences_in_actual_public_response']},
        metric_qualification='Original 95 units, 3 descriptive labels excluded = 92 comparable; BGP extension reported separately',
        static_scope_qualification='Telnet/FTP/Finger assess committed active directives, not live listeners',
        ntp_6_7_3='PARTIALLY_AUTOMATED: no trusted boot-time adapter or raw evidence; two legitimate reviews retained')
    write('summary.json',summary)
    baseline=json.loads((OUT/'baseline/baseline_summary.json').read_text(encoding='utf-8'))
    integrity={}
    for base,key in [(ROOT/'Junos_6_tests','corpus_sha256_by_relative_path'),(HISTORY,'j13_1_history_sha256')]:
        integrity[key]={'checked':len(baseline[key]),'unchanged':all(hashlib.sha256((base/p).read_bytes()).hexdigest()==digest for p,digest in baseline[key].items())}
    # Protect the WHOLE historical directory too, against the frozen reference.
    # QA replayed public outputs inside its snapshot. Compare originals directly
    # with committed blobs, not with those replayed snapshot artifacts.
    names=subprocess.check_output(['git','ls-files','Junos_6_tests_results'],cwd=ROOT,text=True,encoding='utf-8').splitlines()
    different=[]
    for name in names:
        blob=subprocess.check_output(['git','show','HEAD:'+name],cwd=ROOT)
        checkout=subprocess.check_output(['git','cat-file','--filters','HEAD:'+name],cwd=ROOT)
        if (ROOT/name).read_bytes() not in (blob,checkout):different.append(name)
    integrity['all_j13_1_files']={'checked':len(names),'unchanged':not different,'byte_differences':different,
                                 'reference':'HEAD blob or checkout-filtered bytes (mixed LF/CRLF already present); QA snapshot public outputs were replayed'}
    write('integrity_report.json',integrity)
    assert all(r['unchanged'] for r in integrity.values())
    print('AFTER',summary['after'])


if __name__=='__main__':main()
