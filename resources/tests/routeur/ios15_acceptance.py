"""Strict acceptance of retained synthetic HTTP artifacts. Run after both controlled campaigns."""
import csv
from collections import Counter
from hashlib import sha256
import json
import re
from pathlib import Path
import sys
import xml.etree.ElementTree as ET
from zipfile import ZipFile

from web_analysis import AnalysisResponse, validate_public_response

TARGETS = {f'CIS-1.5.{n}' for n in range(1, 11)} | {'CIS-3.1.4'}
MANUAL = {'CIS-3.1.2', 'CIS-3.2.1', 'CIS-3.2.2'}
REVIEW = 'NEEDS_REVIEW'
NA = 'NOT_APPLICABLE'


def read(file):
    return json.loads(file.read_text(encoding='utf-8-sig'))


def digest(obj):
    return sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()


def label(f):
    return ('-' if f['status'] == NA else f['status'][0])


def facts(body):
    # Compare semantic evidence independently of the order-based capture IDs.
    sources = {c['capture_id']: digest({k:v for k,v in c.items() if k != 'capture_id'})
               for c in body['operational_evidence']['captures']}
    return {f['check_id']: dict(f, operational_sources=sorted(sources[i]
            for i in f.get('operational_sources', []))) for f in body['audit']['findings']}


def validate(request, body):
    response = AnalysisResponse.model_validate_json(json.dumps({
        k:v for k,v in body.items() if k in AnalysisResponse.model_fields}))
    validate_public_response(response, audit_mode='enriched')
    fs = facts(body)
    assert len(fs) == len(body['audit']['findings']) == 90
    assert {k for k,v in fs.items() if v['execution_status'] == 'MANUAL'} == MANUAL
    assert all(fs[k]['status'] == REVIEW for k in MANUAL)
    assert all(f['reason'] and f['execution_status'] == 'EXECUTED' for k,f in fs.items() if k not in MANUAL)
    assert body['audit']['counts'] == body['audit_export']['counts']
    assert Counter(f['status'] for f in fs.values()) == Counter(body['audit']['counts'])
    assert body['audit_export']['findings'] == [
        {k:f[k] for k in ('check_id','title','status','applicability')} for f in body['audit']['findings']]
    bundle = body['operational_evidence']
    assert bundle['security_context']['snapshot_id'] == sha256(request['configuration'].encode()).hexdigest()
    for k,v in (request.get('security_context') or {}).items():
        assert bundle['security_context'].get(k) == v
    assert not any(n['reason_code'] == 'INTERNAL_ERROR' for n in bundle['needs'])
    assert all(bool(n.get('target')) == (n['reason_code']=='CAPTURE_REQUIRED') for n in bundle['needs'])
    assert 'LAB_ONLY_COMMUNITY_2026' not in json.dumps(body)
    return fs


def campaign(root, tag):
    location = root/tag
    p1 = read(location/'p1/summary.json')
    assert len(p1) == 2 and sum(len(lab['checks']) for lab in p1) == 45
    assert all(item['passed'] for lab in p1 for item in lab['checks'])
    folder, = (location/'p2').iterdir()
    summary = read(folder/'summary.json')
    assert (summary['requests'],summary['valid_responses'],summary['assertions_passed'],
            summary['assertions_failed']) == (31,26,224,0)
    assert summary['metadata']['api'] == read(location/'server.json')['url']
    return folder, summary


def main(root):
    before, baseline = campaign(root,'before')
    after, result = campaign(root,'after')
    for lab in (root/'after/p1').glob('LAB*'):
        nominal = facts(read(lab/'01_enriched.full.json'))
        initial = facts(read(lab/'compare_no_context.full.json'))
        expected = ('-', 'P', 'P') if lab.name.startswith('LAB01') else ('P', '-', 'F')
        core = ('CIS-1.5.1', 'CIS-1.5.7', 'CIS-3.1.4')
        assert tuple(label(nominal[k]) for k in core) == expected
        assert {k for k in nominal if initial[k] != nominal[k]} == set(core)
    rows, changed, normalized = {}, [], {}
    for case in read(after/'cases.json'):
        name = case['case']
        key = name.split('_')[0]
        request = read(after/name/'request.json')
        assert request == read(before/name/'request.json')
        body = read(after/name/'response.json')
        invalid = key in {'T17','T18','T19','T20','T21'}
        assert case['http'] == (400 if invalid else 200)
        if invalid:
            assert body == {'error':'HTTP request rejected'}
            continue
        fs = validate(request,body)
        old = read(before/name/'response.json')
        assert body['normalized'] == old['normalized']
        h = digest(body['normalized'])
        assert normalized.setdefault(case['config_sha256'],h) == h
        previous = facts(old)
        assert fs.keys() == previous.keys()
        for cid in fs.keys() - TARGETS:
            assert fs[cid] == previous[cid], (key,cid)
        for cid in sorted(TARGETS):
            pair = lambda f: (f['status'],f['applicability'])
            if pair(fs[cid]) != pair(previous[cid]):
                changed.append([key,cid,*pair(previous[cid]),*pair(fs[cid])])
        rows[key] = fs
    assert len(rows) == 26
    assert rows['T02'] == rows['T03']
    for k in ('T12','T13','T14','T15'):
        assert all(rows[k][cid] == rows['T07a'][cid] for cid in rows[k] if cid!='CIS-3.1.4')
    for k,expected in {
            'T01':'PNNP------','T02':'PNNP------','T02b':'PNNP------','T03':'PNNP------',
            'T04':'-NNP--N---','T05':'NNNP--N---','T06':'-NNPPPNPPN','T22':'-NNPPPPPPN',
            'T23':'-NNPPPPPPN','T24':'NNNPPN-NPN','T25':'PNNP------','T26':'NNFPPP-PPN'}.items():
        assert ''.join(label(rows[k][f'CIS-1.5.{n}']) for n in range(1,11)) == expected, k
    assert rows['T04']['CIS-1.5.7']['applicability']=='APPLICABLE'
    assert rows['T05']['CIS-1.5.1']['review_reason']=='CONTEXT_REQUIRED'
    for k in ('T07a','T07b','T08','T09','T10a','T10b','T11','T12','T13','T14','T15','T16','T27','T28'):
        f = rows[k]['CIS-3.1.4']
        expected = {'T07a':'PASS','T09':'FAIL','T12':'FAIL','T14':NA}.get(k,REVIEW)
        scope = 'APPLICABILITY_UNKNOWN' if k in ('T08','T10b','T15','T16') else NA if k=='T14' else 'APPLICABLE'
        assert (f['status'],f['applicability']) == (expected,scope), k
        if k in ('T10a','T10b'):
            assert f['review_reason']=='SOURCE_CONFLICT' and len(f['operational_sources'])==1
    assert [r['case'] for r in result['diagnostics']] == ['T08_no_ipv4_no_targets']
    browser = root/'after/browser-final'
    proof = read(browser/'browser.json')
    assert proof['success'] and proof['url']==read(root/'after/server.json')['url']
    with ZipFile(browser/'zip') as archive:
        for file,entry in {'report':'audit.json','html':'report.html','evidence':'operational_evidence.json',
                           'normalized':'normalized.json'}.items():
            bundled, single = archive.read(entry), (browser/file).read_bytes()
            if file == 'html':
                # Each click builds a fresh report with an independent generation time.
                def without_generation_time(data):
                    clean, count = re.subn(rb'<time datetime="[0-9T:.Z-]+">[^<]+</time>', b'', data)
                    assert count == 1
                    return clean
                bundled, single = map(without_generation_time, (bundled, single))
                counts = proof['rounds'][-2]['counts']
                numerator = counts['PASS']
                denominator = numerator + counts['FAIL']
                percent = f'{100*numerator/denominator:.1f}'.removesuffix('.0').replace('.', ',')
                assert f'{percent} % ({numerator}/{denominator})'.encode() in single
            assert bundled == single, entry
    with (root/'after.csv').open() as file:
        comparisons = list(csv.DictReader(file))
    assert len(comparisons)==528 and all(x['reference_status']==x['observed_status'] and
        x['reference_applicability']==x['observed_applicability'] for x in comparisons)
    xe = read(root/'afterxe.json')
    assert xe == read(root/'beforexe.json') and len(xe)==6
    assert all(count==84 for count,_ in xe.values())
    output = dict(xe17=xe, before=read(root/'base-tests.json'), after=read(root/'final-tests.json'),
                  flags=[baseline['diagnostic_flags'],result['diagnostic_flags']], phase1_assertions=45,
                  phase2_assertions=224, http={'200':26,'400':5}, labs=len(comparisons),
                  browser=proof, changes=changed, outside_findings_compared=len(rows)*79,
                  normalized=normalized, servers={})
    output['artifacts'] = {}
    for tag in ('before','after'):
        server=read(root/tag/'server.json')
        assert sha256((root/(tag+'.json')).read_bytes()).hexdigest()==server['manifest']
        output['servers'][tag]={k:server[k] for k in ('pid','manifest','url')}
        metadata = read(root/(tag+'.json'))
        output['servers'][tag]['python'] = metadata['python']
        output['servers'][tag]['dependencies'] = metadata['deps'].splitlines()
        output['servers'][tag]['runtime_files'] = {
            p:h for p,h in metadata['files'].items() if p in (
                'web/index.html','webapp.py','web_analysis.py','cis_operation.py','audit/cis.py',
                'audit/resolvers/snmp.py','audit/resolvers/urpf.py','audit/rules/cis_level2_remaining.py',
                'audit/rules/cis_scope.py','audit/rules/cis_relations.py','audit/rules/snmp.py',
                'show_parsers/transaction.py','show_parsers/needs.py')}
        for name in ('p1/summary.json','p2/*/summary.json','p2/*/cases.json','p2/*/target_findings.json'):
            file, = (root/tag).glob(name)
            output['artifacts'][str(file.relative_to(root)).replace(chr(92),'/')] = sha256(file.read_bytes()).hexdigest()
    # A copied baseline can omit optional fixtures in the parent directory.
    # Credit a recovery only for an explicit passing JUnit case with the same ID.
    if (root/'recovered.xml').exists():
        output['baseline_recovered'] = []
        for case in ET.parse(root/'recovered.xml').iter('testcase'):
            assert not any(case.find(s) is not None for s in ('failure','skipped','error'))
            node = case.get('classname').replace('.', '/')+'.py::'+case.get('name')
            category, = [s for s in ('failure','skipped','error') if node in output['before'][s]]
            output['before'][category].remove(node)
            output['before']['passed'] += 1
            output['baseline_recovered'].append([node,category])
    assert set(output['after']['failure']) <= set(output['before']['failure'])
    assert set(output['after']['skipped']) <= set(output['before']['skipped'])
    assert not output['after']['error']
    assert sum(len(output['after'][k]) for k in ('failure','error','skipped')) + output['after']['passed'] >= (
        sum(len(output['before'][k]) for k in ('failure','error','skipped')) + output['before']['passed'])
    print(json.dumps(output,indent=2))


if __name__=='__main__':
    main(Path(sys.argv[1]))
