"""Recheck the two production runs and independently authored V2 CLI fixtures."""
from collections import Counter, defaultdict
from contextlib import redirect_stdout
import csv
import hashlib
from io import StringIO
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

OUT = Path(__file__).resolve().parent
ROOT = OUT.parent
sys.path.insert(0,str(ROOT/'routeur'))
from audit_cli import main
from huawei.audit_v2.catalogue import ID, VERDICTS, catalogue
from huawei.audit_v2.decision import aggregate

CORPUS = ROOT/'test-huwei/Huawei_R023_Deployment_Corpus_10'
CASES = ROOT/'routeur/tests/huawei_fixtures/v2/cases.json'
comparisons, unknowns, errors = [], [], []
tested = defaultdict(list)


def read(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def rows(path):
    with path.open(encoding='utf-8-sig',newline='') as stream:
        return list(csv.DictReader(stream))


def write(name, data):
    with (OUT/name).open('w',encoding='utf-8-sig',newline='') as stream:
        writer = csv.DictWriter(stream,fieldnames=data[0])
        writer.writeheader()
        writer.writerows(data)


def latest(folder):
    return max((p.parent for p in folder.glob('*/summary.json')
                if read(p)['succeeded']==read(p)['configurations']),key=lambda p:p.name)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def batch(folder,files):
    run = latest(ROOT/folder)
    summary = read(run/'summary.json')
    assert len(files)==summary['succeeded']
    with ZipFile(run.with_suffix('.zip')) as z:
        assert z.testzip() is None
    assert len(rows(run/'summary.csv'))==len(files)
    result = {}
    for row in summary['results']:
        name = Path(row['source']).name
        assert row['sha256']==sha(files[name])
        directory = run/'results'/Path(row['source']).with_suffix('')
        assert read(directory/'execution.json')==row
        with ZipFile(directory/'production_audit.zip') as z:
            for item in ('normalized.json','audit.json','report.html'):
                assert (directory/item).read_bytes()==z.read(item)
            result[name] = documents(z)
    return result


def documents(z):
    assert z.testzip() is None
    for item in z.namelist():
        assert all(secret not in z.read(item) for secret in
                   (b'mock-key',b'mock-auth',b'mock-priv',b'REDACTED-LAB'))
    return json.loads(z.read('normalized.json')),json.loads(z.read('audit.json')),z.read('report.html').decode()


def targeted():
    results = {}
    with TemporaryDirectory(dir=ROOT/'tmp') as temp:
        for name,case in read(CASES).items():
            cfg = Path(temp)/(name+'.cfg')
            cfg.write_text(case['configuration'],encoding='utf8')
            output = Path(temp)/name
            with redirect_stdout(StringIO()):
                assert main([str(cfg),'--os-family','huawei_vrp8','--output',str(output)])==0
            with ZipFile(next(output.glob('*.zip'))) as z:
                results[name] = documents(z)
    return results


def stats(docs,label,v2):
    counts, status, refs, facts = Counter(),Counter(),Counter(),Counter()
    examined = compared = comparisons_count = total_errors = 0
    reached = set()
    for name,(normalized,audit,html) in docs.items():
        statements = normalized['parsed']['statements']
        line_numbers = {s['line'] for s in statements}
        status.update(s['status'] for s in statements)
        facts.update(f['state'] for f in normalized['facts'])
        refs.update(f['state'] for f in normalized['facts'] if f['key'].endswith('_reference'))
        counts.update(audit['counts'])
        examined += audit['execution']['controls_examined']
        compared += audit['execution']['controls_with_comparison']
        comparisons_count += audit['execution']['comparisons_executed']
        failed = set()
        if v2:
            assert audit['profile']['benchmark']==ID
            assert 'NOT_VERIFIABLE' not in html+str(audit)
            assert set(audit['counts'])==set(VERDICTS)
            assert audit['metrics']['coverage']['denominator']==len(catalogue())
            assert audit['metrics']['compliance']['denominator']==audit['counts']['PASS']+audit['counts']['FAIL']
            for err in audit['technical_errors']:
                errors.append(dict(corpus=label,file=name,**err))
                failed.add(err['check_id'])
                total_errors+=1
            assert set(catalogue())==failed | {f['check_id'] for f in audit['findings']}
        assert Counter(f['status'] for f in audit['findings'])==Counter(audit['counts'])
        for finding in audit['findings']:
            cid = finding['check_id']
            objects = finding['objects']
            assert html.count(f'data-check-id="{cid}" data-status="{finding["status"]}"')==1
            if any(o['comparison_executed'] for o in objects):
                reached.add(cid)
            if not v2:
                continue
            assert finding['requirement']==catalogue()[cid]['requirement']
            assert finding['status']==aggregate({o['status'] for o in objects},catalogue()[cid]['quantifier'],cid in failed)
            for evidence in finding['evidence']:
                position = int(evidence['json_pointer'].split('/')[-1])
                assert statements[position]['line']==evidence['observed_value']['line']
            for obj in objects:
                assert set(obj['lines']) <= line_numbers
                if obj['status']=='UNKNOWN':
                    assert obj['missing_external'] and obj['missing_external']==catalogue()[cid]['external']
                    unknowns.append(dict(corpus=label,file=name,control=cid,aggregate=finding['status'],
                                         target=obj['object'],established=obj['observed'],lines=obj['lines'],
                                         missing=obj['missing_external'],reason=obj['explanation']))
    return dict(configurations=len(docs),lines=dict(status),facts=dict(facts),references=dict(refs),
                controls_examined=examined,controls_with_comparison=len(reached),
                findings_with_comparison=compared,object_comparisons=comparisons_count,
                verdicts=dict(counts),technical_errors=total_errors)


def compare(docs,label,name,cid,expected,source_lines=''):
    finding = next(f for f in docs[name][1]['findings'] if f['check_id']==cid)
    actual = finding['status']
    lines = {int(n) for n in source_lines.split(';') if n}
    witnessed = [o for o in finding['objects'] if lines.intersection(o['lines'])]
    witness = actual
    if label=='deployment':
        assert witnessed, (name,cid,source_lines)
    if witnessed:
        witness = aggregate({o['status'] for o in witnessed},catalogue()[cid]['quantifier'])
    comparisons.append(dict(corpus=label,file=name,control=cid,expected=expected,
                            actual=actual,witness_result=witness,source_lines=source_lines,objects_on_lines=len(witnessed),
                            same_aggregate=actual==expected,same_property=witness==expected,
                            comparison=any(o['comparison_executed'] for o in finding['objects'])))
    if label=='independent':
        tested[cid].append((name,actual))
    return witness==expected


def main_validation():
    files = {p.name:p for p in (CORPUS/'configs').glob('*.cfg')}
    legacy = {p.name:p for p in (ROOT/'tmp/v2_old').glob('*.cfg')}
    inventory = Counter()
    for entry in rows(CORPUS/'MANIFEST.csv'):
        cfg = files[entry['file']]
        assert sha(cfg)==entry['sha256']
        physical = cfg.read_text(encoding='utf-8-sig').splitlines()
        metrics = dict(lines=len(physical),directives=sum(line.strip() not in ('','#','return') for line in physical),
                       interface_blocks=sum(line.startswith('interface ') for line in physical),
                       acl_blocks=sum(line.startswith('acl ') for line in physical),
                       vrfs=sum(line.startswith('ip vpn-instance ') for line in physical))
        assert all(v==int(entry[k]) for k,v in metrics.items()),(cfg.name,metrics)
        inventory.update(metrics)
    pre = read(OUT/'BASELINE_SHA256.json')
    for path,digest in pre.items():
        if path.startswith(('test-huwei/','tmp/v2_old/')):
            assert sha(ROOT/path)==digest
    before = batch('tmp/v2_pre1',files)
    old = batch('tmp/v2_pre0',legacy)
    after = batch('huawei_batch_results',files)
    replay = batch('tmp/v2_legacy_final',legacy)
    changes = []
    for label,baseline,updated in [('deployment',before,after),('legacy',old,replay)]:
        for name,(original,_,_) in baseline.items():
            normalized = updated[name][0]
            actual = {s['line']:s for s in normalized['parsed']['statements']}
            for statement in original['parsed']['statements']:
                if statement['status']!='unknown':
                    continue
                line = statement['line']
                current = actual[line]
                keys = [f['key'] for f in normalized['facts'] if line in f['lines']]
                relevant = [cid for cid,spec in catalogue().items() if set(keys).intersection(spec['facts'])]
                changes.append(dict(corpus=label,file=name,line=line,initial=statement['status'],
                                    status=current['status'],command=current['command'],scope=current['parents'],
                                    normalized=keys,direct_catalogue_dependencies=relevant))
    write('DIRECTIVE_CHANGES.csv',changes)
    cases = targeted()
    totals = dict(inventory=dict(inventory),legacy_v11=stats(old,'legacy',False),
                  legacy_v2=stats(replay,'legacy',True),deployment_v11=stats(before,'deployment',False),
                  deployment_v2=stats(after,'deployment',True),independent_v2=stats(cases,'independent',True))
    for row in rows(CORPUS/'SELECTED_EXPECTATIONS.csv'):
        compare(after,'deployment',row['file'],row['control_id'],row['expected'],row['source_lines'])
    for name,case in read(CASES).items():
        for cid,expected in case['expected'].items():
            compare(cases,'independent',name,cid,expected)
    coverage = []
    for cid,spec in catalogue().items():
        matches = tested[cid]
        coverage.append(dict(control=cid,classification=spec['classification'],
                             cases=' | '.join(name for name,_ in matches),
                             **{v:sum(status==v for _,status in matches) for v in VERDICTS}))
    for label in ('deployment','independent'):
        selected = [r for r in comparisons if r['corpus']==label]
        totals[label+'_oracles'] = dict(total=len(selected),controls=len({r['control'] for r in selected}),
            aggregate_matches=sum(row['same_aggregate'] for row in selected),
            selected_property_matches=sum(row['same_property'] for row in selected))
    write('CONTROL_TEST_COVERAGE.csv',coverage)
    write('EXPECTED_VS_ACTUAL.csv',comparisons)
    write('UNKNOWN_ANALYSIS.csv',unknowns)
    write('TECHNICAL_ERRORS.csv',errors)
    totals['runs'] = {folder:latest(ROOT/folder).name for folder in
                      ('tmp/v2_pre0','tmp/v2_pre1','tmp/v2_legacy_final','huawei_batch_results')}
    totals['mutations'] = dict(Counter(r['detected'] for r in rows(OUT/'MUTATION_RESULTS.csv')))
    (OUT/'BEFORE_AFTER_STATISTICS.json').write_text(json.dumps(totals,indent=2)+'\n',encoding='utf8')
    print(totals['deployment_oracles'],totals['independent_oracles'])
    assert all(r['same_property'] for r in comparisons)
    assert not totals['mutations'].get('False',0)
    assert len(coverage)==len(catalogue()) and all(r['cases'] for r in coverage)
    assert all(r['PASS'] and r['FAIL'] for r in coverage if r['classification']=='autonomous')


if __name__=='__main__':
    main_validation()
