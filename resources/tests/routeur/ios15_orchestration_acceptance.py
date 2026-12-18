"""Replay and independently check the private IOS 15 orchestration evidence directory."""
from hashlib import sha256
import csv
import json
from pathlib import Path
import re
import sys
from urllib.request import build_opener, ProxyHandler, Request
from zipfile import ZipFile

from ios15_acceptance import campaign, digest, facts, read, validate


def save(path, body):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(body, indent=2, ensure_ascii=False), encoding='utf-8')


def decisions(body):
    return {k: [v['status'], v['applicability']] for k, v in facts(body).items()}


def check(request, body):
    fs = validate(request, body)
    needs = body['operational_evidence']['needs']
    assert len(fs) == 90
    for cid, f in fs.items():
        if f['execution_status'] == 'EXECUTED' and f['status'] == 'NEEDS_REVIEW':
            assert f.get('review_reason') and any(cid[4:] in n['controls'] for n in needs)
    return decisions(body)


def replay(root):
    server = read(root/'browser/server.json')
    assert re.fullmatch(r'http://127\.0\.0\.1:[0-9]+', server['url'])
    api = build_opener(ProxyHandler({}))

    def call(name, req):
        folder = root/'api'/name
        save(folder/'request.json', req)
        request = Request(server['url']+'/api/analyze', data=json.dumps(req).encode(),
                          headers={'Content-Type': 'application/json'})
        with api.open(request, timeout=180) as response:
            assert response.status == 200
            body = json.load(response)
        save(folder/'response.json', body)
        check(req, body)
        return body

    case = root/'base-pro/cas/PRO04_DC'
    bad = case/'preuve_perimee'
    good = case/'preuve_reconciliee'
    initial = read(bad/'00_initial/request.json')
    stale = read(bad/'01_intake/request.json')
    full = read(good/'90_full_evidence/request.json')
    scoped = dict(stale, security_context=full['security_context'])
    corrected = dict(scoped, show_outputs=read(good/'01_intake/request.json')['show_outputs'])
    for step, req in enumerate((initial, stale, scoped, corrected)):
        result = call(str(step), req)
    commands = active(result)
    captures = [c for c in full['show_outputs'] if c['command'] in commands]
    assert {c['command'] for c in captures} == commands
    done = dict(corrected, show_outputs=corrected['show_outputs'] + captures)
    call('4', done)
    call('5', done)


def active(body):
    return {' '.join((n['target']['command'], *n['target']['arguments']))
            for n in body['operational_evidence']['needs'] if n.get('target')}


def fixed_inputs(root):
    index = {}
    for p in (root/'final-pro/cas').glob('*/*/*/request.json'):
        index[digest(read(p))] = p
    for p in (root/'base-pro/cas').glob('*/*/*/request.json'):
        req = read(p)
        key = digest(req)
        if key not in index:
            # Only changed interactive rounds require a separate identical-input replay.
            server = read(root/'browser/server.json')
            assert re.fullmatch(r'http://127\.0\.0\.1:[0-9]+', server['url'])
            base = root/'fixed'/key
            save(base/'request.json', req)
            payload = Request(server['url']+'/api/analyze', data=json.dumps(req).encode(),
                              headers={'Content-Type':'application/json'})
            with build_opener(ProxyHandler({})).open(payload, timeout=180) as r:
                save(base/'response.json', json.load(r))
            index[key] = base/'request.json'


def verify_cycles(root):
    browser = root/'browser-final'
    proof = read(browser/'browser.json')
    assert proof['success'] and not proof['errors'] and len(proof['rounds']) == 10
    assert proof['url'] == read(root/'browser/server.json')['url']
    cycles = {}
    for label in ('browser', 'api'):
        if label == 'api':
            sequence = [(read(root/'api'/str(i)/'request.json'), read(root/'api'/str(i)/'response.json'))
                        for i in range(6)]
        else:
            sequence = [(read(browser/f'{i}-request.json'), read(browser/f'{i}-response.json'))
                        for i in range(1,10)]
        for req, body in sequence:
            check(req, body)
            assert body['normalized'] == sequence[0][1]['normalized']
        initial, stale, scoped, fixed = [b for _, b in sequence[:4]]
        assert {'show line','show ip ssh'} <= active(initial) & active(fixed)
        assert not active(stale) and not active(scoped)
        assert facts(stale)['CIS-3.1.4']['applicability'] == 'APPLICABILITY_UNKNOWN'
        assert any(n['reason_code']=='CONTEXT_REQUIRED' and '3.1.4' in n['controls']
                   for n in stale['operational_evidence']['needs'])
        assert not any(n['reason_code']=='CONTEXT_REQUIRED' for n in scoped['operational_evidence']['needs'])
        assert facts(scoped)['CIS-3.1.4']['review_reason'] == 'SOURCE_CONFLICT'
        assert decisions(scoped)['CIS-3.1.4'] == ['NEEDS_REVIEW','APPLICABLE']
        assert decisions(fixed)['CIS-3.1.4'] == ['PASS','APPLICABLE']
        previous, last = [b for _, b in sequence[-2:]]
        assert not active(last)
        assert previous['audit']['findings'] == last['audit']['findings']
        assert previous['operational_evidence']['needs'] == last['operational_evidence']['needs']
        cycles[label] = [decisions(b) for b in (initial, stale, scoped, fixed, last)]
    assert cycles['browser'] == cycles['api']
    final = read(browser/'9-response.json')
    with ZipFile(browser/'zip') as archive:
        assert len(archive.namelist()) == 4
        for file, member, key in [('report','audit.json','audit'),('normalized','normalized.json','normalized'),
                                  ('evidence','operational_evidence.json','operational_evidence'),('html','report.html',None)]:
            separate = (browser/file).read_bytes()
            bundled = archive.read(member)
            if key:
                assert json.loads(separate) == final[key]
            else:
                def scrub(data):
                    clean, changes = re.subn(rb'<time datetime="[0-9T:.Z-]+">[^<]+</time>', b'', data)
                    assert changes == 1
                    return clean
                separate, bundled = scrub(separate), scrub(bundled)
            assert separate == bundled
    return dict(browser=proof['browser'], downloads=proof['downloads'], api_rounds=6, browser_rounds=10,
                equivalent_milestones=5, stable_counts=final['audit']['counts'])

def interactive(path):
    trace = read(path/'trace.json')
    stages = [x for x in trace if x['stage'].endswith('_interactive')]
    end = read(path/stages[-1]['stage']/'response.json')
    needs = end['operational_evidence']['needs']
    requests = [n for x in trace if x['stage']=='01_intake' or x in stages for n in x['needs']]
    covered = {cid for n in needs for cid in n['controls']}
    review = {cid[4:]:f for cid,f in facts(end).items()
              if f['execution_status']=='EXECUTED' and f['status']=='NEEDS_REVIEW'}
    return dict(rounds=len(stages), captures=len(stages[-1]['captures']), reviews=len(review),
                missing=sorted(review.keys()-covered), pending=sorted(active(end)),
                actions=sum(n['reason_code'] in ('CAPTURE_REQUIRED','CONTEXT_REQUIRED') for n in requests),
                structured=sum(bool(f.get('review_reason')) for f in review.values()),
                conflicts=sum(f.get('review_reason')=='SOURCE_CONFLICT' for f in review.values()),
                intake=sorted(active(read(path/'01_intake/response.json'))),
                urpf=decisions(end)['CIS-3.1.4'], full=decisions(read(path/'90_full_evidence/response.json'))['CIS-3.1.4'])


def check_junit(root):
    import xml.etree.ElementTree as ET
    from collections import Counter

    def results(tag):
        cases = {}
        for i in range(4):
            for test in ET.parse(root/f'{tag}{i}.xml').iter('testcase'):
                key = test.get('classname') + '::' + test.get('name')
                assert key not in cases
                cases[key] = next((s for s in ('failure','skipped','error') if test.find(s) is not None),'passed')
        return cases

    original, final = results('base'), results('final')
    assert original.items() <= final.items()
    added = final.keys() - original.keys()
    assert len(added)==8 and all('test_ios15_orchestration.' in k or 'test_ios15_orchestration::' in k for k in added)
    assert all(final[k]=='passed' for k in added)
    edges = list(ET.parse(root/'edges.xml').iter('testcase'))
    assert len(edges)==9 and all(not list(t) for t in edges)
    return {part:dict(Counter(v for k,v in final.items() if part in k.split('::')[0]))
            for part in ('juniper','nokia','huawei','iosxe17','operational','ios15','ui','web')}


def receive(root):
    rows = []
    def compare(label, old, current):
        a, b = decisions(old), decisions(current)
        assert a == b and len(a)==90, label
        assert old['normalized'] == current['normalized'], label
        rows.append([label, digest(a), digest(b), digest(old['normalized']), digest(current['normalized'])])

    before, after = root/'base-pro', root/'final-pro'
    metrics = {}
    for p in (before, after):
        s = read(p/'summary.json')
        assert s['functional_passed'] and s['runtime_unchanged']
        assert (s['passed_cases'],s['exact_status_matches'],s['exact_scored_applicability_matches'],
                s['comparisons_passed']) == (8,121,118,15)
        assert all(v['repeated_full_equal']==[True] for v in s['results'])
        stale_reply = read(p/'stale_response.json')
        assert stale_reply['http'] == 400 and stale_reply['body'] == read(before/'stale_response.json')['body']
        metrics[p.name] = {v['case']:interactive(p/'cas'/v['case']) for v in s['results']}
    base, final = metrics.values()
    assert sum(len(x['missing']) for x in base.values()) == 29
    assert sum(x['reviews'] for x in base.values()) == 47
    assert all(not x['missing'] and x['reviews']==x['structured'] for x in final.values())
    stale = final['PRO04_DC/preuve_perimee']
    assert not stale['intake'] and stale['urpf']==stale['full']==['NEEDS_REVIEW','APPLICABLE']
    index = {}
    for p in list((after/'cas').glob('*/*/*/request.json')) + list((root/'fixed').glob('*/request.json')):
        req = read(p)
        check(req,read(p.with_name('response.json')))
        index[digest(req)] = p
    for p in (before/'cas').glob('*/*/*/request.json'):
        req = read(p)
        q = index[digest(req)]
        assert req == read(q)
        compare('PRO/'+p.parent.relative_to(before/'cas').as_posix(),
                read(p.with_name('response.json')),read(q.with_name('response.json')))
    assert len(rows)==43
    p2a,_ = campaign(root,'base')
    p2b,summary = campaign(root,'final')
    assert [r['case'] for r in summary['diagnostics']]==['T08_no_ipv4_no_targets']
    for entry in read(p2b/'cases.json'):
        case = entry['case']
        req = read(p2b/case/'request.json')
        assert req == read(p2a/case/'request.json')
        old, new = [read(p/case/'response.json') for p in (p2a,p2b)]
        if entry['http']==400:
            assert old == new == {'error':'HTTP request rejected'}
            continue
        assert entry['http']==200
        check(req,new)
        compare('P2/'+case,old,new)
    assert len(rows)==69
    for p in sorted((root/'base/p1').glob('*/*.full.json')):
        new = read(root/'final/p1'/p.parent.name/p.name)
        old = read(p)
        assert old['operational_evidence']['security_context']==new['operational_evidence']['security_context']
        def captures(body):
            return sorted(digest({k:v for k,v in c.items() if k!='capture_id'})
                          for c in body['operational_evidence']['captures'])
        assert captures(new)==captures(old)
        compare('P1/'+p.parent.name+'/'+p.name,old,new)
    with (root/'matrix.csv').open('w',newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['input','before_pairs','after_pairs','before_normalized','after_normalized'])
        writer.writerows(sorted(rows))
    assert read(root/'o0xe.json')==read(root/'finalxe.json')
    with (root/'final.csv').open() as f:
        labs = list(csv.DictReader(f))
    assert (root/'final.csv').read_bytes()==(root/'o0.csv').read_bytes()
    assert len(labs)==528 and all(r['reference_status']==r['observed_status'] and
        r['reference_applicability']==r['observed_applicability'] for r in labs)
    tests = [read(root/f'{tag}-tests.json') for tag in ('base','final')]
    for key in ('failure','error','skipped'):
        assert sorted(tests[0][key])==sorted(tests[1][key]), key
    assert tests[1]['passed'] == tests[0]['passed']+8
    assert not read(root/'base-probe.json')['bad_rejected'] and read(root/'final-probe.json')['bad_rejected']
    manifest = read(root/'final.json')
    for name, value in manifest.items():
        assert sha256(Path(name).read_bytes()).hexdigest()==value, name
    evidence = ['base-pro/summary.json','final-pro/summary.json','base.json','final.json','matrix.csv',
                'o0.csv','final.csv','browser-final/browser.json','base-tests.json','final-tests.json']
    result = dict(interactive=metrics, tests=tests, junit=check_junit(root), cycles=verify_cycles(root), fixed_inputs=len(rows),
                  pairs=90*len(rows), pro_cases=8, oracle=121, applicability=118, comparisons=15,
                  phase1=45,phase2=224,flags=summary['diagnostic_flags'],labs=len(labs),xe=read(root/'finalxe.json'),
                  hashes={file:sha256((root/file).read_bytes()).hexdigest() for file in evidence})
    save(root/'acceptance.json', result)
    print('Verified',len(rows),'analyses and',90*len(rows),'pairs')


if __name__ == '__main__':
    {'verify':receive, 'replay':replay, 'fixed':fixed_inputs, 'cycles':verify_cycles}[sys.argv[1]](Path(sys.argv[2]))
