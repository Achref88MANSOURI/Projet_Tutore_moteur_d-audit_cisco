"""Local IOS 15 acceptance runner. Run from routeur with PYTHONPATH=."""
from pathlib import Path
from urllib.request import Request, ProxyHandler, build_opener
from urllib.error import HTTPError
import argparse
import csv
import hashlib
import json
import os
import re
import subprocess
import sys
import threading

from ios15_policy_cases import cases, request, FIELDS, BASE

HERE = Path(__file__).resolve().parent
PRO = Path('../../IOS15_VALIDATION_METIER_5_CAS/cas').resolve()
LAB = Path('../resources/private/tmp/ios15-consolidation/pack/campaigns')
ORACLE = json.loads((HERE/'ios15_policy_oracle.json').read_text())


def save(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=1), encoding='utf8')


def load(path):
    return json.loads(path.read_text('utf-8-sig'))


def sha(obj):
    content = obj if isinstance(obj,bytes) else json.dumps(obj,sort_keys=True).encode()
    return hashlib.sha256(content).hexdigest()


def decisions(x):
    return {f['check_id']:[f['status'],f['applicability']] for f in x['audit']['findings']}


def expectation(reason):
    if reason in ('INVALID','LEGACY'):
        return reason,'N/A'
    status = next((s for s,k in [('PASS','pass'),('FAIL','fail'),('NOT_APPLICABLE','na')]
                   if reason in ORACLE[k].split()),'NEEDS_REVIEW')
    return status, ('NOT_APPLICABLE' if status=='NOT_APPLICABLE' else
                    'APPLICABILITY_UNKNOWN' if reason in ORACLE['unknownApplicability'].split() else 'APPLICABLE')


def submit(url, directory, q):
    save(directory/'request.json', q)
    req = Request(url+'/api/analyze',data=json.dumps(q).encode(),headers={'Content-Type':'application/json'})
    try:
        with build_opener(ProxyHandler({})).open(req,timeout=140) as resp:
            x = json.load(resp)
    except HTTPError as err:
        x = dict(http=err.code)
    save(directory/'response.json',x)
    return x


def campaign(url, out):
    queries = cases()
    legacy_file = Path('../resources/private/tmp/ios15-policy/cis.json')
    historical = load(legacy_file) if legacy_file.exists() else {}
    rows, results = [], {}
    for key,ids,reason,*_ in ORACLE['cases']:
        q = queries[key]
        x = submit(url,out/key,q)
        old = {k:v for k,v in q.items() if k!='security_policy'}
        if key=='A07':
            old['security_context']={}
        expected_cis = historical.get(sha(old))
        if 'http' not in x:
            if expected_cis is None:
                expected_cis = decisions(submit(url,out/key/'legacy',old))
            assert decisions(x)==expected_cis, key
        checks = {r['control_id']:r for r in x.get('contextual_policy',{}).get('results',[])}
        results[key] = checks
        for control in ids.split():
            r = checks.get(control,{})
            actual = r.get('reason', 'INVALID' if x.get('http')==400 else 'LEGACY' if 'audit' in x else str(x))
            status, app = expectation(reason)
            observed = r.get('status',actual)
            observed_app = r.get('applicability','N/A')
            field = dict(zip('BCDEF', FIELDS)).get(key[0],'external_interfaces' if key[0]=='A' else 'N/A')
            context = {**q['security_context'],**q.get('security_policy',{})}
            value = context.get(field,'ABSENT')
            ok = (reason,status,app)==(actual,observed,observed_app)
            row = dict(scenario_id=key[0],variant_id=key,control_id=control,
                evaluation_id=r.get('evaluation_id','N/A'),evaluation_type=r.get('evaluation_type','N/A'),
                configuration_sha256=sha(q['configuration'].encode()),captures_sha256=sha(q.get('show_outputs',[])),
                context_sha256=sha(context),policy_field=field,policy_value=json.dumps(value),
                completeness=value['complete'] if isinstance(value,dict) else context.get('interface_classification_complete','N/A') if key[0]=='A' else 'N/A',
                expected_status=status,observed_status=observed,expected_applicability=app,observed_applicability=observed_app,
                expected_reason=reason,observed_reason=actual,
                expected_cis_status=expected_cis['CIS-'+control][0] if 'audit' in x else 'N/A',
                observed_cis_status=decisions(x)['CIS-'+control][0] if 'audit' in x else 'N/A',
                result='PASS' if ok else 'FAIL',evidence_reference='cases/'+key+'/response.json')
            rows.append(row)
            if not ok:
                print(key,control,reason,actual,observed,flush=True)
        print(key,flush=True)
        save(out/'rows.json',rows)
    pairs,mutations = [],[]
    for a,b in ORACLE['pairs']:
        q1,q2 = queries[a],queries[b]
        assert {k:v for k,v in q1.items() if k not in ('security_context','security_policy')} == {
                k:v for k,v in q2.items() if k not in ('security_context','security_policy')}
        left,right = [decisions(load(out/i/'response.json')) for i in (a,b)]
        changes = [k for k in left if left[k]!=right[k]]
        assert not set(changes)-({'CIS-3.1.4'} if a=='A01' else set())
        pairs.append(dict(pair=[a,b],configuration=sha(q1['configuration'].encode()),captures=sha([]),
                          cis_changes=changes,changed=[k for k in results[a] if results[a][k]!=results[b][k]]))
    for pair in ORACLE['mutations']:
        a,b=pair.split()
        target=next(row['control_id'] for row in rows if row['variant_id']==b)
        detected = results[a][target]['status']!=results[b][target]['status'] and all(
            r['result']=='PASS' for r in rows if r['variant_id'] in (a,b))
        mutations.append(dict(pair=pair,control=target,detected=detected))
    save(out/'pairs.json',pairs)
    save(out/'mutations.json',mutations)
    with (out/'variants.csv').open('w',newline='',encoding='utf8') as f:
        writer=csv.DictWriter(f,fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    assert all(m['detected'] for m in mutations)
    assert all(r['result']=='PASS' for r in rows)
    return len(rows)


def additional(url, out):
    """Robustness, platform isolation, original LAB fixtures and replayed local conflicts."""
    data = {}
    for key, bad in {
        'type':{FIELDS[1]:{'complete':'true','values':[]}},
        'network':{FIELDS[0]:{'complete':True,'values':['10.0.0.3/8']}},
        'duplicate':{FIELDS[2]:{'complete':True,'values':['10.0.0.1','10.0.0.1/32']}},
        'capacity':{FIELDS[1]:{'complete':True,'values':['10.0.0.'+str(i) for i in range(129)]}},
        'ipv6':{FIELDS[2]:{'complete':True,'values':['::1']}},
        'port':{FIELDS[3]:{'complete':True,'values':['192.0.2.1:162']}},
        'dns':{FIELDS[3]:{'complete':True,'values':['sink.example']}},
        'field':{'scope':'test'},'version':{'version':'2.0.0'},'null':None
    }.items():
        data[key]=dict(request(),security_policy=bad)
    for vendor in ('iosxe','junos','nokia_sros','huawei_vrp8'):
        data[vendor]=dict(request(),os_family=vendor,benchmark=None)
    data['stale']=dict(request(),configuration=BASE.replace('DEMO','OTHER'))
    data['client']=dict(request(),contextual_policy={'results':[]})
    data['capture']=dict(request(),show_outputs=[dict(command='unknown',output='invalid')])
    for key,q in data.items():
        x=submit(url,out/key,q)
        assert x.get('http') in (400,422), key
    checks={k:'rejected' for k in data}
    for path in LAB.rglob('configuration.txt'):
        name=path.parent.name[:5]
        if name not in ('LAB01','LAB02'):continue
        q=request(path.read_text('utf-8-sig'))
        q['security_context']['external_interfaces']=['GigabitEthernet0/1']
        x=submit(url,out/name,q)
        control,reason=ORACLE['corpus'][name].split()
        assert next(r['reason'] for r in x['contextual_policy']['results'] if r['control_id']==control)==reason
        checks[name]=reason
    assert {'LAB01','LAB02'} <= checks.keys()
    p2=next(Path('../resources/private/tmp/ios15-policy/before/test_results/p2').iterdir())
    for case in ('T24_agent_state_conflict','T25_invalid_community_capture','T11_complete_context_partial_config'):
        q=load(p2/case/'request.json')
        q['security_policy']={}
        x=submit(url,out/case,q)
        assert 'contextual_policy' in x,case
        cp=x['contextual_policy']
        if case.startswith('T24'):
            assert any(r['reason']=='CONFLICT' for r in cp['results'])
        if case.startswith('T25'):
            assert any(c['result']['status']!='SUCCESS' for c in x['operational_evidence']['captures'])
            assert all(not r['operational_sources'] for r in cp['results'] if r['status']=='PASS')
        if case.startswith('T11'):
            assert all(r['status']=='NEEDS_REVIEW' for r in cp['results'])
        checks[case]=[r['reason'] for r in cp['results']]
    save(out/'checks.json', checks)
    return checks


def verify_browser(out):
    """Compare independent direct Python runs and the real downloaded files."""
    from zipfile import ZipFile
    from cis_operation import analyze
    proof=load(out/'proof.json')
    assert proof['success'] and len(proof['journeys'])==12 and proof['lateResponseDiscarded']
    checks={}
    for name in proof['rounds']:
        q=load(out/(name+'-request.json'))
        x=load(out/(name+'-response.json'))
        if 'security_policy' not in q:continue
        q['text']=q.pop('configuration')
        r=analyze(**q)
        assert r.normalized==x['normalized'],name
        a=r.audit.model_dump(mode='json')
        assert a==x['audit'],name
        for prop in ('operational_evidence','contextual_policy'):
            exp=getattr(r,prop).model_dump(mode='json')
            actual=x[prop].copy()
            for k in ('operation_id','integrity'):
                exp.pop(k,None)
                actual.pop(k,None)
            assert actual==exp,(name,prop)
        assert x['contextual_policy']['operation_id']==x['operational_evidence']['operation_id']
        checks[name]=dict(official=len(a['findings']),extra=len(x['contextual_policy']['results']))
        save(out/'direct.json', checks)
    for name in proof['exports']:
        with ZipFile(out/name/'zip') as archive:
            assert len(archive.namelist())==4 and not archive.testzip()
            for key,target in [('normalized','normalized.json'),('report','audit.json'),
                               ('html','report.html'),('evidence','operational_evidence.json')]:
                assert archive.read(target)==(out/name/key).read_bytes()
    for shot in proof['images']:
        assert shot['round'] in proof['rounds']
        data=(out/(shot['id']+'.png')).read_bytes()
        assert int.from_bytes(data[16:20],'big')>=1920 and int.from_bytes(data[20:24],'big')>=1080
    return len(checks)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--url')
    parser.add_argument('--out',required=True,type=Path)
    parser.add_argument('--mode',choices=('api','browser','both','extra'),default='both')
    args=parser.parse_args()
    out=args.out.resolve()
    out.mkdir(exist_ok=False,parents=True)
    server=None
    if args.url:
        assert re.fullmatch(r'http://127\.0\.0\.1:\d+',args.url)
        url=args.url
    else:
        import webapp
        sys.stderr=(out/'server.log').open('w',encoding='utf8')
        server=webapp.LocalServer(('127.0.0.1',0),webapp.Handler)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        url=f'http://127.0.0.1:{server.server_port}'
    summary=dict(url=url,pid=os.getpid() if server else None,python=sys.executable,
       head=subprocess.check_output(['git','rev-parse','HEAD']).decode().strip(),
       hashes={p.as_posix():sha(p.read_bytes()) for n in ['audit','schemas','parser','web','show_parsers','normalizer','templates']
               for p in Path(n).rglob('*') if p.is_file() and '__pycache__' not in p.parts} |
              {p.name:sha(p.read_bytes()) for p in [*Path('.').glob('*.py'),*HERE.glob('ios15_policy*')] if p.is_file()})
    save(out/'server.json',summary)
    try:
        with build_opener(ProxyHandler({})).open(url,timeout=10) as page:
            assert page.status==200
        if args.mode in ('api','extra','both'):
            summary['additional']=additional(url,out/'additional')
        if args.mode in ('api','both'):
            summary['checks']=campaign(url,out/'cases')
        if args.mode in ('browser','both'):
            (out/'sample.txt').write_bytes(BASE.encode())
            subprocess.run(['node',HERE/'ios15_policy_browser.cjs',url,out/'browser',PRO],check=True)
            summary['direct']=verify_browser(out/'browser')
            summary['browser']=load(out/'browser/proof.json')['browser']
        summary['success']=True
    finally:
        if server:
            server.shutdown()
            server.server_close()
        save(out/'summary.json',summary)


if __name__=='__main__':
    main()
