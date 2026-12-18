"""Independent V2 properties through TTP, normalization, resolution and audit."""
import json
from pathlib import Path
import os
import shutil
import subprocess
import threading
from zipfile import ZipFile

import pytest

from audit_cli import main
from huawei import analyze_configuration
from huawei.audit_v2 import InputError
from huawei.audit_v2.catalogue import ID, VERDICTS, catalogue
from huawei.audit_v2.decision import aggregate

CASES = json.loads((Path(__file__).parent/'huawei_fixtures/v2/cases.json').read_text(encoding='utf8'))


def findings(text):
    return {f['check_id']:f for f in analyze_configuration(text).audit.findings}


@pytest.mark.parametrize('case',CASES)
def test_properties(case):
    item = CASES[case]
    op = analyze_configuration(item['configuration'])
    report = op.audit
    assert report.profile['benchmark'] == ID
    assert set(report.counts) == set(VERDICTS)
    assert sum(report.counts.values()) + report.metrics['without_verdict'] == len(catalogue())
    assert 'NOT_VERIFIABLE' not in report.model_dump_json()
    assert not any(s in str(op.normalized)+report.model_dump_json()
                   for s in ('mock-key','mock-auth','mock-priv'))
    results = {f['check_id']:f for f in report.findings}
    for cid,expected in item['expected'].items():
        assert results[cid]['status'] == expected, (case,cid)
        if expected in ('PASS','FAIL'):
            assert any(o['comparison_executed'] for o in results[cid]['objects'])
        if expected=='UNKNOWN':
            assert catalogue()[cid]['external']
            assert any(o['missing_external'] for o in results[cid]['objects'])
    if case not in ('nd-isole','mixte'):
        assert not report.technical_errors
        if case=='acl-isolee':
            assert op.normalized['coverage']['line_status'].get('unknown')==1
        else:
            assert not set(op.normalized['coverage']['line_status']) - {'recognized','structure','metadata'}


def test_catalogue_has_independent_oracles():
    for cid,spec in catalogue().items():
        statuses = {case['expected'].get(cid) for case in CASES.values()}
        if not spec['external']:
            assert {'PASS','FAIL'} <= statuses, cid
        else:
            assert {'NOT_APPLICABLE','UNKNOWN'} <= statuses, cid


@pytest.mark.parametrize('bad',['','garbage','hostname router\nversion 15.1','sysname a\nreturn\nsysname b',
                                ' interface LoopBack0','sysname a\ncommand group missing\n interface LoopBack2'])
def test_invalid_input(bad):
    with pytest.raises(InputError):
        analyze_configuration(bad)


def test_unrelated_ambiguity_preserves_independent_failure():
    op = analyze_configuration(CASES['mixte']['configuration'])
    assert {e['check_id'] for e in op.audit.technical_errors} == {'MP-05'}
    assert next(f for f in op.audit.findings if f['check_id']=='MP-05')['status']=='FAIL'
    assert aggregate({'FAIL','UNKNOWN','PASS'},'all',True)=='FAIL'
    assert aggregate({'FAIL','PASS'},'exists',True)=='PASS'
    assert aggregate({'UNKNOWN','PASS'},'all')=='UNKNOWN'
    assert aggregate({'NOT_APPLICABLE','PASS'},'all',True) is None


@pytest.mark.parametrize('config,cid',[
    ('telnet server enable\nundo telnet server enable','MP-02'),
    ('ipv4 reassembling timeout 121','DP-15'),
    ('interface LoopBack0\n ip address broken\nntp-service unicast-server 192.0.2.3','MP-30'),
    ('interface LoopBack0\n ip address broken\ninfo-center loghost 192.0.2.3','MP-19'),
    ('sftp server enable invalid','MP-21'),
    ('stelnet server enable\nssh server cipher made_up','MP-21'),
    ('stelnet server enable\nssh server acl 2008\nacl 2008\n rule 7 deny\n rule 7 permit source any','MP-25'),
    ('user-interface vty 0 1\nuser-interface vty 0 1\nuser-interface maximum-vty 2','MP-06'),
    ('interface LoopBack0\n apply-command-group missing','DP-14'),
])
def test_technical_error_is_not_a_verdict(config,cid):
    op = analyze_configuration('sysname unit\n'+config)
    assert cid in {e['check_id'] for e in op.audit.technical_errors}
    assert cid not in {f['check_id'] for f in op.audit.findings}


def test_nd_override_keeps_each_scope_and_source():
    rows = findings(CASES['nd-portee']['configuration'])['DP-18']['objects']
    ns = [o for o in rows if o['object']['kind']=='ns']
    assert [(o['observed']['count'],o['origin'],o['lines']) for o in ns] == [
        (10,'explicit',[4,6]),(20,'inherited',[2,7])]


def test_default_provenance_and_override():
    op = analyze_configuration('sysname Test\nuser-interface vty 0 2\n idle-timeout 2')
    states = op.normalized['semantic_resolution']
    assert states['vty 0.timeout']['value']==120
    assert states['vty 3.timeout']['value']==600
    assert states['vty 3.timeout']['lines']==[]
    assert states['console 0.timeout']['value']==300
    assert states['telnet4']['value'] is True
    assert states['telnet6']['value'] is False
    assert states['ntp_server']['value'] is True
    assert states['ntp_listener']['value'] is False


def test_inheritance_and_unapplied_group():
    template = ('command group N\n interface <Loopback.>\n  ipv6 enable\n  ipv6 address fec0::ab/64\n'
                'end-group\ninterface LoopBack8\n')
    assert findings(template)['DP-14']['status']=='NOT_APPLICABLE'
    actual = findings(template+' apply-command-group N')['DP-14']
    assert actual['status']=='FAIL'
    assert actual['objects'][0]['origin']=='inherited'
    assert actual['objects'][0]['lines']==[1,2,4,6,7]


@pytest.mark.parametrize('identity',[2000,2345,2999])
def test_permutation_and_renaming(identity):
    original = CASES['acces-protege']['configuration']
    before,acl = original.removesuffix('return\n').rsplit('acl 2784\n',1)
    reordered = ('acl 2784\n'+acl+before+'return\n').replace('2784',str(identity))
    reordered = reordered.replace('ssh server acl','ssh    server  acl')
    for text in (original,reordered):
        actual = findings(text)
        assert all(actual[cid]['status']=='PASS' for cid in ('MP-25','MP-26','MP-38'))


def test_archive_and_web_api(tmp_path):
    import webapp
    text = CASES['temps']['configuration']
    source = tmp_path/'input.cfg'
    source.write_text(text,encoding='utf8')
    assert main([str(source),'--os-family','huawei_vrp8','--output',str(tmp_path/'result')])==0
    with ZipFile(next((tmp_path/'result').glob('*.zip'))) as archive:
        assert archive.testzip() is None
        doc = json.loads(archive.read('audit.json'))
        assert doc['profile']['benchmark']==ID
        assert webapp.analyze(text,os_family='huawei_vrp8')['audit']==doc
        assert all(b'mock-key' not in archive.read(name) for name in archive.namelist())


def test_web_page_http():
    from webapp import LocalServer, Handler
    node = shutil.which('node')
    if not node:
        pytest.skip('Node required')
    with LocalServer(('127.0.0.1',0),Handler) as server:
        thread = threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        try:
            subprocess.run([node,'../resources/tests/routeur/huawei_v2_flow.cjs'],check=True,timeout=90,
                           env={**os.environ,'UI_TEST_URL':f'http://127.0.0.1:{server.server_port}'})
        finally:
            server.shutdown()
            thread.join(timeout=5)
