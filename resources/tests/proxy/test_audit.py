import json
import subprocess
import sys
from pathlib import Path
import importlib.util
import pytest
from nginx_proxy import normalize
from nginx_proxy.audit import audit_normalized
from nginx_proxy.audit.engine import CATALOG

BASE=(Path(__file__).resolve().parents[3] / 'proxy'); ROOT='/etc/nginx/nginx.conf'

def norm(text,backend='python-reference',version='1.28.0',completeness='complete'):
    return normalize({ROOT:text},ROOT,backend=backend,target_version=version,completeness=completeness)

def conf(name): return (BASE.parent/'resources/nginx/corpus/audit'/f'{name}.conf').read_text()
def report(name,**kwargs): return audit_normalized(norm(conf(name),**kwargs))
def rule(r,i): return next(x for x in r['controls'] if x['id']==i)

@pytest.mark.parametrize('name',['hardened','weak','override','incomplete'])
def test_report_shape(name):
    r=report(name); assert r['summary']['total']==40
    assert sum(v for k,v in r['summary'].items() if k!='total')==40
    assert sum(r['static_summary'].values())==40
    assert len({x['id'] for x in r['controls']})==40
    assert all(x['cis_classification']=='Manual' and x['findings'] for x in r['controls'])
    assert r['input']['version_verified'] is False
    assert r==audit_normalized(norm(conf(name)).model_dump_json())

def test_catalog_and_levels():
    assert len(CATALOG)==40 and len([x for x in CATALOG if x['level']==1])==36
    assert audit_normalized(norm(conf('weak')),level=1)['summary']['total']==36
    assert {x['id'] for x in CATALOG if x['level']==2}=={'4.1.10','5.1.1','5.2.4','5.2.5'}
    with pytest.raises(ValueError): audit_normalized(norm(conf('weak')),level=3)

@pytest.mark.parametrize('id',['2.4.3','2.4.4','2.5.1','2.5.4','3.1','3.2','3.3','3.4','4.1.1','4.1.2','4.1.4','4.1.5','4.1.7','4.1.8','4.1.9','4.1.10','4.1.11','5.1.1','5.2.1','5.2.2','5.2.3','5.2.4','5.2.5'])
def test_hardened_static(id): assert rule(report('hardened'),id)['static_status']=='PASS'

@pytest.mark.parametrize('id',['2.2.1','2.4.3','2.4.4','2.5.1','2.5.4','3.2','3.3','3.4','4.1.4','4.1.5','4.1.7','4.1.8','4.1.9','4.1.10','4.1.11','5.2.2','5.2.5'])
def test_weak_static(id): assert rule(report('weak'),id)['status']=='FAIL'

@pytest.mark.parametrize('id',['1.1.1','1.2.1','1.2.2','2.2.2','2.2.3','2.3.1','2.3.2','2.3.3','4.1.2','4.1.3','4.1.9','4.1.10','5.2.5'])
def test_manual_never_certified_by_static_data(id): assert rule(report('hardened'),id)['status']=='NEEDS_REVIEW'

def test_override_provenance():
    c=norm(conf('override')); r=audit_normalized(c); a=rule(r,'2.4.4')
    assert a['status']=='FAIL'; failure=next(f for f in a['findings'] if f['status']=='FAIL')
    assert next(s for s in c.scopes if s.id==failure['scope_id']).args==['/legacy']
    assert c.facts[[f.id for f in c.facts].index(failure['evidence'][0]['fact_id'])].milliseconds==30000

@pytest.mark.parametrize('version',[None,'1.26.3','1.29.0'])
def test_unqualified_version(version): assert report('weak',version=version)['summary']['NEEDS_REVIEW']==40
@pytest.mark.parametrize('completeness',['unknown','partial'])
def test_unqualified_completeness(completeness): assert report('weak',completeness=completeness)['summary']['NEEDS_REVIEW']==40

def test_missing_include(): assert report('incomplete')['summary']['NEEDS_REVIEW']==40

def test_no_dh_if_tls13(): assert rule(report('hardened'),'4.1.6')['status']=='NOT_APPLICABLE'

def test_dynamic_target_does_not_block_unrelated_core_checks():
    c=norm('http { server { location / { proxy_pass http://$backend; } } }')
    r=audit_normalized(c)
    assert rule(r,'2.4.3')['status']=='FAIL' # documented 75 s core default
    assert rule(r,'4.1.9')['status']=='NEEDS_REVIEW'
    assert rule(r,'4.1.10')['status']=='NEEDS_REVIEW'

@pytest.mark.parametrize('old,new,id,expected',[
 ('keepalive_timeout 8s','keepalive_timeout 0','2.4.3','FAIL'),
 ('send_timeout 10s','send_timeout 11s','2.4.4','FAIL'),
 ('ssl_protocols TLSv1.3','ssl_protocols TLSv1.2 TLSv1.3','4.1.4','FAIL'),
 ('proxy_ssl_verify on','proxy_ssl_verify off','4.1.10','FAIL'),
 ('proxy_ssl_name backend.example.test;','','4.1.10','FAIL'),
 ('max-age=31536000','max-age=31535999','4.1.8','FAIL'),
 ('includeSubDomains','preload','4.1.8','FAIL'),
 ('proxy_hide_header X-Powered-By;','proxy_hide_header X-Powered-By; proxy_pass_header Server;','2.5.4','FAIL'),
 ('proxy_set_header X-Real-IP $remote_addr;','','3.4','FAIL'),
 ('client_max_body_size 2m','client_max_body_size 0','5.2.2','FAIL'),
 ('large_client_header_buffers 4 8k','large_client_header_buffers 2 1k','5.2.3','NEEDS_REVIEW'),
 ('limit_req zone=requests burst=10;','limit_req zone=requests burst=10; limit_req_dry_run on;','5.2.5','FAIL'),
 ('ssl_session_tickets on','ssl_session_tickets off','4.1.11','FAIL'),
])
def test_mutations(old,new,id,expected):
    c=norm(conf('hardened').replace(old,new)); assert rule(audit_normalized(c),id)['static_status']==expected

def test_header_replacement_not_merge():
    c=norm(conf('hardened').replace('location / {','location / { add_header X-Content-Type-Options nosniff always;'))
    assert rule(audit_normalized(c),'4.1.8')['static_status']=='FAIL'

def test_missing_defaults():
    c=norm('http { server { location / { proxy_pass http://backend; } } }')
    r=audit_normalized(c)
    assert rule(r,'2.4.3')['status']=='FAIL' and rule(r,'2.4.4')['status']=='FAIL'
    assert rule(r,'5.2.3')['status']=='PASS'

def test_no_secret_in_report():
    c=norm('http { server { location / { proxy_pass http://backend; proxy_set_header Authorization "Bearer SECRET_TEST"; } } }')
    assert 'SECRET_TEST' not in json.dumps(audit_normalized(c))

def test_bad_references():
    c=norm(conf('hardened')).model_dump(); c['scopes'][0]['fact_ids'].append('not-found')
    with pytest.raises(ValueError): audit_normalized(c)

def test_inconsistent_effective_reference():
    c=norm(conf('hardened')).model_dump(); loc=next(s for s in c['scopes'] if s['kind']=='location'); loc['effective']['keepalive_timeout']={'state':'unknown','fact_ids':[]}
    assert rule(audit_normalized(c),'2.4.3')['status']=='NEEDS_REVIEW'

def test_cli(tmp_path):
    n=tmp_path/'normalized.json'; a=tmp_path/'audit.json'
    cmd=[sys.executable,'-m','nginx_proxy',str(BASE.parent/'resources/nginx/corpus/audit/weak.conf'),'--backend','python-reference','--version','1.28.0','--completeness','complete','--output',str(n)]
    subprocess.run(cmd,cwd=BASE,check=True,capture_output=True)
    subprocess.run([sys.executable,'-m','nginx_proxy.audit',str(n),'--output',str(a)],cwd=BASE,check=True,capture_output=True)
    assert json.loads(a.read_text())==audit_normalized(n.read_text())
    assert subprocess.run([sys.executable,'-m','nginx_proxy.audit',str(n),'--output',str(n)],cwd=BASE,capture_output=True).returncode==2

@pytest.mark.skipif(importlib.util.find_spec('ttp') is None,reason='TTP unavailable')
@pytest.mark.parametrize('name',['hardened','weak','override','incomplete'])
def test_ttp_parity(name):
    a=report(name); b=report(name,backend='ttp'); a['input']['backend']='ttp'; assert a==b
