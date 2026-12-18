import json
from pathlib import Path
import importlib.util
import pytest
from nginx_proxy import normalize, ConfigError, split_dump
from nginx_proxy.models import ProxyContractV1
from nginx_proxy.engine import duration,size

R='/etc/nginx/nginx.conf'
BASE=(Path(__file__).resolve().parents[3] / 'proxy')
BACKENDS=['python-reference',pytest.param('ttp',marks=pytest.mark.skipif(importlib.util.find_spec('ttp') is None,reason='TTP unavailable'))]

def run(t,backend='python-reference',**kw):
    return normalize({R:t},R,backend=backend,completeness='complete',**kw)

def scope(r,kind,args=None):
    return next(s for s in r.scopes if s.kind==kind and (args is None or s.args==args))

def values(r,s,name):
    refs=s.effective[name].fact_ids
    return [f.args for f in r.facts if f.id in refs]

@pytest.mark.parametrize('backend',BACKENDS)
def test_inheritance(backend):
    r=run('http { server_tokens off; proxy_set_header X-Real-IP $remote_addr; server { location / { proxy_pass http://app; } location /x { server_tokens on; proxy_set_header Host $host; } } }',backend)
    a,b=scope(r,'location',['/']),scope(r,'location',['/x'])
    assert a.effective['server_tokens'].state=='inherited'
    assert values(r,a,'server_tokens')==[['off']]
    assert values(r,b,'server_tokens')==[['on']]
    assert values(r,b,'proxy_set_header')==[['Host','$host']]
    assert a.effective['access_log'].state=='unknown'

@pytest.mark.parametrize('backend',BACKENDS)
def test_multifile(backend):
    d=BASE.parent/'resources/nginx/corpus/synthetic/multifile'
    files={'/etc/nginx/'+p.relative_to(d).as_posix():p.read_text() for p in d.rglob('*.conf')}
    r=normalize(files,R,backend=backend,completeness='complete')
    assert not r.diagnostics and not r.unknown
    assert r.include_resolution=='resolved_in_supplied_files'
    a=scope(r,'location',['/internal/'])
    assert values(r,a,'access_rules')==[['192.0.2.0/24'],['all']]
    assert values(r,a,'access_log')==[['off']]
    assert len([f for f in r.facts if f.directive=='server' and f.domain=='upstream'])==2
    assert all(f.target.upstream_scope_id==scope(r,'upstream',['backend']).id for f in r.facts if f.target)
    assert next(f for f in r.facts if f.directive=='client_max_body_size').bytes==2097152
    assert all(f.source.file.endswith('site.conf') for f in r.facts if f.directive=='proxy_pass')

@pytest.mark.parametrize('backend',BACKENDS)
def test_quotes_and_variable(backend):
    r=run('http { log_format a "{#;}$x"; server { location ~ "^/a{1,2}" { proxy_pass http://${backend}; } } }',backend)
    assert next(f for f in r.facts if f.directive=='log_format').args==['a','{#;}$x']
    assert scope(r,'location').args==['~','^/a{1,2}']
    assert next(f for f in r.facts if f.target).target.dynamic

@pytest.mark.parametrize('text',['http {','http { server_tokens off }','http { "a; }','}'])
def test_bad_syntax(text):
    with pytest.raises(ConfigError): run(text)

@pytest.mark.parametrize('val,expected',[('10',10000),('1m30s',90000),('500ms',500),('1s1m',None),('0',0),('x',None)])
def test_duration(val,expected): assert duration(val)==expected

@pytest.mark.parametrize('val,expected',[('1k',1024),('2M',2097152),('0',0),('bad',None)])
def test_size(val,expected): assert size(val)==expected

def test_missing_include():
    r=run('http { server_tokens off; include conf.d/*.conf; server {} }')
    assert r.include_resolution=='unresolved'
    assert scope(r,'server').effective['server_tokens'].state=='unresolved'


def test_cycle():
    with pytest.raises(ConfigError): run('include nginx.conf;')


def test_glob_no_slash():
    r=normalize({R:'http { include conf.d/*.conf; }','/etc/nginx/conf.d/sub/a.conf':'server {}'},R,backend='python-reference',completeness='complete')
    assert r.include_resolution=='unresolved'


def test_redaction():
    r=run('http { server { location / { proxy_set_header Authorization "Bearer SECRET_TEST"; proxy_pass http://user:SECRET_TEST@host/a?x=SECRET_TEST; unknown_directive SECRET_TEST; } } }')
    assert 'SECRET_TEST' not in r.model_dump_json()
    assert len(r.unknown)==1
    assert all(f.state=='redacted' for f in r.facts)


def test_dump():
    root,files=split_dump('# configuration file /etc/nginx/nginx.conf:\nhttp { include conf.d/a.conf; }\n# configuration file /etc/nginx/conf.d/a.conf:\nserver { listen 8080; }\n')
    r=normalize(files,root,backend='python-reference',completeness='complete',source_kind='nginx-T')
    f=next(f for f in r.facts if f.directive=='listen')
    assert f.source.line==1 and f.listener.port==8080


def test_tls():
    r=run((BASE.parent/'resources/nginx/corpus/synthetic/tls.conf').read_text())
    assert [(f.listener.port,f.listener.transport) for f in r.facts if f.listener]==[(80,'tcp'),(443,'tcp'),(443,'tcp'),(443,'udp')]
    assert next(f for f in r.facts if f.directive=='proxy_ssl_verify').boolean is True


def test_map_data_and_dynamic_target():
    r=run((BASE.parent/'resources/nginx/corpus/synthetic/dynamic.conf').read_text())
    assert not r.unknown and not r.diagnostics
    assert [f.args for f in r.facts if f.domain=='data']==[['default','upgrade'],['','close']]
    assert next(f for f in r.facts if f.target).target.dynamic
    assert scope(r,'location').effective['server_tokens'].state=='unknown'


def test_duplicates():
    r=run('http { server_tokens on; server_tokens off; }')
    assert scope(r,'http').effective['server_tokens'].state=='unresolved'


def test_partial_no_defaults():
    r=normalize({R:'http { server {} }'},R,backend='python-reference')
    assert scope(r,'server').effective['server_tokens'].state=='unresolved'
    assert not r.facts


def test_schema():
    assert json.loads((BASE/'schemas/proxy_contract_v1.schema.json').read_text())==ProxyContractV1.model_json_schema()


def test_repeated_include_occurrences():
    r=normalize({R:'http { server { include a.conf; } server { include a.conf; } }','/etc/nginx/a.conf':'server_tokens off;'},R,backend='python-reference',completeness='complete')
    a,b=r.facts; assert a.id!=b.id and a.scope_id!=b.scope_id and a.source==b.source


def test_no_silent_fallback():
    if importlib.util.find_spec('ttp') is None:
        with pytest.raises(ConfigError,match='TTP unavailable'): run('http { server_tokens off; }','ttp')
