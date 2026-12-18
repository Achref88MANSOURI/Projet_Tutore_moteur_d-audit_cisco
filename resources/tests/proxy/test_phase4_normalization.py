"""Independent NGINX 1.28 expectations: contexts, module merges, bounded gaps."""
import json
from pathlib import Path
import pytest
from nginx_proxy import normalize
from nginx_proxy.models import ProxyContractV1

ROOT='/etc/nginx/nginx.conf'
BASE=(Path(__file__).resolve().parents[3] / 'proxy')


def norm(text, **kwargs):
    return normalize({ROOT:text},ROOT,backend='ttp',target_version='1.28.0',
                     completeness='complete',**kwargs)


def scope(c,kind,args=None):
    return next(s for s in c.scopes if s.kind==kind and (args is None or s.args==args))


def args(c,s,name):
    fs={f.id:f for f in c.facts}
    return [fs[x].args for x in s.effective[name].fact_ids]


def test_unknown_cache_does_not_poison_core_parameters():
    c=norm('http { keepalive_timeout 8s; proxy_cache_future value; server { location / {} } }')
    s=scope(c,'location')
    assert c.unknown[0].name=='proxy_cache_future'
    assert s.effective['keepalive_timeout'].state=='inherited'
    assert args(c,s,'keepalive_timeout')==[['8s']]
    assert s.effective['send_timeout'].default_args==['60s']


def test_unknown_module_remains_broad():
    c=norm('http { mystery_module value; keepalive_timeout 8s; server {} }')
    assert scope(c,'server').effective['keepalive_timeout'].state=='unresolved'
    c=norm('load_module modules/test.so; http { keepalive_timeout 8s; server {} }')
    assert scope(c,'server').effective['keepalive_timeout'].state=='unresolved'


def test_missing_include_is_scoped_and_has_no_host_access():
    c=norm('http { keepalive_timeout 8s; server { location /a { include missing.conf; } location /b {} } }')
    a,b=scope(c,'location',['/a']),scope(c,'location',['/b'])
    assert c.include_resolution=='unresolved'
    assert c.diagnostics[0].scope_id==a.id
    assert a.effective['keepalive_timeout'].state=='unresolved'
    assert b.effective['keepalive_timeout'].state=='inherited'
    assert scope(c,'server').effective['keepalive_timeout'].state=='inherited'


def test_multifile_uncertainty_occurrences_are_not_conflated():
    c=normalize({ROOT:'http { server { location /a { include common.inc; } location /b { include common.inc; } } }',
                 '/etc/nginx/common.inc':'include missing.inc;'}, ROOT, backend='ttp',
                target_version='1.28.0',completeness='complete')
    assert {i.scope_id for i in c.diagnostics}=={scope(c,'location',['/a']).id,scope(c,'location',['/b']).id}
    assert len(c.diagnostics)==2


def test_malformed_parameter_is_targeted():
    c=norm('http { keepalive_timeout 8s; proxy_read_timeout invalid; server {} }')
    s=scope(c,'server')
    assert s.effective['keepalive_timeout'].state=='inherited'
    assert s.effective['proxy_read_timeout'].state=='unresolved'


def test_defaults_are_metadata_never_facts():
    c=norm('http { server {} }')
    s=scope(c,'server')
    assert not c.facts
    e=s.effective['keepalive_timeout']
    assert e.state=='unknown' and not e.fact_ids and e.default_args==['75s']
    assert e.default_source.endswith('#keepalive_timeout')
    assert s.effective['ssl_protocols'].default_args==['TLSv1.2','TLSv1.3']
    assert s.effective['proxy_ssl_verify'].default_args is None
    for version in (None,'1.29.0'):
        c=normalize({ROOT:'http { server {} }'},ROOT,backend='ttp',target_version=version,completeness='complete')
        assert scope(c,'server').effective['keepalive_timeout'].default_args is None
    c=normalize({ROOT:'http { server {} }'},ROOT,backend='ttp',target_version='1.28.0')
    assert scope(c,'server').effective['keepalive_timeout'].default_args is None


def test_module_specific_list_merges_and_local_override():
    c=norm('error_log main.log info; http { keepalive_timeout 8s; add_header X-Frame-Options DENY; '
           'proxy_hide_header X-Powered-By; proxy_pass_header Date; allow 192.0.2.1; deny all; '
           'server { location /a { keepalive_timeout 4s; add_header X-Content-Type-Options nosniff; '
           'proxy_pass_header Server; deny 198.51.100.1; } location /b {} } }')
    a,b=scope(c,'location',['/a']),scope(c,'location',['/b'])
    assert args(c,a,'keepalive_timeout')==[['4s']]
    assert args(c,b,'keepalive_timeout')==[['8s']]
    assert args(c,a,'add_header')==[['X-Content-Type-Options','nosniff']]
    assert args(c,a,'access_rules')==[['198.51.100.1']]
    assert args(c,b,'access_rules')==[['192.0.2.1'],['all']]
    assert args(c,a,'proxy_hide_header')==[] # pass/hide arrays merge together
    assert args(c,b,'proxy_hide_header')==[['X-Powered-By']]
    assert args(c,a,'error_log')==[['main.log','info']]


def test_server_only_parameters_are_not_projected_into_locations():
    c=norm('http { ssl_protocols TLSv1.3; client_header_timeout 8s; server { location / {} } upstream app { server 127.0.0.1; } }')
    s=scope(c,'location')
    assert 'ssl_protocols' not in s.effective and 'client_header_timeout' not in s.effective
    assert not scope(c,'upstream').effective
    c=norm('http { server { location / { ssl_protocols TLSv1.3; } } }')
    assert any(i.code=='INVALID_DIRECTIVE_CONTEXT' for i in c.diagnostics)


@pytest.mark.parametrize('defaults,selection,index',[('','first',0),('default_server','explicit',1)])
def test_listener_default_and_tls_disagreement(defaults,selection,index):
    c=norm('http { server { listen 443 ssl; server_name first.test; ssl_protocols TLSv1.2; } '
           'server { listen 0.0.0.0:443 ssl '+defaults+'; server_name second.test; ssl_protocols TLSv1.3; } }')
    g,=c.listener_groups
    servers=[s for s in c.scopes if s.kind=='server']
    assert g.default_server_scope_id==servers[index].id and g.default_selection==selection
    assert g.address=='0.0.0.0' and g.port==443
    assert g.unresolved_parameters==['ssl_protocols']
    assert all(s.effective['ssl_protocols'].state=='unresolved' for s in servers)
    assert [f.args for f in c.facts if f.directive=='ssl_protocols']==[['TLSv1.2'],['TLSv1.3']]


def test_tls_same_protocols_and_distinct_sockets():
    c=norm('http { ssl_protocols TLSv1.3; server { listen 443 ssl; } server { listen 443 ssl default_server; } '
           'server { listen 192.0.2.1:8443 ssl; ssl_protocols TLSv1.2; } }')
    assert len(c.listener_groups)==2
    assert not c.diagnostics
    assert all(s.effective['ssl_protocols'].state in {'explicit','inherited'} for s in c.scopes if s.kind=='server')


@pytest.mark.parametrize('listeners',[('443 ssl default_server','443 ssl default_server'),
                                    ('443 ssl','192.0.2.1:443 ssl'),
                                    ('host.example:443 ssl','443 ssl')])
def test_ambiguous_tls_sockets_stay_unresolved(listeners):
    a,b=listeners
    c=norm(f'http {{ ssl_protocols TLSv1.3; server {{ listen {a}; }} server {{ listen {b}; }} }}')
    assert any(g.state=='unresolved' for g in c.listener_groups)
    assert c.diagnostics


def test_plain_listener_in_shared_tls_group_is_preserved():
    c=norm('http { server { listen 443 default_server; ssl_protocols TLSv1.2; } '
           'server { listen 443 ssl; ssl_protocols TLSv1.3; } }')
    g,=c.listener_groups
    assert g.tls and len(g.server_scope_ids)==2
    assert g.unresolved_parameters==['ssl_protocols']


def test_historical_contracts_remain_readable():
    count=0
    for path in (BASE.parent/'resources/nginx/examples').rglob('*.json'):
        data=json.loads(path.read_text(encoding='utf-8'))
        if data.get('technology')!='nginx': continue
        c=ProxyContractV1.model_validate(data)
        assert c.schema_version=='1.0' and c.listener_groups==[]
        assert all(e.default_args is None for s in c.scopes for e in s.effective.values())
        count+=1
    assert count>=4
