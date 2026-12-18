"""Hand-authored expectations independent of backend parity and corpus generator."""
import base64
import json
from pathlib import Path
import pytest
from nginx_proxy import normalize, ConfigError
from nginx_proxy.extraction import capture
from nginx_proxy.syntax import Node

ROOT='/etc/nginx/nginx.conf'
BASE=(Path(__file__).resolve().parents[3] / 'proxy')


def norm(text, backend='ttp', **kwargs):
    return normalize({ROOT:text},ROOT,backend=backend,completeness='complete',**kwargs)


def test_http_digits_are_distinct():
    c=norm('http { server { listen 443 ssl; http2 on; http3 off; } }')
    assert [(f.directive,f.boolean) for f in c.facts if f.directive.startswith('http')]==[('http2',True),('http3',False)]


def test_independent_corpus_oracles():
    # The expected target and cache tuple are manually read from the fixtures,
    # not computed by the Python backend or by the corpus generator.
    for path in (BASE.parent/'resources/nginx/corpus/validation-810/configs').glob('grpc-*.conf'):
        c=norm(path.read_text(encoding='utf-8'))
        f,=[f for f in c.facts if f.directive=='grpc_pass']
        assert f.args==['grpc://127.0.0.1:50051']
        assert (f.target.scheme,f.target.destination,f.target.dynamic)==('grpc','127.0.0.1:50051',False)
        assert next(f for f in c.facts if f.directive=='http2').boolean is True
        assert not any(f.directive=='http3' for f in c.facts)
    for path in (BASE.parent/'resources/nginx/corpus/validation-810/configs').glob('cache-*.conf'):
        c=norm(path.read_text(encoding='utf-8'))
        f,=[f for f in c.facts if f.directive=='proxy_cache_valid']
        assert f.args==['200','10m'] and f.state=='observed'


@pytest.mark.parametrize('backend',['ttp','python-reference'])
def test_data_blocks_preserve_order_scope_includes_and_provenance(backend):
    c=normalize({ROOT:'http { map $http_upgrade $connection { include entries.inc; "" close; }\n'
                     'geo $local { default 0; 192.0.2.0/24 1; }\n'
                     'types { text/html html htm; application/json json; } }',
                 '/etc/nginx/entries.inc':'default upgrade; default close;'},
                ROOT,backend=backend,completeness='complete')
    assert not c.unknown and not c.diagnostics
    entries=[f for f in c.facts if f.domain=='data']
    assert [f.args for f in entries]==[['default','upgrade'],['default','close'],['','close'],
                                     ['default','0'],['192.0.2.0/24','1'],
                                     ['text/html','html','htm'],['application/json','json']]
    assert entries[0].source.file=='/etc/nginx/entries.inc'
    assert entries[0].source.line==1
    assert next(s for s in c.scopes if s.kind=='map').args==['$http_upgrade','$connection']
    assert entries[0].scope_id==entries[2].scope_id!=entries[3].scope_id


def test_data_named_like_directive_is_never_a_directive():
    c=norm('http { map $x $y { ssl_protocols TLSv1.3; } }')
    assert len(c.facts)==1 and c.facts[0].domain=='data'
    assert c.facts[0].directive=='data_entry'


def test_data_secret_minimization():
    c=norm('http { map SECRET_TEST $x { default SECRET_TEST; SECRET_TEST close; } }')
    assert 'SECRET_TEST' not in c.model_dump_json()
    assert all(f.state=='redacted' for f in c.facts)


@pytest.mark.parametrize('text',['map $a $b { default 0; }',
                                'http { server { location / { geo $x { default 0; } } } }',
                                'types { text/html html; }'])
def test_data_block_invalid_context(text):
    c=norm(text)
    assert any(i.code=='INVALID_BLOCK_CONTEXT' for i in c.diagnostics)
    assert not c.unknown


@pytest.mark.parametrize('args',['200 302 10m','any 1h','5m','404 0'])
def test_cache_valid_positive(args):
    c=norm('http { proxy_cache_valid '+args+'; }')
    assert c.facts[0].state=='observed' and not c.unknown and not c.diagnostics


@pytest.mark.parametrize('text',['http { proxy_cache_valid; }','http { proxy_cache_valid 99 2m; }',
                                'http { proxy_cache_valid 200 nonsense; }','proxy_cache_valid 200 1m;',
                                'events { proxy_cache_valid 200 1m; }'])
def test_cache_valid_negative(text):
    c=norm(text)
    assert c.facts[0].state=='unsupported_value' and c.diagnostics


def test_ttp_error_does_not_disclose_payload(monkeypatch):
    import ttp
    payload=base64.urlsafe_b64encode(json.dumps(['SECRET_TEST']).encode()).decode()
    class Broken:
        def __init__(self,**kw): pass
        def parse(self,**kw): pass
        def result(self,**kw):
            return [{'http2':[{'row_id':'1','payload':payload}]*2}]
    monkeypatch.setattr(ttp,'ttp',Broken)
    with pytest.raises(ConfigError) as caught:
        capture([(1,Node('http2',['SECRET_TEST'],ROOT,1))],'ttp')
    assert str(caught.value)=='TTP duplicate capture: domain=network, row=1'
    assert 'SECRET_TEST' not in str(caught.value)
