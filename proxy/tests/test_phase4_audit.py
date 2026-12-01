"""Independent fixtures and mutations, grounded in CIS 3.1.0 and NGINX 1.28."""
from copy import deepcopy
import pytest
from nginx_proxy import normalize
from nginx_proxy.audit import audit_normalized
from nginx_proxy.audit.dependencies import DEPENDENCIES
from nginx_proxy.audit.engine import CATALOG

ROOT='/etc/nginx/nginx.conf'


def norm(text, **kwargs):
    return normalize({ROOT:text},ROOT,backend='ttp',target_version='1.28.0',
                     completeness='complete',**kwargs)


def control(value, id):
    return next(c for c in audit_normalized(value)['controls'] if c['id']==id)


def route(core='',local='',target='proxy_pass http://app;',listen='listen 80;'):
    return 'http { '+core+' server { '+listen+' location / { '+local+target+' } } }'


@pytest.mark.parametrize('core,local,expected',[
    ('keepalive_timeout 8s;','','PASS'),
    ('keepalive_timeout 30s;','','FAIL'),
    ('keepalive_timeout 8s;','include missing.inc;','NEEDS_REVIEW'),
    ('keepalive_timeout 8s; mystery_module value;','','NEEDS_REVIEW'),
    ('keepalive_timeout 8s; proxy_cache_unknown value;','','PASS'),
    ('keepalive_timeout 8s;','keepalive_timeout 30s;','FAIL'),
    ('','','FAIL'), # qualified absence uses actual NGINX 75s default
])
def test_core_oracle_matrix(core,local,expected):
    assert control(norm(route(core,local)),'2.4.3')['status']==expected


def test_all_40_controls_have_dependencies():
    assert set(DEPENDENCIES)=={c['id'] for c in CATALOG}
    assert len(DEPENDENCIES)==40


def test_grpc_core_acl_limits_are_not_globally_blocked():
    c=norm(route('keepalive_timeout 8s; send_timeout 9s; allow 192.0.2.0/24; deny all; '
                 'limit_req_zone $binary_remote_addr zone=login:1m rate=2r/s; limit_req zone=login;',
                 target='grpc_pass grpc://127.0.0.1:50051;'))
    assert control(c,'2.4.3')['status']=='PASS'
    assert control(c,'2.4.4')['status']=='PASS'
    assert control(c,'5.1.1')['static_status']=='PASS'
    assert control(c,'5.2.5')['static_status']=='PASS'
    assert control(c,'5.1.1')['status']=='NEEDS_REVIEW' # policy evidence remains absent
    for id in ('2.5.4','3.4','4.1.9','4.1.10'):
        assert control(c,id)['static_status']=='NEEDS_REVIEW'
    assert control(c,'4.1.4')['status']=='NOT_APPLICABLE'


def test_mixed_modules_cannot_hide_unqualified_route():
    c=norm('http { proxy_hide_header X-Powered-By; server { listen 80; '
           'location /http { proxy_pass http://app; } location /grpc { grpc_pass grpc://app; } } }')
    assert control(c,'2.5.4')['static_status']=='NEEDS_REVIEW'
    assert len(control(c,'2.5.4')['findings'])==2


def test_unknown_without_effect_does_not_change_findings():
    a=control(norm(route('keepalive_timeout 8s;')),'2.4.3')
    b=control(norm(route('keepalive_timeout 8s; proxy_cache_future value;')),'2.4.3')
    assert a==b


def test_missing_include_suspends_only_affected_scope_findings():
    c=norm('http { keepalive_timeout 8s; server { listen 80; location /a { include missing.inc; proxy_pass http://a; } '
           'location /b { proxy_pass http://b; } } }')
    r=control(c,'2.4.3')
    by_args={tuple(s.args):s.id for s in c.scopes if s.kind=='location'}
    findings={f['scope_id']:f['status'] for f in r['findings']}
    assert findings[by_args[('/a',)]]=='NEEDS_REVIEW'
    assert findings[by_args[('/b',)]]=='PASS'
    assert r['status']=='NEEDS_REVIEW'


def test_legacy_unscoped_diagnostic_is_global():
    c=norm(route('keepalive_timeout 8s;')).model_dump()
    c['diagnostics']=[{'code':'UNRESOLVED_INCLUDE','file':ROOT,'line':1}]
    assert control(c,'2.4.3')['status']=='NEEDS_REVIEW'


@pytest.mark.parametrize('listen,expected',[('listen 80;','NOT_APPLICABLE'),('','NEEDS_REVIEW')])
def test_tls_not_applicable_requires_listener_evidence(listen,expected):
    c=norm(route(listen=listen))
    assert control(c,'4.1.5')['status']==expected


def tls(front='TLSv1.3',up='TLSv1.3',preference='',local=''):
    return route('keepalive_timeout 8s; ssl_protocols '+front+'; '+preference,
                 'proxy_ssl_protocols '+up+'; '+local,
                 'proxy_pass https://app;', 'listen 443 ssl;')


@pytest.mark.parametrize('front,up,protocol_status,cipher_status',[
    ('TLSv1.3','TLSv1.3','PASS','PASS'),
    ('TLSv1.2 TLSv1.3','TLSv1.3','FAIL','FAIL'),
    ('TLSv1.3','TLSv1.2','FAIL','PASS'),
])
def test_exact_cis_tls_scopes(front,up,protocol_status,cipher_status):
    c=norm(tls(front,up))
    assert control(c,'4.1.4')['static_status']==protocol_status
    assert control(c,'4.1.5')['static_status']==cipher_status
    if protocol_status=='PASS':
        assert control(c,'4.1.4')['status']=='NEEDS_REVIEW'
        assert control(c,'4.1.6')['status']=='NOT_APPLICABLE'


@pytest.mark.parametrize('preference,expected',[('off','PASS'),('on','FAIL'),('invalid','NEEDS_REVIEW')])
def test_cipher_preference_mutation(preference,expected):
    c=norm(tls(preference='ssl_prefer_server_ciphers '+preference+';'))
    assert control(c,'4.1.5')['static_status']==expected


def test_legacy_cipher_string_does_not_select_tls13_suites():
    c=norm(tls(preference='ssl_ciphers NULL;'))
    assert control(c,'4.1.5')['static_status']=='PASS'
    assert control(c,'4.1.5')['status']=='NEEDS_REVIEW' # no negotiated suite proof
    c=norm(tls(preference='ssl_conf_command Ciphersuites SOMETHING;'))
    assert control(c,'4.1.5')['static_status']=='NEEDS_REVIEW'


def test_grpcs_protocols_are_not_inferred_from_proxy_ssl_protocols():
    c=norm(route('keepalive_timeout 8s; ssl_protocols TLSv1.3; proxy_ssl_protocols TLSv1.3;',
                 target='grpc_pass grpcs://app;',listen='listen 443 ssl;'))
    assert control(c,'2.4.3')['status']=='PASS'
    assert control(c,'4.1.4')['static_status']=='NEEDS_REVIEW'
    assert control(c,'4.1.6')['status']=='NEEDS_REVIEW'


def test_ambiguous_vhost_tls_does_not_block_core():
    c=norm('http { keepalive_timeout 8s; server { listen 443 ssl default_server; ssl_protocols TLSv1.2; '
           'location / { proxy_pass http://a; } } server { listen 443 ssl; ssl_protocols TLSv1.3; '
           'location / { proxy_pass http://b; } } }')
    assert control(c,'2.4.3')['status']=='PASS'
    for id in ('4.1.4','4.1.5','4.1.6'):
        assert control(c,id)['status']=='NEEDS_REVIEW'


def test_session_disagreement_does_not_taint_protocols():
    c=norm('http { ssl_protocols TLSv1.3; server { listen 443 ssl; ssl_session_tickets off; '
           'location / { proxy_pass http://a; } } server { listen 443 ssl; ssl_session_tickets on; '
           'location / { proxy_pass http://b; } } }')
    assert control(c,'4.1.4')['static_status']=='PASS'
    assert control(c,'4.1.11')['static_status']=='NEEDS_REVIEW'


def test_legacy_shared_plain_tls_socket_is_not_assumed_safe():
    c=norm('http { server { listen 443 default_server; ssl_protocols TLSv1.2; } '
           'server { listen 443 ssl; ssl_protocols TLSv1.3; location / { proxy_pass http://app; } } }').model_dump()
    c.pop('listener_groups')
    # Reproduce the old contract's absence of TLS selection metadata.
    c['diagnostics']=[]
    for s in c['scopes']:
        if s['kind']=='server': s['effective']['ssl_protocols']['state']='explicit'
    assert control(c,'4.1.4')['status']=='NEEDS_REVIEW'


@pytest.mark.parametrize('name,expected',[('app.example','PASS'),('$host','NEEDS_REVIEW'),('', 'FAIL')])
def test_upstream_identity_is_not_proven_by_dynamic_name(name,expected):
    local='proxy_ssl_verify on; proxy_ssl_trusted_certificate /virtual/ca.pem; '
    if name: local+='proxy_ssl_name '+name+';'
    c=norm(tls(local=local))
    assert control(c,'4.1.10')['static_status']==expected
    if expected=='PASS': assert control(c,'4.1.10')['status']=='NEEDS_REVIEW'


def test_satisfy_any_cannot_prove_ip_default_deny():
    c=norm(route('allow 192.0.2.1; deny all; satisfy any; auth_basic Restricted;'))
    assert control(c,'5.1.1')['static_status']=='NEEDS_REVIEW'


def test_dynamic_client_certificate_is_not_a_proven_failure():
    c=norm(tls(local='proxy_ssl_certificate $cert; proxy_ssl_certificate_key $key;'))
    assert control(c,'4.1.9')['static_status']=='NEEDS_REVIEW'


def test_dynamic_ip_header_is_not_assumed_wrong_or_right():
    c=norm(route(local='proxy_set_header X-Real-IP $mapped_ip; proxy_set_header X-Forwarded-For $remote_addr;'))
    assert control(c,'3.4')['static_status']=='NEEDS_REVIEW'


def test_local_logging_exception_requires_business_context():
    c=norm(route('access_log /virtual/access.log;',local='access_log off;'))
    assert control(c,'3.2')['static_status']=='NEEDS_REVIEW'
    c=norm(route('access_log off;'))
    assert control(c,'3.2')['static_status']=='FAIL'


@pytest.mark.parametrize('format',[
    '$remote_addr $remote_user $time_local $request $status $http_user_agent',
    '$remote_addr $remote_user $time_iso8601 $request_method $request_uri $status $http_user_agent',
])
def test_log_fields_follow_exact_reviewed_cis_procedure(format):
    c=norm(route('log_format detail "'+format+'"; access_log /virtual/access.log detail;'))
    assert control(c,'3.1')['static_status']=='NEEDS_REVIEW'


def test_duplicate_zone_cannot_prove_a_limit():
    c=norm(route('limit_req_zone $binary_remote_addr zone=login:1m rate=2r/s; '
                 'limit_req_zone $binary_remote_addr zone=login:1m rate=5r/s;',local='limit_req zone=login;'))
    assert control(c,'5.2.5')['static_status']=='NEEDS_REVIEW'


@pytest.mark.parametrize('mutation',['default','default_metadata','diagnostic_scope','group_fact','group_tls','include'])
def test_normalized_integrity_remains_enforced(mutation):
    c=deepcopy(norm(tls()).model_dump())
    if mutation=='default': c['listener_groups'][0]['default_server_scope_id']='s0'
    elif mutation=='default_metadata':
        s=next(s for s in c['scopes'] if s['kind']=='server')
        s['effective']['send_timeout']['default_args']=['1s']
    elif mutation=='diagnostic_scope': c['diagnostics']=[{'code':'UNSUPPORTED_VALUE','file':ROOT,'line':1,'scope_id':'absent'}]
    elif mutation=='group_fact': c['listener_groups'][0]['listen_fact_ids']=['absent']
    elif mutation=='group_tls': c['listener_groups'][0]['tls']=False
    else: c['includes']=[{'file':ROOT,'line':1,'pattern':'/missing','matches':[]}]
    with pytest.raises(ValueError): audit_normalized(c)
