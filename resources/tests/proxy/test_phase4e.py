"""Independent criteria from CIS 3.1.0 and tagged NGINX 1.28 sources."""
import json
from pathlib import Path

import pytest

from nginx_proxy import normalize
from nginx_proxy.audit import ProxyAuditContextV1, audit_normalized
from nginx_proxy.audit.policy import POLICIES

ROOT = '/etc/nginx/nginx.conf'


def norm(body, *, version='1.28.0', backend='ttp', complete='complete'):
    return normalize({ROOT:body}, ROOT, backend=backend, target_version=version,
                     completeness=complete)


def case(http='', server='', location='', target='proxy_pass http://app;', listen='80'):
    return ('http { '+http+' server { listen '+listen+'; '+server+
            ' location / { '+location+target+' } } }')


def verdict(config, control, context=None):
    return next(c for c in audit_normalized(config,context=context)['controls'] if c['id']==control)


@pytest.mark.parametrize('server,location,target,status',[
    ('return 301 https://$host$request_uri;','','proxy_pass http://app;','PASS'),
    ('rewrite ^ https://$host$request_uri permanent;','','proxy_pass http://app;','PASS'),
    ('','return 308 https://public.example$request_uri;','','NEEDS_REVIEW'), # no qualified proxy route
    ('','','proxy_pass http://app;','FAIL'),
    ('','return 301 https://$host$request_uri;','proxy_pass http://app;','PASS'),
    ('','include missing.conf;','proxy_pass http://app;','NEEDS_REVIEW'),
    ('if ($scheme = http) { return 301 https://$host$request_uri; }','','proxy_pass http://app;','NEEDS_REVIEW'),
])
def test_redirect_oracles(server,location,target,status):
    c = norm(case(server=server,location=location,target=target))
    assert verdict(c,'4.1.1')['status']==status


def test_external_topology_and_clear_upstream_remain_separate():
    c = norm(case())
    server = next(s.id for s in c.scopes if s.kind=='server')
    context = {'scopes':{server:{'frontend_tls':'external'}}}
    assert verdict(c,'4.1.2')['status']=='NEEDS_REVIEW'
    assert verdict(c,'4.1.2',context)['status']=='NOT_APPLICABLE'
    assert verdict(c,'4.1.1',context)['status']=='NEEDS_REVIEW'
    assert verdict(c,'4.1.9',context)['status']=='FAIL'


@pytest.mark.parametrize('server,static,final',[
    ('','FAIL','FAIL'),
    ('ssl_certificate a.pem; ssl_certificate_key a.key;','PASS','NEEDS_REVIEW'),
    ('ssl_certificate $cert; ssl_certificate_key $key;','NEEDS_REVIEW','NEEDS_REVIEW'),
    ('ssl_reject_handshake on;','NOT_APPLICABLE','NOT_APPLICABLE'),
])
def test_certificate_and_rejecting_server(server,static,final):
    result = verdict(norm(case(server=server,listen='443 ssl')),'4.1.2')
    assert (result['static_status'],result['status'])==(static,final)


def test_https_upstream_checked_even_when_frontend_is_clear():
    c = norm(case(location='proxy_ssl_protocols TLSv1.2;',target='proxy_pass https://app;'))
    assert verdict(c,'4.1.4')['status']=='FAIL'
    assert verdict(c,'4.1.5')['status']=='NEEDS_REVIEW'


def test_commands_are_qualified_in_their_effective_scope():
    c = norm(case(http='ssl_protocols TLSv1.3; ssl_conf_command MinProtocol TLSv1.2;',
                  listen='443 ssl'))
    assert verdict(c,'4.1.5')['status']=='NEEDS_REVIEW'
    c = norm(case(http='ssl_protocols TLSv1.3; proxy_ssl_conf_command MinProtocol TLSv1.2;',
                  listen='443 ssl'))
    assert verdict(c,'4.1.5')['status']=='PASS'


def test_grpc_tls_inheritance_provenance_and_verify_mutation():
    text = case(http='ssl_protocols TLSv1.3; grpc_ssl_protocols TLSv1.3; grpc_ssl_verify on; '
                     'grpc_ssl_trusted_certificate ca.pem; grpc_ssl_name upstream.test; '
                     'grpc_ssl_certificate cert.pem; grpc_ssl_certificate_key cert.key;',
                target='grpc_pass grpcs://backend;',listen='443 ssl')
    c = norm(text)
    ref = norm(text,backend='python-reference')
    assert c.model_dump(exclude={'backend'})==ref.model_dump(exclude={'backend'})
    s = next(s for s in c.scopes if s.kind=='location')
    assert s.effective['grpc_ssl_verify'].state=='inherited'
    r = verdict(c,'4.1.10')
    assert r['static_status']=='PASS' and r['status']=='NEEDS_REVIEW'
    assert any(e['directive']=='grpc_ssl_verify' and e['source']['file']==ROOT for e in r['findings'][0]['evidence'])
    assert verdict(norm(text.replace('grpc_ssl_verify on','grpc_ssl_verify off')),'4.1.10')['status']=='FAIL'
    assert verdict(c,'4.1.6')['status']=='NOT_APPLICABLE'


def test_grpc_header_lists_replace_and_bad_context_is_reported():
    text = case(http='grpc_hide_header X-Powered-By;',
                location='grpc_pass_header Server;',target='grpc_pass grpc://backend;')
    c = norm(text)
    assert verdict(c,'2.5.4')['status']=='FAIL'
    assert any(i.code=='INVALID_DIRECTIVE_CONTEXT' for i in norm('grpc_ssl_verify on; '+text).diagnostics)


@pytest.mark.parametrize('suffix,fields,status',[
    ('','none','FAIL'),
    ('','complete','PASS'),
    ('','missing','FAIL'),
    ('if=$loggable','complete','NEEDS_REVIEW'),
])
def test_effective_log_format_mutations(suffix,fields,status):
    params = '$time_iso8601 $remote_addr $remote_user $request $status $http_user_agent'
    if fields=='missing':
        params = params.replace('$remote_user ','')
    config = '' if fields=='none' else f'log_format detail "{params}"; access_log /logs/access detail {suffix};'
    c = norm(case(http=config))
    assert verdict(c,'3.1')['status']==status


def test_shared_listener_buffers_and_timeout_differ_without_losing_facts():
    c = norm('http { client_body_timeout 10s; send_timeout 10s; '
             'server { listen 80 default_server; large_client_header_buffers 2 1k; client_header_timeout 30s; '
             'location / { proxy_pass http://a; } } '
             'server { listen 80; large_client_header_buffers 4 8k; client_header_timeout 10s; '
             'location / { proxy_pass http://b; } } }')
    assert {'client_header_timeout','large_client_header_buffers'} <= set(c.listener_groups[0].unresolved_parameters)
    assert verdict(c,'5.2.3')['status']=='NEEDS_REVIEW'
    assert verdict(c,'5.2.1')['status']=='NEEDS_REVIEW'
    assert [f.args for f in c.facts if f.directive=='large_client_header_buffers']==[['2','1k'],['4','8k']]


def test_business_policy_mutation_and_exception_cannot_erase_cis_failure():
    c = norm(case(http='client_max_body_size 2m; keepalive_timeout 25s; '
                      'allow 192.0.2.0/24; deny all; '
                      'limit_req_zone $binary_remote_addr zone=api:10m rate=120r/m;',
                  location='limit_req zone=api burst=5; limit_except GET { deny all; }'))
    scope = next(s.id for s in c.scopes if s.kind=='location')
    context = {'as_of':'2026-12-01','scopes':{scope:{
        'max_body_bytes':2*1024*1024, 'allowed_networks':['192.0.2.0/24'],
        'allowed_methods':['GET','HEAD'], 'rate_limit':{'requests':2,'period':'second','max_burst':5},
    }},'exceptions':[{'control_id':'2.4.3','scope_id':scope,'justification':'Ticket interne',
                      'valid_from':'2026-11-01','valid_until':'2026-12-31'}]}
    before = c.model_dump()
    report = audit_normalized(c, context=json.dumps(context))
    assert all(check['status']=='PASS' for check in report['business_policy']['checks'])
    assert report['business_policy']['exceptions'][0]['state']=='active'
    assert verdict(c,'2.4.3',context)['status']=='FAIL'
    assert verdict(c,'5.1.1',context)['status']=='PASS'
    assert verdict(c,'5.1.2',context)['status']=='NEEDS_REVIEW'
    context['scopes'][scope]['max_body_bytes'] -= 1
    report = audit_normalized(c,context=context)
    assert next(x for x in report['business_policy']['checks'] if x['requirement']=='max_body_bytes')['status']=='FAIL'
    assert verdict(c,'5.2.2',context)['status']=='NEEDS_REVIEW'
    assert c.model_dump()==before


def test_acl_removal_and_dry_run_policy_mutation():
    text = case(http='allow 192.0.2.1; deny all; limit_conn_zone $binary_remote_addr zone=clients:10m;',
                location='limit_conn clients 10;')
    c = norm(text)
    scope = next(s.id for s in c.scopes if s.kind=='location')
    context = {'scopes':{scope:{'allowed_networks':['192.0.2.1/32'],'max_connections_per_ip':10}}}
    assert verdict(c,'5.1.1',context)['status']=='PASS'
    changed = norm(text.replace('deny all;', '').replace('limit_conn clients 10;', 'limit_conn clients 10; limit_conn_dry_run on;'))
    result = audit_normalized(changed,context=context)
    assert [item['status'] for item in result['business_policy']['checks']]==['FAIL','FAIL']
    assert verdict(changed,'5.2.4',context)['status']=='FAIL'


def test_context_schema_rejects_invalid_policy_and_unknown_scope():
    path = (Path(__file__).resolve().parents[3] / 'proxy')/'schemas/proxy_audit_context_v1.schema.json'
    assert ProxyAuditContextV1.model_json_schema()==json.loads(path.read_text(encoding='utf8'))
    with pytest.raises(ValueError):
        ProxyAuditContextV1.from_input({'scopes':{'s3':{'max_body_bytes':True}}})
    with pytest.raises(ValueError):
        audit_normalized(norm(case()),context={'scopes':{'missing':{'max_body_bytes':1024}}})


def test_approved_listeners_satisfy_normative_comparison():
    c = norm(case(listen='192.0.2.10:8080'))
    policy = {'approved_listeners':[{'address':'192.0.2.10','port':8080,'transport':'tcp'}]}
    assert verdict(c,'2.4.1')['status']=='NEEDS_REVIEW'
    assert verdict(c,'2.4.1',policy)['status']=='PASS'
    policy['approved_listeners'][0]['port'] = 80
    assert verdict(c,'2.4.1',policy)['status']=='FAIL'


def test_map_consumer_keeps_dependency_without_evaluating_it():
    c = norm(case(http='map $remote_addr $client_ip { default $remote_addr; }',
                  location='proxy_set_header X-Real-IP $client_ip; proxy_set_header X-Forwarded-For $remote_addr;'))
    result = verdict(c,'3.4')
    assert result['status']=='NEEDS_REVIEW'
    mapped = next(s for s in c.scopes if s.kind=='map')
    assert result['findings'][0]['related_maps']==[{'scope_id':mapped.id,'source':mapped.source.model_dump()}]


def test_client_delays_require_explicit_declarations():
    c = norm(case(http='client_header_timeout 10s; send_timeout 10s;'))
    assert verdict(c,'5.2.1')['static_status']=='FAIL'


def test_rules_have_explicit_evidence_policy():
    report = audit_normalized(norm(case()))
    assert len(POLICIES)==40
    assert {c['id'] for c in report['controls']}==set(POLICIES)
    assert all('configuration' in c['criteria'] for c in report['controls'])
