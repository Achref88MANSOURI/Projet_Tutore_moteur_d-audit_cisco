"""Regression cases for CIS 3.1 and 4.1.1 (CIS 3.1.0, pp. 73, 88)."""
import pytest
from nginx_proxy import normalize
from nginx_proxy.audit import audit_normalized

ROOT = '/etc/nginx/nginx.conf'


def audit(text, control):
    config = normalize({ROOT:text}, ROOT, backend='ttp',
                       target_version='1.28.0', completeness='complete')
    return next(row for row in audit_normalized(config)['controls'] if row['id']==control)


def test_disabled_log_has_no_active_detailed_format():
    row = audit('http { access_log off; server { listen 80; location / { proxy_pass http://a; } } }','3.1')
    assert row['static_status']=='FAIL'
    assert any(e['directive']=='access_log' for f in row['findings'] for e in f['evidence'])


@pytest.mark.parametrize('configuration', [
    'http { access_log off; server { listen 80; location / { proxy_pass http://a; } } }',
    'http { server { listen 80; access_log off; location / { proxy_pass http://a; } } }',
    'http { server { listen 80; location / { access_log off; proxy_pass http://a; } } }',
    'http { server { listen 80; location / { access_log /dev/null; proxy_pass http://a; } } }',
])
def test_disabled_route_logs(configuration):
    row = audit(configuration,'3.1')
    assert row['static_status']=='FAIL'


def test_local_complete_log_overrides_disabled_parent():
    fields = '$time_iso8601 $remote_addr $remote_user $request $status $http_user_agent'
    row = audit('http { log_format detail "'+fields+'"; access_log off; server { listen 80; '
                'location / { access_log /var/log/access detail buffer=16k flush=1m; '
                'proxy_pass http://a; } } }','3.1')
    route = next(f for f in row['findings'] if any(e['directive']=='log_format' for e in f['evidence']))
    assert route['status']=='PASS'
    assert {e['directive'] for e in route['evidence']}=={'access_log','log_format'}


def test_conditional_or_missing_include_keeps_uncertainty():
    fields = '$time_iso8601 $remote_addr $remote_user $request $status $http_user_agent'
    for action in ('access_log /var/log/access detail if=$condition;', 'include missing.conf;'):
        row = audit('http { log_format detail "'+fields+'"; server { listen 80; location / { '
                    +action+' proxy_pass http://a; } } }','3.1')
        assert row['findings'][-1]['status']=='NEEDS_REVIEW'


def test_location_redirect_with_conditional_action_requires_review():
    row = audit('http { server { listen 80; location / { if ($host = example) { return 200; } '
                'return 301 https://$host$request_uri; proxy_pass http://a; } } }','4.1.1')
    assert row['status']=='NEEDS_REVIEW'


def test_location_redirect_with_missing_include_requires_review():
    row = audit('http { server { listen 80; '
                'location / { include missing.conf; return 301 https://$host$request_uri; '
                'proxy_pass http://a; } } }','4.1.1')
    assert row['status']=='NEEDS_REVIEW'


def test_hsts_location_inherits_shared_listener_uncertainty():
    text = ('http { add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always; '
            'server { listen 443 ssl; location / { proxy_pass http://a; } } '
            'server { listen 443 ssl; ssl_reject_handshake on; location / { proxy_pass http://b; } } }')
    row = audit(text, '4.1.8')
    assert row['status']=='NEEDS_REVIEW'


def test_cis_acl_approved_network_mismatch_is_a_violation():
    config = normalize({ROOT:'http { allow 192.0.2.0/24; deny all; server { listen 80; '
                        'location / { proxy_pass http://a; } } }'},ROOT,backend='ttp',
                       target_version='1.28.0',completeness='complete')
    scope = next(s.id for s in config.scopes if s.kind=='location')
    report = audit_normalized(config,context={'scopes':{scope:{'allowed_networks':['198.51.100.0/24']}}})
    row = next(r for r in report['controls'] if r['id']=='5.1.1')
    assert row['static_status']=='PASS'
    assert row['status']=='FAIL'
    assert row['criteria']['approved_networks']=='violated'
