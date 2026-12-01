"""Explicit supported directive families; unknowns remain visible."""
DOMAINS = {
 'system': 'user pid worker_processes worker_connections load_module daemon master_process worker_rlimit_nofile',
 'network': 'listen server_name resolver resolver_timeout http2 http3 ssl_reject_handshake',
 'routing': 'return rewrite root alias index try_files error_page internal autoindex proxy_intercept_errors',
 'upstream': 'server zone least_conn ip_hash hash random keepalive keepalive_requests keepalive_time',
 'proxy': 'proxy_pass fastcgi_pass grpc_pass uwsgi_pass scgi_pass proxy_http_version proxy_set_header proxy_hide_header proxy_pass_header fastcgi_hide_header fastcgi_pass_header proxy_buffering proxy_request_buffering proxy_connect_timeout proxy_read_timeout proxy_send_timeout proxy_redirect proxy_next_upstream proxy_next_upstream_tries proxy_cache proxy_cache_path proxy_cache_key real_ip_header set_real_ip_from real_ip_recursive',
 'tls': 'ssl_protocols ssl_ciphers ssl_prefer_server_ciphers ssl_certificate ssl_certificate_key ssl_trusted_certificate ssl_stapling ssl_stapling_verify ssl_session_cache ssl_session_timeout ssl_session_tickets ssl_dhparam ssl_verify_client ssl_client_certificate proxy_ssl_protocols proxy_ssl_ciphers proxy_ssl_verify proxy_ssl_verify_depth proxy_ssl_trusted_certificate proxy_ssl_certificate proxy_ssl_certificate_key proxy_ssl_name proxy_ssl_server_name proxy_ssl_session_reuse',
 'logging': 'access_log error_log log_format log_not_found',
 'access': 'allow deny auth_basic auth_basic_user_file auth_request satisfy',
 'limits': 'keepalive_timeout send_timeout client_header_timeout client_body_timeout client_max_body_size client_header_buffer_size large_client_header_buffers limit_req_zone limit_req limit_req_status limit_req_dry_run limit_conn_zone limit_conn limit_conn_status limit_conn_dry_run',
 'headers': 'server_tokens add_header more_set_headers more_clear_headers add_header_inherit',
}
GRPC_HEADERS = ('grpc_set_header', 'grpc_hide_header', 'grpc_pass_header')
GRPC_TLS = tuple('grpc_ssl_' + suffix for suffix in (
    'protocols', 'ciphers', 'conf_command', 'verify', 'verify_depth',
    'trusted_certificate', 'certificate', 'certificate_key', 'name', 'server_name',
))
SSL_COMMANDS = ('ssl_conf_command', 'proxy_ssl_conf_command', 'grpc_ssl_conf_command')
DOMAINS['proxy'] += ' ' + ' '.join(GRPC_HEADERS)
DOMAINS['tls'] += ' ' + ' '.join((*GRPC_TLS, *SSL_COMMANDS[:2]))
DIRECTIVES = {d:domain for domain,names in DOMAINS.items() for d in names.split()}
# Observed in all 81 cache fixtures. NGINX 1.28.0 proxy module, h/s/l.
DOMAINS['proxy'] += ' proxy_cache_valid'
DIRECTIVES['proxy_cache_valid'] = 'proxy'
CONTEXTS = {'proxy_cache_valid': {'http', 'server', 'location'}}
# Only these inheritance rules are explicitly implemented, for standard HTTP contexts.
SCALARS = set('server_tokens keepalive_timeout send_timeout client_header_timeout client_body_timeout client_max_body_size client_header_buffer_size large_client_header_buffers ssl_protocols ssl_ciphers ssl_prefer_server_ciphers ssl_stapling ssl_stapling_verify ssl_session_cache ssl_session_timeout ssl_session_tickets ssl_verify_client proxy_ssl_verify proxy_ssl_verify_depth proxy_ssl_protocols proxy_ssl_ciphers proxy_ssl_server_name proxy_ssl_name proxy_ssl_trusted_certificate proxy_ssl_certificate proxy_ssl_certificate_key proxy_ssl_session_reuse proxy_http_version proxy_connect_timeout proxy_read_timeout proxy_send_timeout proxy_buffering proxy_request_buffering auth_basic auth_basic_user_file satisfy real_ip_header real_ip_recursive'.split())
REPLACE_LISTS = set('add_header proxy_set_header proxy_hide_header proxy_pass_header access_log error_log limit_req limit_conn ssl_certificate ssl_certificate_key set_real_ip_from'.split())
REPLACE_LISTS.update((*GRPC_HEADERS, *SSL_COMMANDS))
SCALARS.update(set(GRPC_TLS) - set(SSL_COMMANDS))
SCALARS.update(('ssl_reject_handshake', 'ssl_dhparam'))
# Access allow/deny must be inherited as one ordered family, not separately.
INHERIT_GROUPS = {n:(n,) for n in sorted(SCALARS|REPLACE_LISTS)}
INHERIT_GROUPS['access_rules']=('allow','deny')
COUPLED_LISTS = {
    name: pair
    for module in ('proxy', 'grpc')
    for pair in [(module + '_hide_header', module + '_pass_header')]
    for name in pair
}

# Rules used by the existing CIS checks, verified against release-1.28.0.
SCALARS.update({'resolver','ssl_trusted_certificate','limit_req_dry_run','limit_conn_dry_run'})
INHERIT_GROUPS.update({n:(n,) for n in SCALARS})
CONTEXTS.update({n:{'http','server','location'} for names in INHERIT_GROUPS.values() for n in names})
for n in ('client_header_timeout','client_header_buffer_size','large_client_header_buffers'):
    CONTEXTS[n]={'http','server'}
for n in DIRECTIVES:
    if n.startswith('ssl_'):
        CONTEXTS[n]={'http','server'}
CONTEXTS['error_log']={'main','http','server','location'}
CONTEXTS['allow']=CONTEXTS['deny']={'http','server','location','limit_except'}
CONTEXTS['auth_basic']=CONTEXTS['auth_basic_user_file']={'http','server','location','limit_except'}
CONTEXTS.update({'listen':{'server'},'server_name':{'server'},
                 'http2':{'http','server'},'http3':{'http','server'},
                 'proxy_cache_path':{'http'},
                 'proxy_pass':{'location','if','limit_except'},'grpc_pass':{'location','if'}})

# Default metadata never creates an observed Fact. Unknown means no captured
# declaration; metadata is supplied only for a complete, unambiguous chain.
CORE_DOC='https://nginx.org/en/docs/http/ngx_http_core_module.html#'
SSL_DOC='https://nginx.org/en/docs/http/ngx_http_ssl_module.html#'
DEFAULTS={
    'keepalive_timeout':(['75s'],CORE_DOC+'keepalive_timeout'),
    'send_timeout':(['60s'],CORE_DOC+'send_timeout'),
    'client_header_timeout':(['60s'],CORE_DOC+'client_header_timeout'),
    'client_body_timeout':(['60s'],CORE_DOC+'client_body_timeout'),
    'client_max_body_size':(['1m'],CORE_DOC+'client_max_body_size'),
    'large_client_header_buffers':(['4','8k'],CORE_DOC+'large_client_header_buffers'),
    'ssl_protocols':(['TLSv1.2','TLSv1.3'],SSL_DOC+'ssl_protocols'),
    'ssl_session_tickets':(['on'],SSL_DOC+'ssl_session_tickets'),
    'ssl_prefer_server_ciphers':(['off'],SSL_DOC+'ssl_prefer_server_ciphers'),
}


def affected_groups(name):
    """Bound uncertainty by a documented module namespace, never by arguments.

    None means an unqualified extension can affect every parameter. Unknown
    cache knobs remain unknown but cannot redefine core HTTP timeout slots.
    """
    if name.startswith('proxy_cache_') or name=='proxy_cache':
        return {'proxy_cache','proxy_cache_valid','proxy_cache_key','proxy_cache_path'}
    if name.startswith('proxy_ssl_'):
        return {n for n in DIRECTIVES if n.startswith('proxy_ssl_')}
    if name.startswith('grpc_'):
        return {'grpc_pass'} | {n for n in DIRECTIVES if n.startswith('grpc_')}
    if name.startswith('ssl_'):
        return {n for n in DIRECTIVES if n.startswith('ssl_')} | {'tls_handshake'}
    if name in {'more_set_headers','more_clear_headers','add_header_inherit'}:
        return {'add_header','server_tokens','proxy_hide_header','proxy_pass_header'}
    return None
