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
DIRECTIVES = {d:domain for domain,names in DOMAINS.items() for d in names.split()}
# Only these inheritance rules are explicitly implemented, for standard HTTP contexts.
SCALARS = set('server_tokens keepalive_timeout send_timeout client_header_timeout client_body_timeout client_max_body_size client_header_buffer_size large_client_header_buffers ssl_protocols ssl_ciphers ssl_prefer_server_ciphers ssl_stapling ssl_stapling_verify ssl_session_cache ssl_session_timeout ssl_session_tickets ssl_verify_client proxy_ssl_verify proxy_ssl_verify_depth proxy_ssl_protocols proxy_ssl_ciphers proxy_ssl_server_name proxy_ssl_name proxy_ssl_trusted_certificate proxy_ssl_certificate proxy_ssl_certificate_key proxy_ssl_session_reuse proxy_http_version proxy_connect_timeout proxy_read_timeout proxy_send_timeout proxy_buffering proxy_request_buffering auth_basic auth_basic_user_file satisfy real_ip_header real_ip_recursive'.split())
REPLACE_LISTS = set('add_header proxy_set_header proxy_hide_header proxy_pass_header access_log error_log limit_req limit_conn ssl_certificate ssl_certificate_key set_real_ip_from'.split())
# Access allow/deny must be inherited as one ordered family, not separately.
INHERIT_GROUPS = {n:(n,) for n in sorted(SCALARS|REPLACE_LISTS)}
INHERIT_GROUPS['access_rules']=('allow','deny')
