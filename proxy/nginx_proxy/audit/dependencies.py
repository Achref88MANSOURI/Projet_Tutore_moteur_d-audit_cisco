"""Actual normalized dependencies of the 40 existing static checks.

This is an implementation map, not a substitute for licensed CIS rule text.
Empty dependencies identify checks requiring external evidence only.
"""
DEPENDENCIES = {
    '1.1.1': (), '1.2.1': (), '1.2.2': (),
    '2.1.1': ('load_module',), '2.2.1': ('user',),
    '2.2.2': (), '2.2.3': (), '2.3.1': (), '2.3.2': (), '2.3.3': (),
    '2.4.1': ('listen',),
    '2.4.2': ('listen','server_name','return','ssl_reject_handshake'),
    '2.4.3': ('keepalive_timeout',), '2.4.4': ('send_timeout',),
    '2.5.1': ('server_tokens',), '2.5.2': ('error_page',),
    '2.5.3': ('deny','allow','return'),
    '2.5.4': ('proxy_pass','proxy_hide_header','proxy_pass_header'),
    '3.1': ('access_log','log_format'), '3.2': ('access_log',),
    '3.3': ('error_log',), '3.4': ('proxy_pass','proxy_set_header'),
    '4.1.1': ('listen','return'),
    '4.1.2': ('listen','ssl_certificate','ssl_certificate_key'),
    '4.1.3': (),
    '4.1.4': ('listen','ssl_protocols','proxy_pass','proxy_ssl_protocols'),
    '4.1.5': ('listen','ssl_protocols','ssl_prefer_server_ciphers','ssl_ciphers','ssl_conf_command'),
    '4.1.6': ('listen','ssl_protocols','proxy_pass','proxy_ssl_protocols','ssl_dhparam'),
    '4.1.7': ('listen','ssl_reject_handshake','ssl_stapling','ssl_stapling_verify','ssl_trusted_certificate','resolver'),
    '4.1.8': ('listen','ssl_reject_handshake','add_header'),
    '4.1.9': ('proxy_pass','proxy_ssl_certificate','proxy_ssl_certificate_key'),
    '4.1.10': ('proxy_pass','proxy_ssl_verify','proxy_ssl_trusted_certificate','proxy_ssl_name'),
    '4.1.11': ('listen','ssl_session_tickets'),
    '5.1.1': ('proxy_pass','grpc_pass','allow','deny','satisfy'),
    '5.1.2': ('proxy_pass','grpc_pass','allow','deny'),
    '5.2.1': ('client_header_timeout','client_body_timeout','send_timeout'),
    '5.2.2': ('client_max_body_size',),
    '5.2.3': ('large_client_header_buffers',),
    '5.2.4': ('limit_conn','limit_conn_zone','limit_conn_dry_run'),
    '5.2.5': ('limit_req','limit_req_zone','limit_req_dry_run'),
}

# These checks use ngx_http_proxy_module semantics, not grpc_* semantics.
HTTP_PROXY_ONLY = {'2.5.4', '3.4', '4.1.9', '4.1.10'}
