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
    '2.5.4': ('proxy_pass','proxy_hide_header','proxy_pass_header','add_header'),
    '3.1': ('access_log','log_format'), '3.2': ('access_log',),
    '3.3': ('error_log',), '3.4': ('proxy_pass','proxy_set_header','real_ip_header','set_real_ip_from','real_ip_recursive'),
    '4.1.1': ('listen','return','rewrite','proxy_pass','grpc_pass','try_files','error_page','internal'),
    '4.1.2': ('listen','ssl_reject_handshake','ssl_certificate','ssl_certificate_key'),
    '4.1.3': (),
    '4.1.4': ('listen','ssl_protocols','ssl_conf_command','proxy_pass','proxy_ssl_protocols','proxy_ssl_conf_command'),
    '4.1.5': ('listen','ssl_protocols','ssl_prefer_server_ciphers','ssl_ciphers','ssl_conf_command'),
    '4.1.6': ('listen','ssl_protocols','ssl_conf_command','proxy_pass','proxy_ssl_protocols','proxy_ssl_conf_command','ssl_dhparam'),
    '4.1.7': ('listen','ssl_reject_handshake','ssl_stapling','ssl_stapling_verify','ssl_trusted_certificate','resolver'),
    '4.1.8': ('listen','ssl_reject_handshake','add_header'),
    '4.1.9': ('proxy_pass','proxy_ssl_certificate','proxy_ssl_certificate_key'),
    '4.1.10': ('proxy_pass','proxy_ssl_verify','proxy_ssl_trusted_certificate','proxy_ssl_name','proxy_ssl_conf_command','proxy_ssl_server_name','proxy_ssl_verify_depth'),
    '4.1.11': ('listen','ssl_reject_handshake','ssl_session_tickets','ssl_conf_command'),
    '5.1.1': ('proxy_pass','grpc_pass','allow','deny','satisfy'),
    '5.1.2': ('proxy_pass','grpc_pass','allow','deny'),
    '5.2.1': ('client_header_timeout','client_body_timeout','send_timeout'),
    '5.2.2': ('client_max_body_size',),
    '5.2.3': ('large_client_header_buffers',),
    '5.2.4': ('limit_conn','limit_conn_zone','limit_conn_dry_run'),
    '5.2.5': ('limit_req','limit_req_zone','limit_req_dry_run'),
}

MODULE_RULES = {'2.5.4', '3.4', '4.1.9', '4.1.10'}
for control in MODULE_RULES | {'4.1.4','4.1.6'}:
    DEPENDENCIES[control] += tuple(
        name.replace('proxy_', 'grpc_', 1)
        for name in DEPENDENCIES[control] if name.startswith('proxy_')
    )
# Kept for the historical campaign reporting script.
HTTP_PROXY_ONLY = MODULE_RULES
