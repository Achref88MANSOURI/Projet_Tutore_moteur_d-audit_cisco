"""Evidence required to close each CIS control on the configured target."""
from dataclasses import dataclass


@dataclass(frozen=True)
class DecisionPolicy:
    required: tuple[str, ...]

    def decide(self, static_status, verified=(), violated=()):
        states = {
            'PASS': 'verified', 'FAIL': 'violated',
            'NEEDS_REVIEW': 'indeterminate', 'NOT_APPLICABLE': 'not_applicable',
        }
        criteria = {'configuration': states[static_status]}
        for name in self.required:
            criteria[name] = ('not_applicable' if static_status == 'NOT_APPLICABLE'
                              else 'violated' if name in violated
                              else 'verified' if name in verified else 'not_verified')
        missing = any(criteria[name] != 'verified' for name in self.required)
        status = ('FAIL' if violated and static_status != 'NOT_APPLICABLE'
                  else 'NEEDS_REVIEW' if static_status == 'PASS' and missing else static_status)
        return status, criteria


POLICIES = {
    '1.1.1': DecisionPolicy(('installation_version_modules',)),
    '1.2.1': DecisionPolicy(('package_sources',)),
    '1.2.2': DecisionPolicy(('installed_package_updates',)),
    '2.1.1': DecisionPolicy(('module_necessity', 'active_module_inventory')),
    '2.2.1': DecisionPolicy(('worker_identity_privileges',)),
    '2.2.2': DecisionPolicy(('account_lock',)),
    '2.2.3': DecisionPolicy(('account_shell',)),
    '2.3.1': DecisionPolicy(('file_ownership',)),
    '2.3.2': DecisionPolicy(('file_modes',)),
    '2.3.3': DecisionPolicy(('pid_ownership_mode',)),
    '2.4.1': DecisionPolicy(('authorized_listeners',)),
    '2.4.2': DecisionPolicy(('unknown_host_behavior',)),
    '2.4.3': DecisionPolicy(()),
    '2.4.4': DecisionPolicy(()),
    '2.5.1': DecisionPolicy(('http_response',)),
    '2.5.2': DecisionPolicy(('error_response_body',)),
    '2.5.3': DecisionPolicy(('hidden_file_response',)),
    '2.5.4': DecisionPolicy(('backend_response_headers',)),
    '3.1': DecisionPolicy(()),
    '3.2': DecisionPolicy(('route_criticality', 'usable_log_destination')),
    '3.3': DecisionPolicy(('error_log_policy', 'usable_log_destination')),
    '3.4': DecisionPolicy(('trusted_proxy_chain', 'backend_header_use')),
    '4.1.1': DecisionPolicy(()),
    '4.1.2': DecisionPolicy(('certificate_chain_and_identity',)),
    '4.1.3': DecisionPolicy(('key_permissions',)),
    '4.1.4': DecisionPolicy(('effective_tls_library',)),
    '4.1.5': DecisionPolicy(()),
    '4.1.6': DecisionPolicy(('legacy_dh_dependency',)),
    '4.1.7': DecisionPolicy(('ocsp_response_and_ca',)),
    '4.1.8': DecisionPolicy((),),
    '4.1.9': DecisionPolicy(('upstream_client_certificate_enforcement',)),
    '4.1.10': DecisionPolicy(('upstream_ca_and_identity',)),
    '4.1.11': DecisionPolicy(()),
    '5.1.1': DecisionPolicy(('approved_networks',)),
    '5.1.2': DecisionPolicy(('approved_methods', 'method_response')),
    '5.2.1': DecisionPolicy(('approved_timeouts',)),
    '5.2.2': DecisionPolicy(('approved_body_size',)),
    '5.2.3': DecisionPolicy(()),
    '5.2.4': DecisionPolicy(('approved_connections',)),
    '5.2.5': DecisionPolicy(('approved_rate_burst_and_scope',)),
}
