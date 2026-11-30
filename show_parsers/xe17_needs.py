"""Build XE needs from the gaps identified by the XE resolver."""
from collections import defaultdict

from audit.local_scope import _matrix
from schemas.operational_evidence_v1 import CommandTarget, EvidenceNeed, MAX_CAPTURES


# Only fields that currently participate in a decision or a manual witness.
DECISION_FIELDS = {
    'show version': ('os_family', 'version', 'hostname'),
    'show ip ssh': ('enabled', 'ssh_version', 'timeout', 'retries'),
    'show snmp community': ('communities',),
    'show snmp group': ('groups',),
    'show line': ('tty_inventory', 'line_identity', 'line_type', 'idle_exec_seconds'),
    'show ip http server status': ('http_enabled', 'https_enabled', 'http_auth_method',
                                   'http_max_connections', 'http_idle_seconds'),
    'show ip http server secure status': ('https_enabled',),
    'show logging': ('logging_enabled', 'trap_enabled', 'trap_severity', 'console_enabled', 'console_severity'),
    'show ntp associations': ('ntp_associations',),
}
MANUAL_FIELDS = {
    'show crypto key mypubkey rsa': ('rsa_keys',),
    'show snmp user': ('users',),
    'show cdp': ('cdp_enabled',),
    'show snmp': ('snmp_agent_enabled',),
}


def evidence_needs(report, gaps, blockers, platform, captures=()):
    """A resolved field doesn't reappear in the queue. A target appears once."""
    by_target = {}
    by_reason = defaultdict(list)
    matrix = _matrix()
    for finding in report.findings:
        if finding.status.value != 'NEEDS_REVIEW' or finding.applicability == 'NOT_APPLICABLE':
            continue
        cid = finding.check_id.removeprefix('CIS-')
        row = matrix[cid]
        reason = blockers.get(cid) or finding.review_reason
        if reason == 'SOURCE_CONFLICT':
            by_reason[reason].append(cid)
            continue
        if row['topology_required'] or (row['context_exception'] and reason in (None, 'CONTEXT_REQUIRED')):
            fields = ('topology',) if row['topology_required'] else ('business_context',)
            by_reason['CONTEXT_REQUIRED', fields].append(cid)
            continue
        requests = gaps.get(cid, ())
        if requests and platform in ('missing', 'qualified'):
            for target, fields in requests:
                controls, properties = by_target.setdefault(target, (set(), set()))
                controls.add(cid)
                properties.update(fields)
            continue
        if requests and platform == 'conflict':
            reason = 'SOURCE_CONFLICT'
        if not reason:
            reason = ('MANUAL_CONTROL' if finding.execution_status == 'MANUAL'
                      else 'INTERNAL_ERROR' if finding.execution_status == 'NO_EVALUATOR'
                      else 'EVIDENCE_INSUFFICIENT')
        by_reason[reason].append(cid)

    if by_target and platform == 'missing':
        controls = set().union(*(controls for controls, _ in by_target.values()))
        by_target[CommandTarget(command='show version')] = (controls, set(DECISION_FIELDS['show version']))
    needs = []
    existing = {capture.target for capture in captures}
    remaining = MAX_CAPTURES - len(captures)
    delayed = set()
    for target, (controls, fields) in sorted(by_target.items(), key=lambda item: (
            item[0].command != 'show version', item[0].command,
            (int(item[0].arguments[0]),) if item[0].command == 'show line' and item[0].arguments else item[0].arguments)):
        if target not in existing:
            if remaining <= 0:
                delayed.update(controls)
                continue
            remaining -= 1
        condition = ('qualified_platform_prerequisite' if target.command == 'show version'
                     else 'identified_target_missing_field' if target.arguments else None)
        needs.append(EvidenceNeed(reason_code='CAPTURE_REQUIRED', target=target,
                                  controls=tuple(sorted(controls)), required_fields=tuple(sorted(fields)),
                                  condition=condition))
    requested = {cid for need in needs for cid in need.controls}
    if delayed - requested:
        by_reason['EVIDENCE_INSUFFICIENT'].extend(sorted(delayed - requested))
    for key, controls in by_reason.items():
        reason, fields = key if isinstance(key, tuple) else (key, ())
        needs.append(EvidenceNeed(reason_code=reason, controls=tuple(controls), required_fields=fields))
    return tuple(needs)
