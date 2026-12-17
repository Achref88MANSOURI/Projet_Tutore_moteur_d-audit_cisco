"""Supplementary evidence requests for the current catalogue and its exclusions."""
from audit.resolvers.rsa_ssh import RSAState
from schemas.operational_evidence_v1 import CommandTarget, EvidenceNeed, MAX_CAPTURES


def evidence_needs(report, context, reason_codes, detail_requests=(), *, captures=(), document=None):
    manual = []
    review = set()
    for finding in report.findings:
        cid = finding.check_id.removeprefix('CIS-')
        if finding.execution_status == 'MANUAL':
            manual.append(cid)
        elif (finding.execution_status == 'EXECUTED' and finding.status.value == 'NEEDS_REVIEW'
              and cid not in reason_codes):
            review.add(cid)
    excluded = {c.control_id for c in report.scope.excluded_controls} if report.scope else set()
    needs = []

    def capture(command, controls, fields):
        if controls:
            needs.append(EvidenceNeed(reason_code='CAPTURE_REQUIRED', controls=tuple(sorted(controls)),
                                      required_fields=fields, target=CommandTarget(command=command)))

    inventories = {c.capture_id for c in captures if c.target.command == 'show line' and not c.target.arguments
                   and c.qualified_completeness == 'complete'}
    examined = {f.check_id.removeprefix('CIS-') for f in report.findings if inventories.intersection(f.operational_sources)}
    capture('show line', (review & {'1.1.5', '1.2.8'}) - examined, ('tty_inventory',))
    for number in sorted(detail_requests)[:MAX_CAPTURES]:
        needs.append(EvidenceNeed(reason_code='CAPTURE_REQUIRED', controls=('1.2.8',),
                                  target=CommandTarget(command='show line', arguments=(str(number),)),
                                  required_fields=('idle_exec_seconds',), condition='identified_target_missing_field'))
    if len(detail_requests) > MAX_CAPTURES:
        needs.append(EvidenceNeed(reason_code='RESOURCE_LIMIT', controls=('1.2.8',)))

    def usable(command, field, *, complete=False):
        matches = [c for c in captures if c.target.command == command]
        return (len(matches) == 1 and not matches[0].diagnostics
                and matches[0].result.value(field) is not None
                and (not complete or matches[0].qualified_completeness == 'complete'))

    for command, controls, field in (
        ('show snmp user', {'1.5.10'}, 'users'),
        ('show snmp community', {'1.5.2', '1.5.3', '1.5.5'}, 'communities'),
        ('show snmp group', {'1.5.6', '1.5.9'}, 'groups'),
    ):
        if not usable(command, field, complete=True):
            capture(command, review & controls, (field,))
    users = [u for c in captures if c.target.command == 'show snmp user' and not c.diagnostics
             for u in c.result.value('users') or ()]
    configured_users = (((document or {}).get('system') or {}).get('snmp') or {}).get('users') or ()
    remote_users = any(u.get('version') == '3' and u.get('remote_ip') for u in configured_users)
    if ('1.5.10' in review and users and (remote_users or len({u.user_id for u in users}) < len(users))
            and not usable('show snmp engineid', 'local_engine')):
        capture('show snmp engineid', {'1.5.10'}, ('local_engine', 'remote_engines'))
    if context.snmp_notifications_required is True and not usable('show snmp host', 'hosts', complete=True):
        capture('show snmp host', review & {'1.5.7'}, ('hosts',))
    rsa_control = '2.1.1.1.3'
    rsa_state = reason_codes.get(rsa_control)
    rsa_controls = (review | excluded) & {rsa_control}
    if isinstance(rsa_state, RSAState) and rsa_state.needs_capture:
        rsa_controls.add(rsa_control)
    capture('show crypto key mypubkey rsa', rsa_controls, ('rsa_keys',))
    ssh_controls = review & {'2.1.1.1.4', '2.1.1.1.5', '2.1.1.2'}
    ssh = [c for c in captures if c.target.command == 'show ip ssh' and not c.diagnostics]
    if len(ssh) == 1 and ssh[0].result.value('enabled') is False:
        ssh_controls = set()  # The known service state explains the unavailable observations.
    fields = []
    missing_controls = set()
    for cid, required in (('2.1.1.1.4', ('timeout',)), ('2.1.1.1.5', ('retries',)),
                          ('2.1.1.2', ('enabled', 'ssh_version'))):
        if cid in ssh_controls:
            missing = [f for f in required if not usable('show ip ssh', f)]
            if missing:
                missing_controls.add(cid)
                fields.extend(missing)
    if fields:
        capture('show ip ssh', missing_controls, tuple(dict.fromkeys(fields)))
    if '1.5.1' in review or '1.5.1' in excluded:
        if context.snmp_required is False and not usable('show snmp', 'snmp_agent_enabled'):
            capture('show snmp', {'1.5.1'}, ('snmp_agent_enabled',))
        if context.snmp_required is None:
            needs.append(EvidenceNeed(reason_code='CONTEXT_REQUIRED', controls=('1.5.1',),
                                      required_fields=('snmp_required',)))
    if '1.5.7' in review and context.snmp_notifications_required is None:
        needs.append(EvidenceNeed(reason_code='CONTEXT_REQUIRED', controls=('1.5.7',),
                                  required_fields=('snmp_notifications_required',)))
    if '3.1.4' in review and context.interface_classification_complete is not True:
        needs.append(EvidenceNeed(reason_code='CONTEXT_REQUIRED', controls=('3.1.4',),
                                  required_fields=('external_interfaces', 'high_risk_interfaces',
                                                       'interface_classification_complete')))
    if manual:
        needs.append(EvidenceNeed(reason_code='MANUAL_CONTROL', controls=tuple(manual)))
    for code in ('INTERNAL_ERROR', 'NORMATIVE_AMBIGUITY'):
        controls = tuple(sorted(cid for cid, reason in reason_codes.items() if reason == code))
        if controls:
            needs.append(EvidenceNeed(reason_code=code, controls=controls))
    needs.extend(n for n in reason_codes.values() if isinstance(n, EvidenceNeed))
    return aggregate_needs(needs, captures)


def aggregate_needs(needs, captures=()):
    """Combine only compatible requests. Keep blocked controls visible at capacity."""
    existing = {c.target for c in captures}
    groups = {}
    limited = set()
    for need in needs:
        if need.reason_code == 'RESOURCE_LIMIT':
            limited.update(need.controls)
            continue
        if need.target and len(captures) >= MAX_CAPTURES and need.target not in existing:
            limited.update(need.controls)
            continue
        fields = tuple(dict.fromkeys(need.required_fields))
        key = (need.target, need.condition, need.reason_code,
               None if need.target else tuple(sorted(fields)))
        if key in groups:
            previous = groups[key]
            fields = tuple(dict.fromkeys(previous.required_fields + fields))
            if len(fields) > 16:
                limited.update(need.controls)
                continue
            controls = tuple(sorted(set(previous.controls + need.controls)))
        else:
            controls = need.controls
        groups[key] = EvidenceNeed(reason_code=need.reason_code, target=need.target,
                                   controls=controls, required_fields=fields, condition=need.condition)
    result = list(groups.values())
    if len(result) > 128 or limited:
        for item in result[127:]:
            limited.update(item.controls)
        result = result[:127]
        result.append(EvidenceNeed(reason_code='RESOURCE_LIMIT', controls=tuple(sorted(limited))))
    return tuple(result)
