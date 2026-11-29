"""Supplementary evidence requests for the current catalogue and its exclusions."""
from schemas.operational_evidence_v1 import CommandTarget, EvidenceNeed


def evidence_needs(report, context, reason_codes, detail_requests=(), *, captures=()):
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
    for number in sorted(detail_requests)[:16]:
        needs.append(EvidenceNeed(reason_code='CAPTURE_REQUIRED', controls=('1.2.8',),
                                  target=CommandTarget(command='show line', arguments=(str(number),)),
                                  required_fields=('idle_exec_seconds',), condition='identified_target_missing_field'))
    capture('show snmp user', review & {'1.5.10'}, ('users', 'engine_id', 'privacy_protocol'))
    capture('show crypto key mypubkey rsa', excluded & {'2.1.1.1.3'}, ('key_identity', 'public_key_size'))
    if '1.5.1' in excluded and context.snmp_required is not True:
        capture('show snmp', {'1.5.1'}, ('snmp_agent_enabled',))
        if context.snmp_required is None:
            needs.append(EvidenceNeed(reason_code='CONTEXT_REQUIRED', controls=('1.5.1',),
                                      required_fields=('snmp_required',)))
    if '3.1.4' in review and context.high_risk_interfaces is None:
        needs.append(EvidenceNeed(reason_code='CONTEXT_REQUIRED', controls=('3.1.4',),
                                  required_fields=('high_risk_interfaces',)))
    if manual:
        needs.append(EvidenceNeed(reason_code='MANUAL_CONTROL', controls=tuple(manual)))
    for code in ('INTERNAL_ERROR', 'NORMATIVE_AMBIGUITY'):
        controls = tuple(sorted(cid for cid, reason in reason_codes.items() if reason == code))
        if controls:
            needs.append(EvidenceNeed(reason_code=code, controls=controls))
    return tuple(needs)
