"""Supplementary evidence requests for the current catalogue and its exclusions."""
from audit.review import ReviewPlan
from schemas.operational_evidence_v1 import CommandTarget, EvidenceNeed, MAX_CAPTURES


def evidence_needs(report, context, reason_codes, detail_requests=(), *, captures=(), document=None):
    plans = {cid: plan for cid, plan in reason_codes.items() if isinstance(plan, ReviewPlan)}
    manual = []
    review = set()
    for finding in report.findings:
        cid = finding.check_id.removeprefix('CIS-')
        if finding.execution_status == 'MANUAL':
            manual.append(cid)
        elif (finding.execution_status == 'EXECUTED' and finding.status.value == 'NEEDS_REVIEW'
              and (cid not in reason_codes or cid in plans and plans[cid].derive_requests)):
            review.add(cid)
    excluded = {c.control_id for c in report.scope.excluded_controls} if report.scope else set()
    needs = [need for plan in plans.values() for need in plan.needs]
    if '1.2.8' in plans:
        detail_requests = plans['1.2.8'].missing_lines

    def capture(command, controls, fields):
        if controls:
            needs.append(EvidenceNeed(reason_code='CAPTURE_REQUIRED', controls=tuple(sorted(controls)),
                                      required_fields=fields, target=CommandTarget(command=command)))

    capture('show line', review & {'1.1.5', '1.2.8'}, ('tty_inventory',))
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
    rsa_controls = (review | excluded) & {rsa_control}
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
    needs.extend(n for n in reason_codes.values() if isinstance(n, EvidenceNeed))
    requested = {cid for need in needs if need.target for cid in need.controls}
    # Do not present the generic fallback as a second human blocker when a
    # concrete replacement/request explains the same missing observation.
    needs = [n for n in needs if not (n.reason_code == 'EVIDENCE_INSUFFICIENT'
             and len(n.controls) == 1 and n.controls[0] in requested)]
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
            controls = tuple(sorted(need.controls))
        groups[key] = EvidenceNeed(reason_code=need.reason_code, target=need.target,
                                   controls=controls, required_fields=fields, condition=need.condition)
    result = list(groups.values())
    if len(result) > 128 or limited:
        for item in result[127:]:
            limited.update(item.controls)
        result = result[:127]
        result.append(EvidenceNeed(reason_code='RESOURCE_LIMIT', controls=tuple(sorted(limited))))
    return tuple(result)


# Field ownership matters even when a command legitimately serves multiple controls.
_REQUESTS = {
    'show line': {'1.1.5': {'tty_inventory'}, '1.2.8': {'tty_inventory', 'idle_exec_seconds'},
                  '1.2.11': {'tty_inventory', 'transport_input'}},
    'show ip ssh': {'2.1.1.1.4': {'timeout'}, '2.1.1.1.5': {'retries'}, '2.1.1.2': {'enabled', 'ssh_version'}},
    'show crypto key mypubkey rsa': {'2.1.1.1.3': {'rsa_keys'}},
    'show cdp': {'2.1.2': {'cdp_enabled'}},
    'show logging': {'2.2.1': {'logging_enabled'}, '2.2.3': {'console_enabled', 'console_severity'},
                     '2.2.5': {'trap_severity'}},
    'show snmp': {'1.5.1': {'snmp_agent_enabled'}},
    'show snmp user': {'1.5.10': {'users'}},
    'show snmp engineid': {'1.5.10': {'local_engine', 'remote_engines'}},
    'show snmp host': {'1.5.7': {'hosts'}},
    'show snmp community': {cid: {'communities'} for cid in ('1.5.2', '1.5.3', '1.5.5')},
    'show snmp group': {cid: {'groups'} for cid in ('1.5.6', '1.5.9')},
}
_TOPOLOGY = {'external_interfaces', 'high_risk_interfaces', 'interface_classification_complete'}


def validate_ios_needs(report, bundle, document):
    """Check relations in the enriched IOS DTO. This does not grant trust to client facts."""
    from audit.resolvers.terminal_lines import resolve_platform
    from schemas.operational_evidence_v1 import RELEVANT_FIELDS
    from .registry import REGISTRY

    findings = {f.check_id.removeprefix('CIS-'): f for f in report.findings}
    from audit.catalog.loader import CISIOS15Catalog
    catalogue = CISIOS15Catalog().controls_for_profile(2, include_lower=True)
    if (len(findings) != len(report.findings) or findings.keys() != {row['id'] for row in catalogue}
            or any(findings[row['id']].execution_status != (
                'MANUAL' if row['assessment'] == 'Manual' else 'EXECUTED') for row in catalogue)):
        raise ValueError('Invalid IOS control inventory')
    platform = resolve_platform(document, bundle.captures, 'ios')
    versions = set(platform.sources) if platform and platform.blocked else set()
    captures = {c.capture_id: c for c in bundle.captures}
    covered = {cid: set() for cid in findings}
    if aggregate_needs(bundle.needs, bundle.captures) != bundle.needs:
        raise ValueError('Noncanonical or over-capacity IOS needs')
    for need in bundle.needs:
        fields = set(need.required_fields)
        code = need.reason_code
        if not set(need.controls) <= findings.keys():
            raise ValueError('Unknown IOS control')
        for cid in need.controls:
            f = findings[cid]
            covered[cid].add(code)
            if (f.status.value != 'NEEDS_REVIEW' or
                    f.execution_status != ('MANUAL' if code == 'MANUAL_CONTROL' else 'EXECUTED')):
                raise ValueError('Inconsistent IOS review state')
            if code == 'CONTEXT_REQUIRED':
                valid = (cid == '3.1.4' and fields == _TOPOLOGY or
                         cid in ('1.5.1', '1.5.7') and fields in (
                             {'snmp_required' if cid == '1.5.1' else 'snmp_notifications_required'},
                             {'snmp_required', 'snmp_notifications_required'}))
                if not valid or (f.review_reason != code and not (cid == '3.1.4' and versions)):
                    raise ValueError('Invalid IOS context dependency')
            elif code == 'CAPTURE_REQUIRED':
                if (versions and cid in _REQUESTS.get(need.target.command, {})) or f.review_reason in ('NORMATIVE_AMBIGUITY', 'CONTEXT_REQUIRED'):
                    raise ValueError('Unusable IOS request')
            elif fields or code not in ('RESOURCE_LIMIT', 'INTERNAL_ERROR', 'MANUAL_CONTROL', f.review_reason):
                raise ValueError('Invalid IOS blocker')
        if need.target:
            target = need.target
            cmd = target.command
            allowed = _REQUESTS.get(cmd, {})
            if (REGISTRY.get(cmd) is None or not set(need.controls) <= allowed.keys()
                    or not fields <= set(RELEVANT_FIELDS[cmd])
                    or not fields <= set().union(*(allowed[cid] for cid in need.controls))
                    or any(not fields.intersection(allowed[cid]) for cid in need.controls)):
                raise ValueError('Invalid IOS property association')
            if target.arguments:
                number = int(target.arguments[0])
                lines = [line for c in bundle.captures if c.target.command == 'show line'
                         and not c.target.arguments and not c.diagnostics
                         for line in c.result.value('tty_inventory') or () if line.absolute_id == number]
                if (need.condition != 'identified_target_missing_field' or len(lines) != 1
                        or fields != {'idle_exec_seconds' if lines[0].line_type == 'TTY' else 'transport_input'}
                        or lines[0].line_type not in ('TTY', 'AUX')):
                    raise ValueError('Unidentified IOS line')
            elif need.condition or cmd == 'show line' and fields != {'tty_inventory'}:
                raise ValueError('Invalid IOS inventory request')

    for cid, f in findings.items():
        reasons = covered[cid]
        for source in f.operational_sources:
            c = captures[source]
            cmd = c.target.command
            platform_consumer = (cid.startswith('1.5.') or cid in {'2.1.3', '3.1.1', '3.1.4'}
                                 or any(cid in controls for controls in _REQUESTS.values()))
            allowed_source = (cmd == 'show version' and platform_consumer or cid in _REQUESTS.get(cmd, {})
                              or cid.startswith('1.5.') and cmd.startswith('show snmp')
                              or cid == '2.1.1.1.3' and cmd == 'show ip ssh')
            if not allowed_source or (f.status.value == 'PASS' and
                    (c.diagnostics or c.result.status in ('INVALID', 'UNSUPPORTED'))):
                raise ValueError('Incompatible IOS finding source')
        if f.status.value != 'NEEDS_REVIEW':
            if f.review_reason:
                raise ValueError('Unexpected IOS review reason')
            continue
        if f.execution_status == 'MANUAL':
            if reasons != {'MANUAL_CONTROL'} or f.review_reason:
                raise ValueError('Invalid manual IOS review')
        elif 'INTERNAL_ERROR' in reasons:
            if reasons != {'INTERNAL_ERROR'} or f.review_reason:
                raise ValueError('Masked IOS evaluator error')
        elif not f.review_reason or not (f.review_reason in reasons or 'RESOURCE_LIMIT' in reasons or
                f.review_reason == 'EVIDENCE_INSUFFICIENT' and 'CAPTURE_REQUIRED' in reasons):
            raise ValueError('Unexplained IOS review')
        elif versions and (versions.intersection(f.operational_sources) or
                           cid in {'1.1.5','1.2.8','1.2.11','2.1.2','2.1.3','2.2.1','2.2.3','2.2.5','3.1.1','3.1.4',
                                   '2.1.1.1.3','2.1.1.1.4','2.1.1.1.5','2.1.1.2'}):
            if not versions <= set(f.operational_sources) or f.review_reason != platform.reason:
                raise ValueError('Incomplete IOS platform provenance')
