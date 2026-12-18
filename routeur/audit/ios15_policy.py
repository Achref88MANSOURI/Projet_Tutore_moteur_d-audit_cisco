"""Static, scoped assessments. Never included in CIS findings or scores."""
from hashlib import sha256
from ipaddress import IPv4Address
import json

from audit.resolvers.acl_policy import compare, Comparison
from audit.resolvers.packet_space import compare_packets
from audit.resolvers.policy_scope import border, resolve
from schemas.ios15_policy import CATEGORIES, CONTROLS, FIELDS, ContextualPolicy, Decision, Need

PASS = {'ASSOCIATED', 'BLOCKED', 'INCLUDED', 'APPROVED', 'ACTIVE'}
FAIL = {'NO_INGRESS', 'SPOOF', 'EXCESS', 'UNAPPROVED', 'DISABLED', 'NOT_ENABLED'}
NA = {'NO_EXTERNAL', 'NO_OBJECT', 'NO_REQUIREMENT'}
POLICIES = dict(zip(CONTROLS, (None, FIELDS[0], FIELDS[1], FIELDS[1], FIELDS[2], FIELDS[2],
                               FIELDS[3], FIELDS[4])))


def digest(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def missing(policy, field):
    return 'UNKNOWN' if field in policy.model_fields_set else 'MISSING'


def combine(issues, success):
    for issue in issues:
        if issue.reason in FAIL:
            return issue
    return next((x for x in issues if x.reason not in PASS), Comparison(success))


def observed_principals(bundle):
    return any(c.target.command in ('show snmp user', 'show snmp group') and
               (c.diagnostics or c.result.value('users') or c.result.value('groups') or
                c.qualified_completeness != 'complete') for c in bundle.captures)


def sources(doc, coverage, control, auth, scope, proofs, bundle, refs_used, extended):
    from audit.resolvers.vty_binding import named_attachment
    refs, issues = [], []
    if control.startswith('1.2'):
        if 'line_vty_acl' in coverage.flags:
            return Comparison('AMBIGUOUS')
        lines = ((doc['system'].get('management') or {}).get('lines') or [])
        observed = None
        for i, row in enumerate(lines):
            if not row['name'].startswith('vty'):
                continue
            scope.append(row['name'])
            proofs.append(f'/system/management/lines/{i}/name')
            classes = [a for a in row.get('access_classes') or [] if a['direction']=='in']
            if len(classes) != 1 or classes[0]['setting'] != 'configured' or (
                    classes[0]['family'] != 'ipv4' or classes[0].get('vrf_also')):
                issues.append(Comparison('UNRESOLVED'))
                continue
            proofs.append(f'/system/management/lines/{i}/access_classes')
            name = classes[0]['name'] or ''
            if not name.isascii() or not name.isdecimal() or len(name) > 4:
                if coverage.definitions.get(name) == 'extended':
                    issues.append(Comparison('UNSUPPORTED'))
                    continue
                if observed is None:
                    observed = named_attachment(doc, bundle.captures)
                    refs_used.extend(observed)
                if observed and coverage.definitions.get(name) == 'standard':
                    refs.append(name)
                else:
                    issues.append(Comparison('NAMED'))
            elif not (1 <= int(name) <= 99 or 1300 <= int(name) <= 1999):
                issues.append(Comparison('UNSUPPORTED'))
            else:
                refs.append(name)
        if not scope or extended and any(issue.reason == 'UNRESOLVED' for issue in issues):
            # A missing inbound binding is independent of name support on
            # another range. Keep a demonstrated violation if one exists.
            issues.insert(0, Comparison('UNRESOLVED'))
    else:
        snmp = doc['system'].get('snmp') or {}
        if {'snmp_communities','snmp_community_acl'} & coverage.flags:
            return Comparison('AMBIGUOUS')
        for i, row in enumerate(snmp.get('communities') or []):
            scope.append(f'community[{i}]')
            path = f'/system/snmp/communities/{i}/'
            proofs.append(path + 'acl_restriction')
            if row.get('access_list_v6') or not row.get('access_list') or row.get('acl_restriction') != 'present':
                issues.append(Comparison('UNRESOLVED'))
            else:
                proofs.append(path + 'access_list')
                refs.append(row['access_list'])
        if control == '1.5.6' and (snmp.get('groups') or snmp.get('users') or
                                  extended and observed_principals(bundle) or
                                  {'snmp_groups','snmp_users'} & coverage.flags):
            scope.append('SNMPv3')
            if extended:
                from audit.resolvers.snmp_principals import principals
                names, issue = principals(doc, bundle, coverage, proofs, refs_used)
                refs.extend(names)
                if issue:
                    issues.append(Comparison(issue))
            else:
                issues.append(Comparison('PRINCIPALS'))
        if not scope:
            return Comparison('NO_OBJECT')
    if len(scope) > 128:
        return Comparison('LIMIT')
    for name in dict.fromkeys(refs):
        ref = resolve(doc, coverage, name)
        if ref:
            proofs.append(ref.pointer + '/entries')
        issues.append(compare_packets(ref, auth, groups=coverage.networks) if extended else compare(ref, auth))
    return aggregate(issues, 'INCLUDED')


def aggregate(issues, success):
    result = combine(issues, success)
    shadowed = tuple(dict.fromkeys(p for i in issues for p in i.shadowed))
    if len(shadowed) > 512:
        return Comparison('LIMIT')
    return Comparison(result.reason, result.witness, shadowed)


def destinations(snmp, coverage, auth, scope, proofs, extended):
    from schemas.ios15_policy import endpoint
    if extended and 'host_options' in coverage.flags:
        return Comparison('IDENTITY')
    allowed = {endpoint(item) for item in auth.values} if extended else set()
    if 'snmp_hosts' in coverage.flags:
        return Comparison('IDENTITY')
    hosts = snmp.get('hosts') or []
    if not hosts:
        return Comparison('NO_OBJECT')
    if len(hosts) > 128:
        return Comparison('LIMIT')
    issues = []
    for i, host in enumerate(hosts):
        scope.append(f'host[{i}]')
        proofs.append(f'/system/snmp/hosts/{i}/destination')
        try:
            if extended:
                key = endpoint('|'.join((host['destination'], host.get('vrf') or '-',
                                         str(host.get('udp_port') or 162), host['type'])))
                if key not in allowed:
                    issues.append(Comparison('UNAPPROVED', {'destination':'|'.join(map(str,key))})
                                  if auth.complete else Comparison('PARTIAL'))
                continue
            addr = str(IPv4Address(host['destination']))
        except ValueError:
            issues.append(Comparison('IDENTITY'))
            continue
        if host.get('vrf') or host.get('udp_port') not in (None,162) or host.get('type') != 'traps':
            issues.append(Comparison('IDENTITY'))
        elif addr not in auth.values:
            issues.append(Comparison('UNAPPROVED', {'destination':addr}) if auth.complete else Comparison('PARTIAL'))
    return combine(issues, 'APPROVED')


def notifications(snmp, coverage, req, proofs, extended):
    if not req.values and req.complete:
        return Comparison('NO_REQUIREMENT')
    traps = snmp.get('trap_config') or {}
    if traps:
        proofs.append('/system/snmp/trap_config')
    on = set(traps.get('notification_types') or ())
    off = set(traps.get('disabled_notification_types') or ())
    if on & off or on and traps.get('enabled') is False:
        return Comparison('CONFLICT')
    if (('other_notifications' if extended else 'generic') in coverage.flags
            or 'snmp_notifications' in coverage.flags or (on | off) - CATEGORIES):
        return Comparison('GENERIC')
    if extended and 'generic' in coverage.flags and on | off != CATEGORIES:
        return Comparison('GENERIC')
    for category in req.values:
        if category in off:
            return Comparison('DISABLED', {'category':category})
        if category not in on:
            return Comparison('NOT_ENABLED', {'category':category})
    if extended:
        if {'host_options','snmp_hosts'} & coverage.flags:
            return Comparison('RESTRICTED')
        for i,h in enumerate(snmp.get('hosts') or []):
            proofs.append(f'/system/snmp/hosts/{i}/destination')
            _, filters = coverage.host_filters[h['destination'], h.get('vrf'), h['type']]
            if filters and 'snmp' not in filters:
                return Comparison('RESTRICTED')
    elif 'restricted' in coverage.flags or any(h.get('notification_types') for h in snmp.get('hosts') or []):
        return Comparison('RESTRICTED')
    if not req.complete:
        return Comparison('PARTIAL')
    return Comparison('ACTIVE' if traps.get('enabled') is True else 'GENERIC')


def evaluate(doc, policy, bundle, audit, coverage, gaps=()):
    ctx = bundle.security_context
    complete = audit.scope.input_completeness == 'complete'
    from audit.resolvers.terminal_lines import resolve_platform
    platform = resolve_platform(doc, bundle.captures, 'ios')
    association, links, evidence = border(doc, coverage, ctx, complete)
    findings = {f.check_id[4:]: f for f in audit.findings}
    snmp = doc['system'].get('snmp') or {}
    results, needs = [], []
    for control, field in POLICIES.items():
        finding = findings[control]
        value = getattr(policy, field) if field else None
        is_border = control.startswith('3.')
        is_snmp = control.startswith('1.5')
        paths = evidence.copy() if is_border else ['/device/software_version']
        if is_snmp and snmp.get('enabled') is None and not snmp.get('communities') and not snmp.get('hosts'):
            paths.append('/system/snmp')
        scope = list(ctx.external_interfaces or ()) if is_border else []
        used = ['external_interfaces','interface_classification_complete'] if is_border else []
        if is_snmp:
            used.extend(['snmp_required','snmp_notifications_required'])
            if snmp.get('enabled') is not None:
                paths.append('/system/snmp/enabled')
        if field:
            used.append(field)
        conflict = finding.review_reason == 'SOURCE_CONFLICT'
        refs = list(finding.operational_sources) if conflict else []
        if platform and platform.conflict:
            conflict = True
            refs = list(platform.sources)
        if conflict or is_snmp and snmp.get('enabled') is False and (
                ctx.snmp_required or ctx.snmp_notifications_required or
                control == '1.5.8' and value and value.values):
            outcome = Comparison('CONFLICT')
        elif not complete or not str((doc.get('device') or {}).get('software_version')).startswith('15.'):
            outcome = Comparison('INCOMPLETE')
        elif control == '1.5.7' and policy.version == '1.1.0' and 'host_options' in coverage.flags:
            outcome = Comparison('IDENTITY')
        elif control == '1.5.8' and policy.version == '1.0.0' and 'generic' in coverage.flags and value and value.values:
            outcome = Comparison('GENERIC')
        elif is_snmp and 'snmp_activity' in coverage.flags:
            outcome = Comparison('AMBIGUOUS')
        elif control == '3.2.2' or is_border and not links:
            outcome = Comparison('UNRESOLVED' if control == '3.2.1' and association == 'NO_INGRESS' else association)
        elif control == '1.5.8' and ctx.snmp_notifications_required is False:
            outcome = Comparison('NO_REQUIREMENT')
        elif is_snmp and control != '1.5.8' and not snmp.get('hosts' if control == '1.5.7' else 'communities') and (
                control != '1.5.6' or not (snmp.get('groups') or snmp.get('users') or
                    policy.version == '1.1.0' and observed_principals(bundle))) and not (
                {'snmp_hosts','snmp_communities','snmp_users','snmp_groups'} & coverage.flags):
            outcome = Comparison('NO_OBJECT')
        elif value is None:
            outcome = Comparison(missing(policy, field))
        elif is_border:
            issues = []
            if association != 'ASSOCIATED':
                issues.append(Comparison('UNRESOLVED' if association == 'NO_INGRESS' else association))
            for ref in {r.name:r for r in links.values()}.values():
                paths.append(ref.pointer + '/entries')
                issues.append(compare_packets(ref, value, protect=True, groups=coverage.networks)
                              if policy.version == '1.1.0' else compare(ref, value, protect=True))
            outcome = aggregate(issues, 'BLOCKED')
        elif control == '1.5.7':
            outcome = destinations(snmp, coverage, value, scope, paths, policy.version == '1.1.0')
        elif control == '1.5.8':
            scope.append('snmp.global')
            outcome = notifications(snmp, coverage, value, paths, policy.version == '1.1.0')
        else:
            outcome = sources(doc, coverage, control, value, scope, paths, bundle, refs,
                              policy.version == '1.1.0')
        if len(scope)>256 or len(paths)>1024:
            outcome, scope, paths = Comparison('LIMIT'), [], []
        reason = outcome.reason
        status = ('PASS' if reason in PASS else 'FAIL' if reason in FAIL else
                  'NOT_APPLICABLE' if reason in NA else 'NEEDS_REVIEW')
        applicability = ('NOT_APPLICABLE' if reason in NA else 'APPLICABILITY_UNKNOWN' if
                         reason in ('INCOMPLETE','TOPOLOGY','CONFLICT') else 'APPLICABLE')
        uid = 'IOS15-' + control
        results.append(Decision(evaluation_id=uid, control_id=control,
            evaluation_type='technical' if is_border else 'organizational', status=status,
            applicability=applicability, reason=reason, scope=scope, context_fields=used,
            configuration_proofs=list(dict.fromkeys(paths)), operational_sources=refs,
            limitations=['CONFIGURATION_ONLY', 'MANUAL_REMAINS' if is_border else
                         'NO_DELIVERY_CLAIM' if control in ('1.5.7','1.5.8') else 'NO_REACHABILITY_CLAIM'],
            counterexample=outcome.witness, shadowed=list(outcome.shadowed)))
        def need(kind, code, target, resolution):
            needs.append(Need(evaluation_id=uid,kind=kind,reason=code,field=target,
                              prerequisite='snapshot_id',resolution=resolution))
        if status == 'NEEDS_REVIEW':
            if reason == 'PRINCIPALS' and policy.version == '1.1.0':
                for command in ('show snmp user', 'show snmp engineid'):
                    if not any(c.target.command == command and not c.diagnostics and
                               c.qualified_completeness == 'complete' for c in bundle.captures):
                        needs.append(Need(evaluation_id=uid,kind='capture',reason=reason,field=None,
                                          prerequisite='snapshot_id',capture=command,resolution='VERIFY_PRINCIPALS'))
            if reason == 'TOPOLOGY':
                need('context',reason,'external_interfaces','CONFIRM_ALL_INTERFACES')
            elif reason not in ('UNKNOWN','MISSING','PARTIAL'):
                need('conflict' if reason == 'CONFLICT' else 'boundary',reason,None,
                     'RECONCILE_EVIDENCE' if reason == 'CONFLICT' else 'VERIFY_CONFIGURATION')
            if field and (reason in ('MISSING','UNKNOWN','PARTIAL') or
                          value is None and reason in ('CONFLICT','TOPOLOGY')):
                need('context',reason if value else missing(policy,field),field,'COMPLETE_POLICY')
        if is_border:
            need('manual','MANUAL_REMAINS',None,'REVIEW_CIS')
    data = dict(operation_id=bundle.operation_id, snapshot_id=ctx.snapshot_id, security_policy=policy.supplied(),
                results=[r.model_dump() for r in results], needs=[n.model_dump() for n in needs],
                coverage_gaps=sorted(gaps))
    return ContextualPolicy(**data, integrity=digest([doc, bundle.model_dump(mode='json'), data]))


def produce(text, doc, policy, outcome):
    from parser.policy_coverage import qualify
    config = outcome.configuration
    if not config.valid_for(doc, operation_id=outcome.observation.operation_id):
        raise ValueError('Invalid configuration binding')
    gaps = [c.family for c in config.facts.coverage if c.relevant != c.recognized]
    return evaluate(doc, policy, outcome.observation, outcome.report, qualify(text, doc, gaps), gaps)


def verify(response, request):
    """Recompute from the authorized worker's document and the server's original request."""
    from parser.policy_coverage import qualify
    from schemas.operational_evidence_v1 import SecurityContext
    from show_parsers.transaction import bind_context
    cp = response.contextual_policy
    bundle = response.operational_evidence
    if (request is None or cp is None or bundle is None or request.security_policy is None
            or request.os_family != 'ios' or response.audit.scope.platform_family != 'ios'
            or response.audit.scope.input_completeness != request.input_completeness
            or response.audit.profile.get('benchmark_id') != cp.benchmark
            or response.audit.scope.catalog_controls != 90 or len(response.audit.findings) != 90
            or response.audit.execution_counts != {'EXECUTED':87,'MANUAL':3,'NO_EVALUATOR':0}
            or bundle.security_context != bind_context(response.normalized, request.security_context or SecurityContext(),
                                                       request.configuration, request.input_completeness)):
        raise ValueError('Invalid policy transaction')
    expected = evaluate(response.normalized, request.security_policy, bundle, response.audit,
                        qualify(request.configuration, response.normalized, cp.coverage_gaps), cp.coverage_gaps)
    if cp.model_dump(mode='json') != expected.model_dump(mode='json'):
        raise ValueError('Inconsistent policy assessment')
    ids = {c.capture_id for c in bundle.captures}
    for row in cp.results:
        if not set(row.operational_sources) <= ids:
            raise ValueError('Invalid policy reference')
        for path in row.configuration_proofs + row.shadowed:
            value = response.normalized
            for key in path.split('/')[1:]:
                value = value[int(key)] if isinstance(value,list) else value[key]

