"""Huawei V2 production entry point. Accept raw configuration only."""
from collections import Counter
from dataclasses import dataclass
from .catalogue import ID, VERDICTS, catalogue
from . import control, forwarding, management
from .decision import Decisions, Report
from .resolution import Resolution
from .groups import resolve_groups
from ..normalize import normalize_huawei
from ..parser import parse_huawei
from ..privacy import Credentials


@dataclass(frozen=True)
class Operation:
    normalized: dict
    audit: Report


class InputError(ValueError):
    """Only bounded diagnostic codes, never source text."""


IMPACT = {
    'crypto':'MP-01', 'telnet':'MP-02 MP-03', 'ftp':'MP-08 MP-09',
    'user-interface':'MP-04 MP-05 MP-06 MP-07 MP-26', 'authentication-mode':'MP-04 MP-06',
    'protocol.inbound':'MP-05 MP-38', 'idle-timeout':'MP-07', 'shell':'MP-05 MP-06 MP-07 MP-26',
    'local-user':'MP-10 MP-12 MP-13', 'snmp-agent.group':'MP-14 MP-28',
    'snmp-agent.usm-user':'MP-12 MP-13 MP-28 MP-32 MP-33', 'snmp-agent.local-user':'MP-12 MP-13 MP-28',
    'snmp-agent.blacklist':'MP-32 MP-33', 'snmp-agent.protocol':'MP-28',
    'snmp-agent':'MP-12 MP-13 MP-14 MP-28 MP-32 MP-33 MP-34',
    'ntp-service':'MP-17 MP-18 MP-29 MP-30 MP-31','ntp-service.unicast-server':'MP-18 MP-29 MP-30 MP-31',
    'ntp-service.authentication-keyid':'MP-17 MP-18 MP-29',
    'info-center':'MP-19 MP-20', 'info-center.loghost':'MP-19 MP-20','ssl':'MP-20',
    'ssh.server.cipher':'MP-21','ssh.server.hmac':'MP-22','ssh.server.key-exchange':'MP-23',
    'ssh.server.publickey':'MP-24','ssh.server.acl':'MP-25 MP-38','ssh.server-source':'MP-27 MP-38',
    'ssh.user':'MP-35','ssh':'MP-21 MP-22 MP-23 MP-24 MP-25 MP-27 MP-35 MP-38',
    'sftp':'MP-21 MP-22 MP-23 MP-24 MP-25 MP-27',
    'shutdown':'MP-04 MP-07 DP-01 DP-03', 'portswitch':'DP-04 DP-06 DP-17',
    'netconf':'MP-21 MP-22 MP-23 MP-24 MP-25 MP-27 MP-38',
    'stelnet':'MP-21 MP-22 MP-23 MP-24 MP-25 MP-27','snetconf':'MP-21 MP-22 MP-23 MP-24 MP-25 MP-27 MP-38',
    'peer':'CP-03 CP-04 CP-05 CP-14 CP-15 CP-16 CP-24','bgp':'CP-03 CP-04 CP-05 CP-24',
    'dcn':'CP-06','pim':'CP-09 CP-11 CP-12','igmp':'CP-17','mld':'CP-20',
    'ip.ip-prefix':'CP-04 CP-05 CP-23 CP-24',
    'filter-policy':'CP-04 CP-05 CP-23 CP-24','ospf':'CP-23','import-route':'CP-23','cpu-defend':'CP-25 CP-26 CP-27',
    'traffic-policy':'DP-03','arp':'DP-04','stp':'DP-06','vsi':'DP-08','ip.binding':'DP-10',
    'route-distinguisher':'DP-11','ipv6.address':'DP-09 DP-10 DP-12 DP-14 DP-17 DP-18 DP-19 DP-20 DP-21 DP-22 DP-23 MP-19',
    'ipv6.nd':'DP-09 DP-12 DP-17 DP-18 DP-19 DP-23',
    'ipv6.nd.ra':'DP-09 DP-18','ipv6.nd.dad':'DP-19','ipv6.nd.security':'DP-12 DP-23',
    'ipv6.nd.neighbor-limit':'DP-17','ipv6.nd.hop-limit':'DP-09',
    'ipv6.extension-header.routing':'DP-20','ipv6.extension-header.hop-by-hop':'DP-21',
    'ipv6.extension-header.destination':'DP-22',
    'ipv6.extension-header':'DP-20 DP-21 DP-22','ipv4':'DP-15','tcp':'DP-16',
    'ipv6':'DP-09 DP-10 DP-12 DP-14 DP-17 DP-18 DP-19 DP-20 DP-21 DP-22 DP-23',
    'ip.address':'MP-19 MP-30 DP-04 DP-10','acl':'MP-25 MP-26 MP-31 MP-38 CP-04 CP-05 CP-09 CP-11 CP-12 CP-14 CP-15 CP-17 CP-20 CP-23 CP-24 CP-25 CP-26 CP-27 DP-03',
}


def affected(r, spec):
    for s in r.opaque:
        parent = r.anchors.get(s.parents[0]) if s.parents else None
        if parent and parent.key == 'command_group':
            continue
        if s.impact_namespace=='shutdown' and parent:
            if spec['id'] not in (('MP-04','MP-07') if parent.key=='console' else ('DP-01','DP-03','DP-04')):
                continue
        if s.impact_namespace == 'protocol.inbound' and parent:
            if spec['id'] != ('MP-05' if parent.key == 'vty' else 'MP-38'):
                continue
        if s.parents and s.parents[0] in r.anchors and r.anchors[s.parents[0]].key in (
                'acl','v1_acl6','traffic_policy','traffic_behavior','v1_traffic_class','route_policy'):
            continue
        if (spec['id'] in IMPACT.get(s.impact_namespace,'').split() or s.command in spec['facts']
                or s.impact_namespace == 'interface' and 'interface' in spec['facts']):
            yield s
    for s in r.unresolved_groups:
        if not s.parents or spec['id'].startswith('DP-') or spec['id'] in ('CP-06','CP-09','CP-11','CP-17','CP-20'):
            yield s


def analyze_configuration(text):
    credentials = Credentials(audit_v1=True)
    try:
        parsed = parse_huawei(text,audit_v1=True,v2=True,_credentials=credentials,_audit_foreign=True)
    except ValueError as error:
        raise InputError('INVALID_HUAWEI_INPUT') from error
    structural = ('FOREIGN_CONFIGURATION_SIGNATURE','AFTER_RETURN:', 'CONTROL_OR_TAB:', 'NON_EXPORT_LINE:',
                  'ORPHAN_INDENT:', 'GROUP_BOUNDARY_UNVERIFIED:', 'DEPTH_LIMIT')
    problem = next((i for i in parsed.issues if i.startswith(structural)),None)
    if problem or not any(s.status=='recognized' and not s.parents for s in parsed.statements):
        raise InputError(problem or 'NO_EXPLOITABLE_HUAWEI_CONFIGURATION')
    config = normalize_huawei(parsed,audit_v1=True,v2=True)
    resolved, inherited, unresolved = resolve_groups(config)
    r = Resolution(resolved)
    # Inherited members also cite their selectors and applications. Keep each
    # original statement as the anchor for its own evidence pointer.
    for fact in config.facts:
        if not fact.key.endswith('_reference'):
            for line in fact.lines:
                r.anchors[line] = fact
    r.unresolved_groups = unresolved
    r.inherited = {fact.lines[0] for fact in inherited}
    decisions = Decisions(r,credentials)
    decisions.positions = {s.line:i for i,s in enumerate(parsed.statements)}
    decisions.fact_pointers = {id(f):f'/{section}/{i}' for section,items in
                               [('facts',config.facts),('inherited_facts',inherited)]
                               for i,f in enumerate(items)}
    for fact in inherited:
        r.anchors[fact.lines[0]] = fact
    findings = []
    specs = catalogue()
    for cid, spec in specs.items():
        decisions.start(spec)
        evaluator = {'MP':management.management,'CP':control.control,'DP':forwarding.forwarding}[cid[:2]]
        try:
            evaluator(decisions,cid)
        except (KeyError,ValueError,TypeError,IndexError,AttributeError) as error:
            decisions.error('Erreur de résolution ou de comparaison / '+type(error).__name__)
            decisions.rows.clear()
        finding = decisions.finish(affected(r,spec))
        if finding:
            findings.append(finding)
    counts = Counter(dict.fromkeys(VERDICTS,0))
    counts.update(f['status'] for f in findings)
    examined = len(specs)
    judged = counts['PASS']+counts['FAIL']
    execution = dict(controls_examined=examined,
                     controls_with_comparison=sum(any(row['comparison_executed'] for row in rows)
                                                  for rows in decisions.objects.values()),
                     comparisons_executed=sum(row['comparison_executed'] for rows in decisions.objects.values()
                                              for row in rows))
    metrics = dict(compliance=dict(numerator=counts['PASS'],denominator=judged),
                   coverage=dict(numerator=judged,denominator=examined),
                   excluded=counts['NOT_APPLICABLE'],unknown=counts['UNKNOWN'],
                   errors=len(decisions.errors),without_verdict=examined-len(findings))
    audit = Report(profile=dict(benchmark=ID,benchmark_id=ID,name='Huawei NetEngine 8000 V2.0'),
                   source=dict(release=parsed.observed_release,mode='configuration_only'),
                   counts=dict(counts),execution=execution,metrics=metrics,findings=findings,
                   technical_errors=decisions.errors)
    normalized = config.model_dump(mode='json')
    normalized['inherited_facts'] = [fact.model_dump(mode='json') for fact in inherited]
    if unresolved:
        normalized['inheritance_status'] = 'unresolved'
    elif inherited:
        normalized['inheritance_status'] = 'resolved'
    normalized['semantic_resolution'] = {key:state.public() for key,state in r.states.items()}
    return Operation(normalized,audit)
