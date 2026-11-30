"""Opt-in, conservative configuration/operational comparison for XE17.

Only a live operation-bound transaction can supply observations. No imported
report, parsed JSON or raw CLI is accepted by the resolver. A conflict lowers
confidence; this initial stage never upgrades a CIS verdict from show data.
"""
from datetime import datetime
import re
from audit.catalog.xe17_loader import BENCHMARK_ID
from audit.models import AuditReport, AuditStatus
from audit.configuration_facts import ConfigurationEvidence

SEVERITIES=('emergencies','alerts','critical','errors','warnings','notifications','informational','debugging')

def _version(v):
    m=re.fullmatch(r'17\.(\d+)(?:\.(\d+)([a-zA-Z]?))?',v or '')
    return (int(m[1]), int(m[2]) if m[2] is not None else None, (m[3] or '').lower()) if m else None

def _same_release(config,observed):
    a,b=_version(config),_version(observed)
    return bool(a and b and a[0]==b[0] and (a[1] is None or a[1:]==b[1:]))

def _get(doc,path):
    for p in path:
        if not isinstance(doc,dict):return None
        doc=doc.get(p)
    return doc

def _severity(v):
    if isinstance(v,str):
        if v.lower() in SEVERITIES:return SEVERITIES.index(v.lower())
        if v in tuple(str(i) for i in range(8)):return int(v)
    return None

def _valid(c):
    return (c.identity == 'hostname_matches' and not c.diagnostics and c.result.status == 'SUCCESS'
            and c.qualified_completeness != 'partial' and c.time_relation != 'different_collection_times')

def reconcile(document, report, configuration, transaction):
    from show_parsers.transaction import OperationalTransaction
    if (type(transaction) is not OperationalTransaction or not isinstance(configuration,ConfigurationEvidence)
            or configuration.declared_os_family!='iosxe' or not configuration.valid_for(document,operation_id=configuration.operation_id)
            or type(report) is not AuditReport or report.profile.get('benchmark_id') != BENCHMARK_ID
            or report.profile.get('configuration_source') != 'running_config_all'):
        raise ValueError('Unqualified XE17 operation')
    bundle=transaction.project(document,configuration.operation_id)
    coverage = {item.family: item for item in configuration.facts.coverage}
    observations={}
    for c in bundle.captures:
        if _valid(c) and not c.target.arguments: observations.setdefault(c.target.command,[]).append(c)
    v=observations.get('show version',[])
    version_coverage = coverage.get('xe17_version')
    hostname_coverage = coverage.get('xe17_hostname')
    if (not version_coverage or not version_coverage.covered or version_coverage.relevant != 1
            or not hostname_coverage or not hostname_coverage.covered or len(v) != 1
            or v[0].result.value('os_family') != 'iosxe'
            or not _same_release(_get(document, ('device', 'software_version')), v[0].result.value('version'))):
        notice = report.compliance_notice + ' Optional captures were not used: hostname and matching IOS XE version are unqualified.'
        return report.model_copy(update={'compliance_notice': notice}), bundle
    version_capture = v[0]

    def comparable(c):
        return _valid(c) and (not c.collected_at or not version_capture.collected_at
                              or datetime.fromisoformat(c.collected_at) == datetime.fromisoformat(version_capture.collected_at))

    observations = {command: [c for c in captures if comparable(c)]
                    for command, captures in observations.items()}
    # Existing adapters are reused, but the IOS15-only resolvers are NOT
    # relaxed. This table only compares identically defined observed scalars.
    ssh=('system','management','ssh'); http=('system','management','http'); https=('system','management','https'); log=('system','logging'); ip=('system','ip_services')
    comparisons=[
      ('show ip ssh','timeout',ssh+('timeout_seconds',),'ssh_timeout_effective',('2.1.1.1.4',),None),
      ('show ip ssh','retries',ssh+('authentication_retries',),'ssh_authentication_retries_effective',('2.1.1.1.5',),None),
      ('show ip ssh','ssh_version',ssh+('version',),'ssh_version_effective',('2.1.1.2',),lambda x:{1:'1.5',2:'2.0'}.get(x)),
      ('show ip http server status','http_enabled',http+('enabled',),'xe17_http_server',('1.1.5','1.2.9','1.2.10','1.3.4'),None),
      ('show ip http server status','https_enabled',https+('enabled',),'xe17_http_secure_server',('1.1.5','1.2.9','1.2.10','1.3.4'),None),
      ('show ip http server secure status','https_enabled',https+('enabled',),'xe17_http_secure_server',('1.1.5','1.2.9','1.2.10','1.3.4'),None),
      ('show ip http server status','http_auth_method',http+('authentication',),'xe17_http_authentication',('1.1.5',),None),
      ('show ip http server status','http_max_connections',http+('max_connections',),'xe17_http_max_connections',('1.2.9',),None),
      ('show ip http server status','http_idle_seconds',http+('timeout_idle_seconds',),'xe17_http_timeout_policy',('1.2.10',),None),
      ('show logging','console_severity',log+('console_severity',),'logging_console_effective',('2.2.3',),_severity),
      ('show logging','trap_severity',log+('trap_severity',),'logging_trap_effective',('2.2.5',),_severity),
      ('show cdp','cdp_enabled',ip+('cdp_enabled',),'cdp_global_effective',('2.1.2',),None),
    ]
    conflicts={}
    for command,field,path,family,ids,convert in comparisons:
        cs=observations.get(command,[])
        if len(cs) != 1 or family not in coverage or not coverage[family].covered:
            continue
        if command == 'show ip ssh' and cs[0].result.value('enabled') is not True:
            continue
        cfg=_get(document,path); obs=cs[0].result.value(field)
        if cfg is None or obs is None:continue
        if convert:cfg=convert(cfg)
        if cfg is not None and (type(cfg) is not type(obs) or cfg!=obs):
            for cid in ids: conflicts.setdefault(cid,set()).add(cs[0].capture_id)
    # Detect disagreement between independently observed HTTPS flags even if
    # no configured value is available.
    a=observations.get('show ip http server status',[]);b=observations.get('show ip http server secure status',[])
    if len(a)==len(b)==1:
        x,y=a[0].result.value('https_enabled'),b[0].result.value('https_enabled')
        if type(x) is bool and type(y) is bool and x!=y:
            for cid in ('1.1.5','1.2.9','1.2.10','1.3.4'):
                conflicts.setdefault(cid,set()).update((a[0].capture_id,b[0].capture_id))
    # Observations may be attached as candidates for human review, never as
    # proof of target completeness or operational compliance.
    related={
      'show line':('1.2.3','1.2.6','1.2.7','1.2.8'),
      'show crypto key mypubkey rsa':('2.1.1.1.3',),
      'show snmp':('1.5.1',), 'show snmp community':('1.5.1','1.5.2','1.5.3','1.5.4','1.5.5'),
      'show snmp group':('1.5.9',), 'show snmp user':('1.5.10',),'show snmp engineid':('1.5.10',),
      'show snmp host':('1.5.7',), 'show ip admission status banners':('1.3.4',),
      'show ntp associations':('2.3.1.3','2.3.2'), 'show ip interface brief':('2.4.1','3.1.3'),
      'show ip interface':('3.1.2','3.1.4'), 'show ip access-lists':('1.2.4','1.5.6','3.2.1'),
      'show ip ssh':('2.1.1.1.3','2.1.1.1.4','2.1.1.1.5','2.1.1.2'),
      'show logging':('2.2.3','2.2.4','2.2.5'), 'show cdp':('2.1.2',),
      'show ip http server status':('1.1.5','1.2.9','1.2.10','1.3.4'),
      'show ip http server secure status':('1.1.5','1.2.9','1.2.10','1.3.4'),
    }
    candidates={}
    for cap in bundle.captures:
        if comparable(cap) and cap.result.fields:
            for cid in related.get(cap.target.command,()):candidates.setdefault(cid,set()).add(cap.capture_id)
    out=[]
    for finding in report.findings:
        ids=conflicts.get(finding.check_id.removeprefix('CIS-'))
        if ids:
            finding=finding.model_copy(update={'status':AuditStatus.NEEDS_REVIEW,
                'reason':'Configuration and a matching local observation disagree; no source is preferred automatically. '+finding.reason,
                'operational_sources':tuple(sorted(set(finding.operational_sources)|ids|{v[0].capture_id}))})
        elif finding.status==AuditStatus.NEEDS_REVIEW and (candidate_ids:=candidates.get(finding.check_id.removeprefix('CIS-'))):
            finding=finding.model_copy(update={'operational_sources':tuple(sorted(candidate_ids|{v[0].capture_id})),
                'reason':finding.reason+' Local observation available for manual review; no operational verdict is asserted.'})
        out.append(finding)
    counts={s.value:sum(f.status==s for f in out) for s in AuditStatus}
    return report.model_copy(update={'findings':out,'counts':counts,
        'compliance_notice':report.compliance_notice+' Optional observation comparison is experimental and cannot promote verdicts.'}),bundle
