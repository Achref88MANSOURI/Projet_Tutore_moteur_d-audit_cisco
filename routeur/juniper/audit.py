"""Juniper catalogue execution uses common findings, evidence and aggregation."""
from collections import Counter
from audit.models import AuditReport, Finding, CISAuditScope
from . import BENCHMARK_ID
from .catalog import controls
from .evaluation import Decision, View
from .models import JunosConfiguration


def audit_configuration(document,*,profile_level=2,include_lower=True,context=None,observations=()):
    if type(document) is not JunosConfiguration:
        raise ValueError('Audit requires the normalized document from this producing operation; analyse raw input again')
    # Nested Pydantic containers can be mutated even on frozen models. Check
    # the copied snapshot once, then keep its indexes local to this audit.
    document=document.model_copy(deep=True)
    transaction=View(document,context,observations)
    if not transaction._trusted:
        raise ValueError('Audit requires the normalized document from this producing operation; analyse raw input again')
    from .rules import AUTOMATED_RULES
    IMPLEMENTED=AUTOMATED_RULES
    selected=controls(profile_level,include_lower)
    findings=[]
    for control in selected:
        view=transaction.for_control()
        manual=control['cis_assessment_type']=='Manual'
        if manual:
            # Automatic evidence collection assists, never replaces, the CIS human review.
            scope={'2':('firewall',),'3':('interfaces',),'4':('protocols',),'5':('snmp',),'6':('system',)}.get(control['id'].split('.')[0])
            if scope:view.facts(*scope)
            decision=Decision('NEEDS_REVIEW','CIS Manual: '+ '; '.join(control['manual_review_requirements'] or control['pass_conditions']),missing=tuple(control['required_business_context']+control['required_operational_facts']+control['required_topology_facts']))
            execution='MANUAL'
        elif control['id'] in IMPLEMENTED:
            decision=AUTOMATED_RULES[control['id']](view)
            if not isinstance(decision,Decision):raise TypeError('Evaluator must return a qualified decision')
            execution='EXECUTED'
        else:
            decision=Decision('NEEDS_REVIEW','Evaluator not implemented for '+control['security_objective'],missing=tuple(control['required_configuration_facts']))
            execution='NO_EVALUATOR'
        reason=decision.reason
        if decision.missing:reason+=' Missing evidence: '+ '; '.join(decision.missing)
        findings.append(Finding(check_id='CIS-'+control['id'],title=control['title'],status=decision.status,severity='high',reason=reason,
            evidence=view.evidence,operational_sources=tuple(sorted(view.used_observations)),recommendation='CIS '+control['id']+': '+ '; '.join(control['pass_conditions'])+'; validate platform/version and operational impact before any change.',
            applicability=decision.applicability,execution_status=execution,
            review_reason='EVIDENCE_INSUFFICIENT' if decision.status=='NEEDS_REVIEW' else None))
    counts=Counter(f.status.value for f in findings)
    execution_counts=Counter(f.execution_status for f in findings)
    eligible=sum(c['cis_assessment_type']=='Automated' for c in selected)
    return AuditReport(profile={'name':'CIS Juniper OS v2.1.0','benchmark_id':BENCHMARK_ID,'benchmark_version':'2.1.0','profile_level':profile_level,'include_lower':include_lower,
            'vendor':'juniper','os_family':'junos','configuration_source':document.source_kind,'source_completeness':document.input_completeness,
            'source_origin':'manually_supplied_unverified','software_version':document._export_policy.literal(document.software_version) or 'unknown',
            'modern_security_notice':'CIS 2020 requirements are distinct from current cryptographic policy; MD5/SHA-1/Suite B must be reviewed separately.'},
        findings=findings,counts={s:counts[s] for s in ('PASS','FAIL','NEEDS_REVIEW','NOT_APPLICABLE')},execution_counts=dict(execution_counts),
        scope=CISAuditScope(scope_id='CIS_JUNIPER_OS_V2_1_0_CONFIGURATION',catalog_controls=178,eligible_controls=len(selected),
            evaluator_controls=sum(c['id'] in IMPLEMENTED for c in selected),excluded_controls=[],executed_controls=execution_counts['EXECUTED'],
            unevaluated_automatic_controls=eligible-execution_counts['EXECUTED'],manual_controls=execution_counts['MANUAL'],
            input_completeness=document.input_completeness,platform_family='junos'))
