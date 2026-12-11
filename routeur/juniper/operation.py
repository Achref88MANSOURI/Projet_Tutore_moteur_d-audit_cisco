"""One input transaction re-creates all configuration and observation evidence."""
from uuid import uuid4
from typing import Literal
from pydantic import Field, StrictBool, StrictInt, StrictStr, ValidationError
from . import BENCHMARK_ID
from .models import Model, BusinessContext
from .operational import CaptureInput,collect,JunosOperationalEvidenceV1,JunosEvidenceNeed
from .normalize import normalize
from .audit import audit_configuration


class JunosRequest(Model):
    configuration: StrictStr
    os_family: Literal['junos']='junos'
    benchmark: Literal['CIS_JUNIPER_OS_V2_1_0'] | None = None
    profile_level: StrictInt=2
    include_lower: StrictBool=True
    input_completeness: Literal['complete','partial','unknown']='unknown'
    configuration_source: Literal['committed','candidate','unknown']='unknown'
    source_format: Literal['hierarchical','set','xml'] | None=None
    audit_mode: Literal['configuration_only','enriched']='configuration_only'
    show_outputs: tuple[CaptureInput,...]=Field(default=(),max_length=16)
    business_context: BusinessContext | None=None
    security_context: BusinessContext | None=None
    platform: StrictStr | None=None
    include_coverage_diagnostics: StrictBool=False

    def check_size(self):
        if len(self.configuration.encode())>2*1024*1024:raise ValueError('Configuration byte limit exceeded')
        if self.profile_level not in (1,2):raise ValueError('Invalid profile')


class JunosProvenance(Model):
    version: Literal['junos-1.0.0']='junos-1.0.0'
    document_id: str
    operation_id: str
    source_format: str
    source_origin: Literal['MANUALLY_SUPPLIED_UNVERIFIED']='MANUALLY_SUPPLIED_UNVERIFIED'
    findings: tuple[dict,...]


def analyze_request(payload):
    from web_analysis import AnalysisResponse
    try:
        request=JunosRequest.model_validate(payload)
    except ValidationError:
        # Preserve the API exception type without echoing input values, unknown
        # user-supplied field names, or a raw nested capture/configuration.
        raise ValidationError.from_exception_data('Invalid Junos analysis request',[
            {'type':'value_error','loc':('request',),'input':None,
             'ctx':{'error':ValueError('Input values omitted')}}]) from None
    request.check_size()
    if request.business_context is not None and request.security_context is not None:raise ValueError('Supply one context object')
    operation_id=uuid4().hex
    document=normalize(request.configuration,input_completeness=request.input_completeness,source_kind=request.configuration_source,format=request.source_format,platform=request.platform)
    observations=collect(request.show_outputs,document,operation_id)
    if request.audit_mode=='configuration_only' and request.show_outputs:raise ValueError('Observations require enriched mode')
    report=audit_configuration(document,profile_level=request.profile_level,include_lower=request.include_lower,context=request.business_context or request.security_context,observations=observations.captures)
    report.profile['audit_mode']=request.audit_mode
    from .catalog import controls
    catalogue={c['id']:c for c in controls(request.profile_level,request.include_lower)}
    needs=[]
    for finding in report.findings:
        control=catalogue[finding.check_id.removeprefix('CIS-')]
        required=control['required_operational_facts']
        if finding.status.value!='NEEDS_REVIEW' or not required:continue
        names=' '.join(required).lower();command=None
        if any(token in names for token in ('software','version','platform','chassis.model')):command='show version'
        elif 'certificate' in names or 'certificat' in names:command='show security pki local-certificate detail'
        elif 'interface' in names:command='show interfaces terse | display xml'
        needs.append(JunosEvidenceNeed(control_id=finding.check_id,required_fields=tuple(required),suggested_command=command))
    observations=observations.model_copy(update={'needs':tuple(needs)})
    normalized=document.model_dump(mode='json')
    origins=[]
    for finding in report.findings:
        sources=[]
        for evidence in finding.evidence:
            if evidence.json_pointer.startswith('/facts/'):
                index=int(evidence.json_pointer.split('/')[2])
                fact=normalized['facts'][index]
                sources.append({'configuration_path':fact['path'], 'source':fact['source']})
        origins.append({'check_id':finding.check_id,'sources':sources})
    proof=JunosProvenance(document_id=document.document_id,operation_id=operation_id,source_format=document.source_format,findings=tuple(origins))
    if request.audit_mode=='enriched':
        # Correlation and audit consume original identities. Only the final DTO
        # is pseudonymized; no raw capture is ever returned.
        exported=document._export_policy.observations(observations.model_dump(mode='json'))
        observations=JunosOperationalEvidenceV1.model_validate(exported)
    return AnalysisResponse(normalized=normalized,audit=report,provenance=proof,
            operational_evidence=observations if request.audit_mode=='enriched' else None,operation_id=operation_id)


def validate_response(response,*,audit_mode=None,benchmark=None):
    from collections import Counter
    from .models import JunosConfiguration
    from .catalog import controls
    if benchmark not in (None,BENCHMARK_ID):raise ValueError('Inconsistent Juniper benchmark')
    document=JunosConfiguration.model_validate(response.normalized)
    rows=controls(response.audit.profile['profile_level'],response.audit.profile['include_lower'])
    expected=['CIS-'+c['id'] for c in rows]
    if [f.check_id for f in response.audit.findings]!=expected:raise ValueError('Incomplete or inconsistent Juniper findings')
    counts=Counter(f.status.value for f in response.audit.findings)
    if any(response.audit.counts.get(s,0)!=counts[s] for s in ('PASS','FAIL','NEEDS_REVIEW','NOT_APPLICABLE')):raise ValueError('Inconsistent Juniper counts')
    if not isinstance(response.provenance,JunosProvenance) or response.provenance.document_id!=document.document_id:raise ValueError('Invalid Juniper provenance')
    if response.operation_id!=response.provenance.operation_id:raise ValueError('Invalid Juniper operation identity')
    if [f['check_id'] for f in response.provenance.findings]!=expected:raise ValueError('Invalid Juniper proof association')
    bundle=response.operational_evidence
    if audit_mode is not None and (bundle is not None)!=(audit_mode=='enriched'):raise ValueError('Inconsistent Juniper evidence mode')
    if bundle and (not isinstance(bundle,JunosOperationalEvidenceV1) or bundle.operation_id!=response.operation_id):raise ValueError('Invalid Juniper observation transaction')
    capture_ids={c.capture_id for c in bundle.captures} if bundle else set()
    for finding, origin in zip(response.audit.findings, response.provenance.findings):
        if not set(finding.operational_sources)<=capture_ids:raise ValueError('Invalid Juniper observation source association')
        expected_sources=[]
        for evidence in finding.evidence:
            parts=evidence.json_pointer.split('/')
            if len(parts)!=4 or parts[1]!='facts' or parts[3]!='path':raise ValueError('Invalid Juniper evidence pointer')
            index=int(parts[2])
            if not 0<=index<len(document.facts) or evidence.observed_value!=' '.join(document.facts[index].path):raise ValueError('Invalid Juniper evidence value')
            fact=response.normalized['facts'][index]
            expected_sources.append({'configuration_path':fact['path'], 'source':fact['source']})
        if origin.get('sources') != expected_sources:raise ValueError('Invalid Juniper provenance source')
