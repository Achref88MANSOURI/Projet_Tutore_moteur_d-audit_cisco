"""One trusted analysis transaction; stdout carries only the public response.

No imported SourceMap/document is accepted. Seals remain in this process and
are verified before enrichment, not reconstructed from the stdout JSON.
"""
import contextlib
import json
import os
import re
import sys
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr
from schemas.operational_evidence_v1 import EvidenceNeed, OperationalEvidenceV1, RELEVANT_FIELDS
from show_parsers.inputs import CaptureLimitExceeded, SupplementInput
from show_parsers.xe17_inputs import XE17Supplement
from audit.models import AuditReport
from schemas.ios15_policy import ContextualPolicy, SecurityPolicy
from normalizer.provenance import ProvenanceError
from audit.configuration_facts import CoverageDiagnostics
from show_parsers.transaction import ContextError
from audit.diagnostics import ConfigurationDiagnostic, evaluate_configuration_diagnostics
from audit.resolvers.effective_configuration import EffectiveConfiguration
from audit.provenance import PublicProvenance, enrich_findings
from web_analysis_limits import MAX_REQUEST_BYTES, MAX_CONFIG_BYTES, MAX_RESPONSE_BYTES
from audit.resolvers.routing_common import RoutingResolution

from audit.catalog.xe17_loader import (BENCHMARK_ID, LEGACY_ID, BenchmarkMismatch, CISIOSXE17Catalog,
                                      XE17_PROFILE_NAME, XE17_SCOPE_ID, XE17_ENRICHED_SCOPE_ID)
from parser.run_all_source import SourceError, prepare
from juniper import BENCHMARK_ID as JUNIPER_ID
from juniper.operation import JunosRequest, JunosProvenance
from juniper.operational import JunosOperationalEvidenceV1
from juniper.parser import JunosParseError

OUTPUT_LIMIT_EXIT = 3
BENCHMARK_MISMATCH_EXIT = 4
SOURCE_INPUT_EXIT = 5
JUNIPER_INPUT_EXIT = 6
CONTEXT_INPUT_EXIT = 7


class AnalysisInputError(ValueError):
    pass


class AnalysisInputTooLarge(AnalysisInputError):
    pass


class AnalysisOutputTooLarge(ValueError):
    pass


class AnalysisParameters(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True)
    configuration: StrictStr
    os_family: Literal['ios', 'iosxe'] = 'ios'
    benchmark: Literal['CIS_IOS15_V4_1_1', 'CIS_IOS_XE_17_V2_2_2'] | None = None
    profile_level: StrictInt = 2
    include_lower: StrictBool = True
    input_completeness: Literal['complete', 'partial', 'unknown'] = 'unknown'
    configuration_source: Literal['unknown', 'running_config_all'] = 'unknown'
    include_coverage_diagnostics: StrictBool = False


class AnalysisRequest(SupplementInput, AnalysisParameters):
    security_policy: SecurityPolicy | None = Field(default=None, exclude_if=lambda v: v is None)


class XE17AnalysisRequest(XE17Supplement, AnalysisParameters):
    pass


class AnalysisResponse(BaseModel):
    model_config = ConfigDict(extra='forbid')
    normalized: dict
    audit: AuditReport
    contextual_policy: ContextualPolicy | None = Field(default=None, exclude_if=lambda v: v is None)
    provenance: PublicProvenance | JunosProvenance
    diagnostics: tuple[ConfigurationDiagnostic, ...] = ()
    routing_resolution: RoutingResolution | None = None
    operational_evidence: OperationalEvidenceV1 | JunosOperationalEvidenceV1 | None = Field(default=None, exclude_if=lambda v: v is None)
    configured_audit: AuditReport | None = Field(default=None, exclude_if=lambda v: v is None)
    evidence_needs: tuple[EvidenceNeed, ...] | None = Field(default=None, max_length=128, exclude_if=lambda v: v is None)
    operation_id: StrictStr | None = Field(default=None, pattern=r'^[0-9a-f]{32}$', exclude_if=lambda v: v is None)
    coverage_diagnostics: CoverageDiagnostics | None = Field(default=None, exclude_if=lambda v: v is None)


def decode_request(data):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise AnalysisInputError('Invalid analysis request')
            result[key] = value
        return result
    def constant(_):
        raise AnalysisInputError('Invalid analysis request')
    try:
        return json.loads(data, object_pairs_hook=pairs, parse_constant=constant)
    except Exception:
        raise AnalysisInputError('Invalid analysis request') from None


def validate_request(payload):
    if isinstance(payload,dict) and (payload.get('os_family')=='junos' or payload.get('benchmark')==JUNIPER_ID):
        try:
            request=JunosRequest.model_validate(payload);request.check_size()
            return request
        except Exception:
            raise AnalysisInputError('Invalid Junos analysis request') from None
    try:
        request_type = XE17AnalysisRequest if isinstance(payload, dict) and payload.get('benchmark') == BENCHMARK_ID else AnalysisRequest
        request = request_type.model_validate(payload)
        request.check_size()
        if request.profile_level not in (1, 2) or not request.configuration.strip() or '\x00' in request.configuration:
            raise AnalysisInputError('Invalid analysis request')
        configuration = request.configuration.removeprefix('\ufeff')
        if not configuration.strip():
            raise AnalysisInputError('Invalid analysis request')
        if 'security_policy' in payload:
            if (request.os_family != 'ios' or request.benchmark not in (None, LEGACY_ID)
                    or request.audit_mode != 'enriched' or request.security_policy is None):
                raise AnalysisInputError('IOS 15 enriched mode required')
            request.security_policy.bind(configuration, request.security_context)
        size = len(configuration.encode('utf-8'))
    except CaptureLimitExceeded:
        raise AnalysisInputTooLarge('Analysis input limit exceeded') from None
    except Exception:
        raise AnalysisInputError('Invalid analysis request') from None
    if size > MAX_CONFIG_BYTES:
        raise AnalysisInputTooLarge('Analysis input limit exceeded')
    from cis_operation import (CUMULATIVE_INCLUDE_LOWER, CUMULATIVE_PROFILE_LEVEL, check_benchmark_request,
                               resolve_configuration_source)
    from platforms import identify
    detected = identify(request.configuration)
    if detected == 'junos':
        raise AnalysisInputError('Junos configuration requires the Juniper platform and benchmark')
    if detected == 'nokia_sros':
        raise AnalysisInputError('Nokia configuration requires the Nokia platform and DISA STIG profile')
    check_benchmark_request(request.benchmark, request.os_family, request.audit_mode)
    try:
        source = resolve_configuration_source(request.benchmark, request.configuration_source)
    except SourceError:
        raise AnalysisInputError('Invalid configuration source') from None
    return request.model_copy(update={
        'configuration': configuration,
        'configuration_source': source,
        'profile_level': CUMULATIVE_PROFILE_LEVEL,
        'include_lower': CUMULATIVE_INCLUDE_LOWER,
    })


def _validate_xe17_report(report, controls, scope_id):
    scope, profile = report.scope, report.profile
    if (scope is None or scope.scope_id != scope_id or scope.platform_family != 'iosxe' or scope.excluded_controls
            or (scope.catalog_controls, scope.eligible_controls, scope.evaluator_controls, scope.executed_controls,
                scope.unevaluated_automatic_controls, scope.manual_controls) != (84, 84, 51, 51, 0, 33)
            or profile.get('benchmark_id') != BENCHMARK_ID or profile.get('name') != XE17_PROFILE_NAME
            or profile.get('benchmark_version') != '2.2.2'
            or not isinstance(profile.get('analysis_revision'), str)
            or not re.fullmatch(r'sha256:[0-9a-f]{64}', profile['analysis_revision'])
            or any(profile.get(flag) is not True for flag in ('cumulative', 'cis_enabled', 'level_1_enabled', 'level_2_enabled'))
            or (profile.get('eligible_level_1_controls'), profile.get('eligible_level_2_controls')) != (75, 9)
            or report.execution_counts != {'EXECUTED': 51, 'NO_EVALUATOR': 0, 'MANUAL': 33}
            or len(report.findings) != len(controls)
            or any(f.check_id != 'CIS-' + c['id'] or f.title != c['title'] or
                   f.execution_status != ('MANUAL' if c['assessment'] == 'Manual' else 'EXECUTED') or
                   (f.execution_status == 'MANUAL' and f.status.value != 'NEEDS_REVIEW') or
                   (f.review_reason is not None and f.status.value != 'NEEDS_REVIEW')
                   for f, c in zip(report.findings, controls))
            or report.counts != {status: sum(f.status.value == status for f in report.findings) for status in
                                 ('PASS', 'FAIL', 'NEEDS_REVIEW', 'NOT_APPLICABLE')}):
        raise ValueError('Inconsistent XE17 audit scope')
    if (profile.get('configuration_source') != 'running_config_all'
            or profile.get('source_origin') not in ('command_echo', 'declared_only')
            or profile.get('source_completeness') != scope.input_completeness
            or profile.get('source_default_origin') != 'not_distinguished'
            or (profile['source_origin'] == 'declared_only' and scope.input_completeness == 'complete')):
        raise ValueError('Inconsistent run-all source qualification')
    for finding in report.findings:
        result = finding.technical_result
        if result is None:
            continue
        if (finding.execution_status != 'MANUAL' or result.evidence != finding.evidence
                or not set(result.operational_sources) <= set(finding.operational_sources)
                or (result.status.value == 'NOT_APPLICABLE') != (result.applicability == 'NOT_APPLICABLE')
                or result.status.value in ('PASS', 'FAIL') and result.applicability != 'APPLICABLE'
                or (result.source == 'configuration') != (not result.operational_sources)):
            raise ValueError('Inconsistent XE17 manual technical result')


def _validate_xe17_response(response):
    from audit.resolvers.xe17_local import FIELD_WITNESSES, _same_release, _usable
    from show_parsers.registry import XE17_REGISTRY
    from show_parsers.xe17_needs import DECISION_FIELDS, MANUAL_FIELDS

    controls = CISIOSXE17Catalog().controls
    report, bundle = response.audit, response.operational_evidence
    _validate_xe17_report(report, controls, XE17_ENRICHED_SCOPE_ID if bundle is not None else XE17_SCOPE_ID)
    captures_by_target = {}
    if bundle is None:
        if response.evidence_needs is None or response.operation_id is not None or response.configured_audit is not None:
            raise ValueError('Invalid configured XE17 response')
        needs = response.evidence_needs
    else:
        if (response.operation_id != bundle.operation_id or response.configured_audit is None
                or response.evidence_needs is not None
                or any(value is not None for value in bundle.security_context.model_dump().values())):
            raise ValueError('Inconsistent XE17 operation')
        base = response.configured_audit
        _validate_xe17_report(base, controls, XE17_SCOPE_ID)
        if base.profile != report.profile:
            raise ValueError('Inconsistent configured XE17 profile')
        captures = {c.capture_id: c for c in bundle.captures}
        captures_by_target = {capture.target: capture for capture in bundle.captures}
        for old, new in zip(base.findings, report.findings):
            if (old.evidence != new.evidence or old.references != new.references
                    or old.severity != new.severity or old.recommendation != new.recommendation
                    or old.operational_sources
                    or (old != new and not new.operational_sources)
                    or (old.status.value != 'NEEDS_REVIEW' and new.status not in (old.status, 'NEEDS_REVIEW'))):
                raise ValueError('Invalid XE17 finding transition')
            if not new.operational_sources:
                continue
            sources = [captures[cid] for cid in new.operational_sources]
            versions = [c for c in sources if c.target.command == 'show version']
            if (len(sources) < 2 or len(versions) != 1 or not _usable(versions[0])
                    or versions[0].result.value('os_family') != 'iosxe'
                    or not _same_release(response.normalized['device'].get('software_version'),
                                         versions[0].result.value('version'))
                    or any(not _usable(c, witness=c.target.command in FIELD_WITNESSES) for c in sources)):
                raise ValueError('Unqualified XE17 finding sources')
        needs = bundle.needs
    unresolved = {f.check_id.removeprefix('CIS-') for f in report.findings if f.status.value == 'NEEDS_REVIEW'}
    seen = set()
    for need in needs:
        if not set(need.controls) <= unresolved:
            raise ValueError('XE17 evidence request outside the current reviews')
        if need.target is None:
            continue
        command = need.target.command
        fields = DECISION_FIELDS.get(command, MANUAL_FIELDS.get(command, ()))
        if (need.target in seen or XE17_REGISTRY.get(command) is None
                or not set(need.required_fields) <= set(fields) & set(RELEVANT_FIELDS[command])):
            raise ValueError('Invalid XE17 capture request')
        if need.condition == 'qualify_existing_inventory':
            capture = captures_by_target.get(need.target)
            if (not capture or not _usable(capture, witness=True) or not capture.result.exhaustive
                    or capture.qualified_completeness == 'complete'
                    or any(capture.result.value(field) is None for field in need.required_fields)):
                raise ValueError('Invalid XE17 inventory qualification request')
        seen.add(need.target)


def validate_public_response(response, *, audit_mode=None, benchmark=None, policy_request=None):
    """Structural checks on the authorized child's DTO, not MAC rehydration."""
    if getattr(response, 'contextual_policy', None) is not None or policy_request is not None:
        from audit.ios15_policy import verify
        verify(response, policy_request)
    if response.audit.profile.get('benchmark_id')==JUNIPER_ID:
        from juniper.operation import validate_response
        return validate_response(response,audit_mode=audit_mode,benchmark=benchmark)
    from schemas.router_contract_v1 import RouterContractV1
    from normalizer.common.contexts import at
    from normalizer.provenance import Quality
    actual_benchmark = response.audit.profile.get('benchmark_id', LEGACY_ID)
    if actual_benchmark not in (LEGACY_ID, BENCHMARK_ID) or (benchmark is not None and actual_benchmark != benchmark):
        raise ValueError('Inconsistent CIS benchmark identity')
    bundle = response.operational_evidence
    capture_ids = {c.capture_id for c in bundle.captures} if bundle else set()
    for finding in response.audit.findings:
        if not set(finding.operational_sources) <= capture_ids:
            raise ValueError('Invalid operational finding source')
    if audit_mode is not None and (bundle is not None) != (audit_mode == 'enriched'):
        raise ValueError('Inconsistent operational response')
    if bundle is not None:
        from show_parsers.registry import REGISTRY, XE17_REGISTRY
        registry = XE17_REGISTRY if actual_benchmark == BENCHMARK_ID else REGISTRY
        if response.provenance.document_id and bundle.operation_id != response.provenance.document_id:
            raise ValueError('Inconsistent operational identity')
        for capture in bundle.captures:
            if capture.target.command not in registry:
                raise ValueError('Unknown operational command')
            adapter = registry[capture.target.command]
            if capture.parser != 'common-preflight-v1' and (adapter is None or capture.parser != adapter.version):
                raise ValueError('Unknown operational parser')
    if response.routing_resolution is not None:
        from audit.resolvers.routing import resolve_routing
        if response.routing_resolution != resolve_routing(
                response.normalized,
                input_completeness=response.routing_resolution.input_completeness,
                platform_family=response.routing_resolution.platform_family):
            raise ValueError('Inconsistent routing resolution')
    if RouterContractV1.model_validate(response.normalized).model_dump(mode='json') != response.normalized:
        raise ValueError('Noncanonical analysis response')
    diagnostic_ids = [item.diagnostic_id for item in response.diagnostics]
    if len(diagnostic_ids) != len(set(diagnostic_ids)):
        raise ValueError('Duplicate configuration diagnostic')
    for diagnostic in response.diagnostics:
        for evidence in diagnostic.evidence:
            if any(token in evidence.json_pointer.lower() for token in ('secret', 'credential', 'password')):
                raise ValueError('Sensitive diagnostic evidence pointer')
            if at(response.normalized, evidence.json_pointer) != evidence.observed_value:
                raise ValueError('Invalid diagnostic evidence pointer')
    scope = response.audit.scope
    if actual_benchmark == BENCHMARK_ID:
        _validate_xe17_response(response)
        if response.routing_resolution is not None and (
                response.routing_resolution.platform_family != scope.platform_family or
                response.routing_resolution.input_completeness != scope.input_completeness):
            raise ValueError('Inconsistent routing audit qualification')
    elif response.audit.profile.get('cis_enabled'):
        from cis_operation import CUMULATIVE_PROFILE_NAME
        if scope is None:
            raise ValueError('Missing configuration audit scope')
        if (response.audit.profile.get('name') != CUMULATIVE_PROFILE_NAME
                or response.audit.profile.get('cumulative') is not True
                or response.audit.profile.get('level_1_enabled') is not True
                or response.audit.profile.get('level_2_enabled') is not True
                or response.audit.profile.get('eligible_level_1_controls') != (53 if bundle is not None else 51)
                or response.audit.profile.get('eligible_level_2_controls') != 37
                or scope.catalog_controls != 90 or scope.eligible_controls != (90 if bundle is not None else 88)):
            raise ValueError('Non-cumulative CIS audit profile')
        if bundle is not None and scope.platform_family == 'ios':
            from show_parsers.needs import validate_ios_needs
            validate_ios_needs(response.audit, bundle, response.normalized)
        excluded_ids = {'CIS-' + c.control_id for c in scope.excluded_controls}
        if (scope.scope_id != ('CIS_IOS15_V4_1_1_ENRICHED' if bundle else 'CIS_IOS15_V4_1_1_RUNNING_CONFIG')
                or excluded_ids != (set() if bundle else {'CIS-1.5.1', 'CIS-2.1.1.1.3'})):
            raise ValueError('Inconsistent CIS eligibility policy')
        if (scope.catalog_controls != scope.eligible_controls + len(excluded_ids)
                or scope.eligible_controls != len(response.audit.findings)
                or scope.evaluator_controls != (87 if bundle else 85)
                or scope.executed_controls != scope.evaluator_controls
                or scope.manual_controls != 3 or scope.unevaluated_automatic_controls != 0
                or any(f.check_id in excluded_ids for f in response.audit.findings)
                or len(excluded_ids) != len(scope.excluded_controls)
                or scope.executed_controls != response.audit.execution_counts.get('EXECUTED', 0)
                or scope.unevaluated_automatic_controls != response.audit.execution_counts.get('NO_EVALUATOR', 0)
                or scope.manual_controls != response.audit.execution_counts.get('MANUAL', 0)
                or any(response.audit.counts.get(s) != sum(f.status.value == s for f in response.audit.findings)
                       for s in ('PASS','FAIL','NEEDS_REVIEW','NOT_APPLICABLE'))):
            raise ValueError('Inconsistent configuration audit scope')
        if (response.routing_resolution is not None and
                (scope.input_completeness != response.routing_resolution.input_completeness or
                 scope.platform_family != response.routing_resolution.platform_family)):
            raise ValueError('Inconsistent routing audit qualification')
    proof = response.provenance
    if len(proof.findings) != len(response.audit.findings):
        raise ValueError('Invalid public evidence association')
    if proof.state == 'DEGRADED' and (proof.source_lines or proof.document_id is not None):
        raise ValueError('Invalid degraded provenance')
    if proof.state == 'AVAILABLE' and not proof.document_id:
        raise ValueError('Missing operation identity')
    if any(line.number != i for i, line in enumerate(proof.source_lines, 1)):
        raise ValueError('Invalid source positions')
    for trace, finding in zip(proof.findings, response.audit.findings):
        if trace.check_id != finding.check_id or len(trace.evidence) != len(finding.evidence):
            raise ValueError('Invalid public finding association')
        for i, (origin, evidence) in enumerate(zip(trace.evidence, finding.evidence)):
            if origin.evidence_index != i or origin.json_pointer != evidence.json_pointer:
                raise ValueError('Invalid public evidence pointer')
            if origin.quality == Quality.CONTEXTUAL and origin.commands:
                raise ValueError('Collective evidence cannot highlight commands')
            for link in (origin, *origin.related):
                if link.quality == Quality.EXACT and (not link.commands or at(response.normalized, link.json_pointer) is None):
                    raise ValueError('Invalid public exact evidence')
                for command in link.commands:
                    if (not 1 <= command.source_line <= len(proof.source_lines)
                            or proof.source_lines[command.source_line - 1].masked != (command.redacted is True)
                            or command.redacted is True and link.quality != Quality.PARTIAL
                            or any(not 1 <= n < command.source_line for n in command.context_lines)):
                        raise ValueError('Invalid public command origin')


def analyze_request(payload, *, official=True, provenance_limits=None, provenance_max_bytes=None):
    """Internal worker function; test quota overrides are never HTTP options."""
    if isinstance(payload,dict) and (payload.get('os_family')=='junos' or payload.get('benchmark')==JUNIPER_ID):
        validate_request(payload)
        from juniper.operation import analyze_request as analyze_junos
        return analyze_junos(payload)
    from cli import normalize_with_provenance
    from cis_operation import analyze_transaction
    from audit.resolvers.routing import resolve_routing
    request = validate_request(payload)
    source = None
    if request.configuration_source == 'running_config_all':
        source = prepare(request.configuration, os_family=request.os_family, requested=request.input_completeness)
        request = request.model_copy(update={'configuration': source.text, 'input_completeness': source.completeness})
    facts = {}
    result = normalize_with_provenance(request.configuration, os_family=request.os_family, official=official,
                                       limits=provenance_limits, on_provenance_error='unavailable',
                                       _evidence_sink=facts, _terminal_inventory=request.audit_mode == 'enriched'
                                       and request.benchmark != BENCHMARK_ID)
    document_id = result.document_id
    outcome = analyze_transaction(
        result, facts, os_family=request.os_family, input_completeness=request.input_completeness,
        supplement=request, benchmark=request.benchmark, source=source, source_text=request.configuration)
    report, context = outcome.report, outcome.configuration
    kwargs = {} if provenance_max_bytes is None else {'max_bytes': provenance_max_bytes}
    proof = enrich_findings(result, report, document_id=document_id, **kwargs)
    diagnostics = evaluate_configuration_diagnostics(
        result.normalized,
        context=EffectiveConfiguration.build(
            result.normalized, input_completeness=request.input_completeness,
            platform_family=request.os_family, evidence=context, operation_id=context.operation_id),
    )
    supplemental = None
    if getattr(request, 'security_policy', None) is not None:
        from audit.ios15_policy import produce
        supplemental = produce(request.configuration, result.normalized, request.security_policy, outcome)
    return AnalysisResponse(normalized=result.normalized, audit=report, provenance=proof,
                            contextual_policy=supplemental,
                            diagnostics=diagnostics, operational_evidence=outcome.observation,
                            configured_audit=outcome.configured_audit, evidence_needs=outcome.evidence_needs,
                            coverage_diagnostics=context.diagnostics() if request.include_coverage_diagnostics
                            and request.benchmark == BENCHMARK_ID else None,
                            operation_id=context.operation_id if outcome.configured_audit is not None else None,
                            routing_resolution=resolve_routing(
                                result.normalized, input_completeness=request.input_completeness,
                                platform_family=request.os_family))


def main():
    try:
        raw = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
        if len(raw) > MAX_REQUEST_BYTES:
            return OUTPUT_LIMIT_EXIT
        payload = decode_request(raw.decode('utf-8'))
        # Library diagnostics must not corrupt stdout or disclose source data.
        # os.devnull is a device, not persistent storage of imported configs.
        with open(os.devnull, 'w', encoding='utf-8') as sink:
            with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
                response = analyze_request(payload)
        encoded = response.model_dump_json().encode('utf-8')
        if len(encoded) > MAX_RESPONSE_BYTES:
            return OUTPUT_LIMIT_EXIT
        sys.stdout.buffer.write(encoded)
        return 0
    except BenchmarkMismatch:
        return BENCHMARK_MISMATCH_EXIT
    except SourceError:
        return SOURCE_INPUT_EXIT
    except (ContextError, AnalysisInputError):
        return CONTEXT_INPUT_EXIT
    except ProvenanceError:
        return CONTEXT_INPUT_EXIT if isinstance(payload, dict) and 'security_policy' in payload else 1
    except JunosParseError:
        return JUNIPER_INPUT_EXIT
    except Exception:
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
