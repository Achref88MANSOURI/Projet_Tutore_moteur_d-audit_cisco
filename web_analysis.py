"""One trusted analysis transaction; stdout carries only the public response.

No imported SourceMap/document is accepted. Seals remain in this process and
are verified before enrichment, not reconstructed from the stdout JSON.
"""
import contextlib
import json
import os
import sys
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr
from schemas.operational_evidence_v1 import OperationalEvidenceV1
from show_parsers.inputs import CaptureLimitExceeded, SupplementInput
from audit.models import AuditReport
from audit.diagnostics import ConfigurationDiagnostic, evaluate_configuration_diagnostics
from audit.resolvers.effective_configuration import EffectiveConfiguration
from audit.provenance import PublicProvenance, enrich_findings
from web_analysis_limits import MAX_REQUEST_BYTES, MAX_CONFIG_BYTES, MAX_RESPONSE_BYTES
from audit.resolvers.routing_common import RoutingResolution

from audit.catalog.xe17_loader import (BENCHMARK_ID, LEGACY_ID, BenchmarkMismatch, CISIOSXE17Catalog,
                                      XE17_PROFILE_NAME, XE17_SCOPE_ID)
from parser.run_all_source import SourceError, prepare

OUTPUT_LIMIT_EXIT = 3
BENCHMARK_MISMATCH_EXIT = 4
SOURCE_INPUT_EXIT = 5


class AnalysisInputError(ValueError):
    pass


class AnalysisInputTooLarge(AnalysisInputError):
    pass


class AnalysisOutputTooLarge(ValueError):
    pass


class AnalysisRequest(SupplementInput):
    model_config = ConfigDict(extra='forbid', frozen=True)
    configuration: StrictStr
    os_family: Literal['ios', 'iosxe'] = 'ios'
    benchmark: Literal['CIS_IOS15_V4_1_1', 'CIS_IOS_XE_17_V2_2_2'] | None = None
    profile_level: StrictInt = 2
    include_lower: StrictBool = True
    input_completeness: Literal['complete', 'partial', 'unknown'] = 'unknown'
    configuration_source: Literal['unknown', 'running_config_all'] = 'unknown'


class AnalysisResponse(BaseModel):
    model_config = ConfigDict(extra='forbid')
    normalized: dict
    audit: AuditReport
    provenance: PublicProvenance
    diagnostics: tuple[ConfigurationDiagnostic, ...] = ()
    routing_resolution: RoutingResolution | None = None
    operational_evidence: OperationalEvidenceV1 | None = Field(default=None, exclude_if=lambda v: v is None)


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
    try:
        request = AnalysisRequest.model_validate(payload)
        request.check_size()
        if request.profile_level not in (1, 2) or not request.configuration.strip() or '\x00' in request.configuration:
            raise AnalysisInputError('Invalid analysis request')
        configuration = request.configuration.removeprefix('\ufeff')
        if not configuration.strip():
            raise AnalysisInputError('Invalid analysis request')
        size = len(configuration.encode('utf-8'))
    except CaptureLimitExceeded:
        raise AnalysisInputTooLarge('Analysis input limit exceeded') from None
    except Exception:
        raise AnalysisInputError('Invalid analysis request') from None
    if size > MAX_CONFIG_BYTES:
        raise AnalysisInputTooLarge('Analysis input limit exceeded')
    from cis_operation import (CUMULATIVE_INCLUDE_LOWER, CUMULATIVE_PROFILE_LEVEL, check_benchmark_request,
                               resolve_configuration_source)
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


def validate_public_response(response, *, audit_mode=None, benchmark=None):
    """Structural checks on the authorized child's DTO, not MAC rehydration."""
    from schemas.router_contract_v1 import RouterContractV1
    from normalizer.common.contexts import at
    from normalizer.provenance import Quality
    bundle = response.operational_evidence
    capture_ids = {c.capture_id for c in bundle.captures} if bundle else set()
    for finding in response.audit.findings:
        if not set(finding.operational_sources) <= capture_ids:
            raise ValueError('Invalid operational finding source')
    if audit_mode is not None and (bundle is not None) != (audit_mode == 'enriched'):
        raise ValueError('Inconsistent operational response')
    if bundle is not None:
        from show_parsers.registry import REGISTRY
        if response.provenance.document_id and bundle.operation_id != response.provenance.document_id:
            raise ValueError('Inconsistent operational identity')
        for capture in bundle.captures:
            adapter = REGISTRY[capture.target.command]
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
    actual_benchmark = response.audit.profile.get('benchmark_id', LEGACY_ID)
    if actual_benchmark not in (LEGACY_ID, BENCHMARK_ID) or (benchmark is not None and actual_benchmark != benchmark):
        raise ValueError('Inconsistent CIS benchmark identity')
    if actual_benchmark == BENCHMARK_ID:
        controls = CISIOSXE17Catalog().controls
        report = response.audit
        expected = {'EXECUTED': 51, 'NO_EVALUATOR': 0, 'MANUAL': 33}
        if (bundle is not None or scope is None or scope.scope_id != XE17_SCOPE_ID or
                scope.platform_family != 'iosxe' or scope.excluded_controls or
                (scope.catalog_controls, scope.eligible_controls, scope.evaluator_controls,
                 scope.executed_controls, scope.unevaluated_automatic_controls, scope.manual_controls) != (84, 84, 51, 51, 0, 33) or
                report.profile.get('name') != XE17_PROFILE_NAME or report.profile.get('benchmark_version') != '2.2.2' or
                report.profile.get('cumulative') is not True or report.profile.get('cis_enabled') is not True or
                report.profile.get('level_1_enabled') is not True or report.profile.get('level_2_enabled') is not True or
                report.profile.get('eligible_level_1_controls') != 75 or report.profile.get('eligible_level_2_controls') != 9 or
                report.execution_counts != expected or len(report.findings) != len(controls) or
                any(f.check_id != 'CIS-' + c['id'] or f.title != c['title'] or
                    f.execution_status != ('MANUAL' if c['assessment'] == 'Manual' else 'EXECUTED') or
                    (f.execution_status == 'MANUAL' and f.status.value != 'NEEDS_REVIEW')
                    for f, c in zip(report.findings, controls)) or
                any(report.counts.get(status) != sum(f.status.value == status for f in report.findings)
                    for status in ('PASS', 'FAIL', 'NEEDS_REVIEW', 'NOT_APPLICABLE'))):
            raise ValueError('Inconsistent XE17 audit scope')
        if response.routing_resolution is not None and (
                response.routing_resolution.platform_family != scope.platform_family or
                response.routing_resolution.input_completeness != scope.input_completeness):
            raise ValueError('Inconsistent routing audit qualification')
        profile = report.profile
        if (profile.get('configuration_source') != 'running_config_all'
                or profile.get('source_origin') not in ('command_echo', 'declared_only')
                or profile.get('source_completeness') != scope.input_completeness
                or profile.get('source_default_origin') != 'not_distinguished'
                or (profile['source_origin'] == 'declared_only' and scope.input_completeness == 'complete')):
            raise ValueError('Inconsistent run-all source qualification')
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
                                       _evidence_sink=facts, _terminal_inventory=request.audit_mode == 'enriched')
    document_id = result.document_id
    report, context, observation = analyze_transaction(
        result, facts, os_family=request.os_family, input_completeness=request.input_completeness,
        supplement=request, benchmark=request.benchmark)
    if source is not None:
        report = report.model_copy(update={'profile': {**report.profile, **source.profile()}})
    kwargs = {} if provenance_max_bytes is None else {'max_bytes': provenance_max_bytes}
    proof = enrich_findings(result, report, document_id=document_id, **kwargs)
    diagnostics = evaluate_configuration_diagnostics(
        result.normalized,
        context=EffectiveConfiguration.build(
            result.normalized, input_completeness=request.input_completeness,
            platform_family=request.os_family, evidence=context, operation_id=context.operation_id),
    )
    return AnalysisResponse(normalized=result.normalized, audit=report, provenance=proof,
                            diagnostics=diagnostics, operational_evidence=observation,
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
    except Exception:
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
