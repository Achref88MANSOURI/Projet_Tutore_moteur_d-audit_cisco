"""Local CIS analysis with optional operational evidence in the same transaction."""
import contextlib
import io
from datetime import datetime, timezone
from threading import RLock
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field
from schemas.operational_evidence_v1 import OperationalEvidenceV1
from show_parsers.inputs import SupplementInput
from show_parsers.transaction import OperationalTransaction
from audit.models import AuditReport
from audit.catalog.xe17_loader import BENCHMARK_ID, LEGACY_ID, BenchmarkMismatch
from parser.run_all_source import SourceError, prepare
from audit.diagnostics import ConfigurationDiagnostic, evaluate_configuration_diagnostics
from audit.configuration_facts import ConfigurationEvidence, ConfigurationFacts
from audit.resolvers.routing_common import RoutingResolution

_OPERATION_LOCK = RLock()
CUMULATIVE_PROFILE_LEVEL = 2
CUMULATIVE_INCLUDE_LOWER = True
CUMULATIVE_PROFILE_NAME = 'CIS Level 1 + Level 2'


class ConfigurationAnalysis(BaseModel):
    model_config = ConfigDict(extra='forbid')
    normalized: dict
    audit: AuditReport
    provenance: dict
    configuration_evidence: ConfigurationEvidence
    proof_basis: dict[str, Literal['PROVEN_BY_CONFIG', 'NOT_DEMONSTRATED']]
    diagnostics: tuple[ConfigurationDiagnostic, ...] = ()
    routing_resolution: RoutingResolution | None = None
    operational_evidence: OperationalEvidenceV1 | None = Field(default=None, exclude_if=lambda v: v is None)


def check_benchmark_request(benchmark, os_family, audit_mode):
    if benchmark not in (None, LEGACY_ID, BENCHMARK_ID):
        raise ValueError('Unsupported CIS benchmark')
    if benchmark == LEGACY_ID and os_family == 'iosxe':
        raise BenchmarkMismatch('CIS IOS 15 exige la famille Cisco IOS.')
    if benchmark == BENCHMARK_ID and (os_family != 'iosxe' or audit_mode != 'configuration_only'):
        raise BenchmarkMismatch('CIS XE 17 exige la famille IOS XE et le mode configuration seule.')


def resolve_configuration_source(benchmark, source):
    if source not in ('unknown', 'running_config_all'):
        raise SourceError('Unknown configuration source')
    if benchmark == BENCHMARK_ID:
        return 'running_config_all'
    if source != 'unknown':
        raise SourceError('Running-config all source requires the XE17 benchmark')
    return source


def analyze_transaction(result, facts, *, os_family, input_completeness, supplement, benchmark=None,
                        profile_level=2, include_lower=True):
    """Trusted producers only: seal facts from the same normalization operation.

    No serialized fact or sidecar is accepted by either HTTP request schema.
    A degraded SourceMap does not change the normalized configuration facts.
    """
    from audit.cis import audit_cis_normalized
    check_benchmark_request(benchmark, os_family, supplement.audit_mode)
    context = ConfigurationEvidence._create(
        result.normalized, operation_id=result.document_id or uuid4().hex,
        declared_os_family=os_family, received_at=datetime.now(timezone.utc),
        facts=ConfigurationFacts(**facts))
    transaction = None
    reasons = None
    detail_requests = set()
    if supplement.audit_mode == 'enriched':
        transaction = OperationalTransaction.from_raw(result.normalized, context, supplement)
        reasons = {}
    report = audit_cis_normalized(
        result.normalized, profile_level=profile_level if benchmark == BENCHMARK_ID else CUMULATIVE_PROFILE_LEVEL,
        include_lower=include_lower if benchmark == BENCHMARK_ID else CUMULATIVE_INCLUDE_LOWER, benchmark=benchmark,
        evidence=context, evidence_operation_id=context.operation_id,
        input_completeness=input_completeness, platform_family=os_family, _reason_codes=reasons,
        _operational_transaction=transaction, _tty_detail_requests=detail_requests)
    observation = None
    if transaction is not None:
        from show_parsers.needs import evidence_needs
        observation = transaction.project(result.normalized, context.operation_id)
        needs = evidence_needs(report, observation.security_context, reasons, detail_requests,
                               captures=observation.captures, document=result.normalized)
        observation = observation.model_copy(update={'needs': needs})
    return report, context, observation


def analyze(text, *, os_family='ios', official=True, profile_level=2, include_lower=True,
            input_completeness='unknown', audit_mode='configuration_only', show_outputs=(), security_context=None,
            benchmark=None, configuration_source='unknown'):
    if (type(profile_level) is not int or profile_level not in (1, 2) or type(include_lower) is not bool
            or input_completeness not in ('complete', 'partial', 'unknown')):
        raise ValueError('Invalid audit profile')
    check_benchmark_request(benchmark, os_family, audit_mode)
    configuration_source = resolve_configuration_source(benchmark, configuration_source)
    from cli import normalize_with_provenance
    from audit.provenance import enrich_findings
    from audit.resolvers.routing import resolve_routing
    from audit.resolvers.effective_configuration import EffectiveConfiguration

    try:
        supplement = SupplementInput(audit_mode=audit_mode, show_outputs=show_outputs, security_context=security_context)
        supplement.check_size()
        source = None
        if configuration_source == 'running_config_all':
            source = prepare(text, os_family=os_family, requested=input_completeness)
            text, input_completeness = source.text, source.completeness
        # Match the trusted worker's policy: library diagnostics never publish CLI.
        with _OPERATION_LOCK, contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            facts = {}
            result = normalize_with_provenance(
                text, os_family=os_family, official=official, _evidence_sink=facts,
                _terminal_inventory=supplement.audit_mode == 'enriched')
            report, context, observation = analyze_transaction(
                result, facts, os_family=os_family, input_completeness=input_completeness, supplement=supplement,
                benchmark=benchmark, profile_level=profile_level, include_lower=include_lower)
            if source is not None:
                report = report.model_copy(update={'profile': {**report.profile, **source.profile()}})
            enriched = enrich_findings(result, report, document_id=result.document_id)
            basis = {cid: 'NOT_DEMONSTRATED' for cid in ('1.5.2', '1.5.3')}
            for finding in report.findings:
                cid = finding.check_id.removeprefix('CIS-')
                if cid in ('1.5.2', '1.5.3') and finding.status.value == 'FAIL':
                    basis[cid] = 'PROVEN_BY_CONFIG'
            return ConfigurationAnalysis(
                normalized=result.normalized, audit=report, operational_evidence=observation,
                provenance=enriched.model_dump(mode='json'),
                configuration_evidence=context, proof_basis=basis,
                diagnostics=evaluate_configuration_diagnostics(
                    result.normalized, EffectiveConfiguration.build(
                        result.normalized, input_completeness=input_completeness,
                        platform_family=os_family, evidence=context,
                        operation_id=context.operation_id)),
                routing_resolution=resolve_routing(result.normalized, input_completeness=input_completeness,
                                                   platform_family=os_family))
    except (BenchmarkMismatch, SourceError):
        raise
    except Exception:
        raise ValueError('Configuration analysis failed') from None
