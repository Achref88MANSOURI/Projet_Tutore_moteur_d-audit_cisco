"""Private operation-bound projection, constructed exclusively from raw inputs."""
from dataclasses import dataclass, field
import hashlib
import hmac
import secrets

from audit.configuration_facts import ConfigurationEvidence
from pydantic import ValidationError
from schemas.operational_evidence_v1 import OperationalEvidenceV1, OperationalPointer, SecurityContext, RSAKeyObservation
from .inputs import SupplementInput
from .needs import evidence_needs
from .preflight import normalize_captures


class ContextError(ValueError):
    """Invalid user selections. Never echo a supplied name or configuration."""


def bind_context(document, context, source_text, completeness):
    # A correlation key only. Proof still comes from the sealed producer.
    snapshot = hashlib.sha256(source_text.encode('utf-8')).hexdigest()
    if context.snapshot_id is not None and context.snapshot_id != snapshot:
        raise ContextError('Stale security context')
    interfaces = document.get('interfaces') or ()
    selected = set(context.external_interfaces or ()) | set(context.high_risk_interfaces or ())
    # Preserve the historical transport of opaque hints on an unknown source
    # without any inventory. These hints cannot participate in a verdict.
    if selected and not interfaces and completeness == 'unknown' and context.snapshot_id is None and (
            context.interface_classification_complete is None):
        return context
    if selected or context.interface_classification_complete is not None:
        if not context.snapshot_id:
            raise ContextError('A bound interface inventory is required')
        names = [row['name'] for row in interfaces]
        canonical = {''.join(name.split()).casefold() for name in names}
        if not names or len(canonical) != len(names) or not selected.issubset(names):
            raise ContextError('Unknown or ambiguous interface')
    return context.model_copy(update={'snapshot_id': snapshot})


@dataclass(frozen=True, repr=False)
class OperationalTransaction:
    _configuration: ConfigurationEvidence
    _observations: OperationalEvidenceV1
    _key: bytes = field(repr=False)
    _mac: bytes = field(repr=False)

    @classmethod
    def from_raw(cls, document, configuration, request: SupplementInput, report=None, reason_codes=None, *, registry=None,
                 source_text=None, completeness='unknown'):
        if not isinstance(configuration, ConfigurationEvidence) or not configuration.valid_for(
                document, operation_id=configuration.operation_id):
            raise ValueError('Invalid configuration transaction')
        if registry is not None:
            from .registry import XE17_REGISTRY
            from .xe17_inputs import XE17Supplement
            if (registry is not XE17_REGISTRY or not isinstance(request, XE17Supplement)
                    or request.audit_mode != 'enriched'
                    or configuration.declared_os_family != 'iosxe' or report is not None or reason_codes is not None):
                raise ValueError('Invalid XE17 observation registry')
        request.check_size()
        context = request.security_context or SecurityContext()
        if configuration.declared_os_family != 'ios' and request.security_context is not None:
            raise ContextError('IOS context requires IOS')
        if configuration.declared_os_family == 'ios':
            if source_text is not None:
                context = bind_context(document, context, source_text, completeness)
            elif context.snapshot_id or context.interface_classification_complete is not None or (
                    context.external_interfaces or context.high_risk_interfaces):
                raise ContextError('Missing configuration snapshot')
        hostname = document.get('system', {}).get('identity', {}).get('hostname')
        bundle = OperationalEvidenceV1(
            operation_id=configuration.operation_id, security_context=context,
            captures=normalize_captures(request.show_outputs, hostname, registry=registry),
            needs=evidence_needs(report, context, reason_codes, document=document) if report is not None else ())
        key = secrets.token_bytes(32)
        return cls(configuration, bundle, key, hmac.digest(key, bundle.model_dump_json().encode(), 'sha256'))

    def project(self, document, operation_id):
        if (self._observations.operation_id != operation_id
                or not self._configuration.valid_for(document, operation_id=operation_id)
                or not hmac.compare_digest(self._mac, hmac.digest(
                    self._key, self._observations.model_dump_json().encode(), 'sha256'))):
            raise ValueError('Invalid operational transaction')
        return self._observations

    def validates_pointer(self, document, operation_id, pointer: OperationalPointer):
        bundle = self.project(document, operation_id)
        try:
            pointer = OperationalPointer.model_validate(pointer)
        except ValidationError:
            return False
        if pointer.operation_id != operation_id:
            return False
        for capture in bundle.captures:
            if capture.capture_id != pointer.capture_id:
                continue
            index = int(pointer.json_pointer.split('/')[3])
            if index < len(capture.result.fields) and not capture.diagnostics:
                fact = capture.result.fields[index]
                value = fact.value
                tokens = pointer.json_pointer.split('/')
                if len(tokens) == 7:
                    row = int(tokens[5])
                    if (fact.name != 'rsa_keys' or type(value) is not tuple or row >= len(value)
                            or type(value[row]) is not RSAKeyObservation):
                        return False
                    value = getattr(value[row], tokens[6])
                    if value is None:
                        return False
                return (fact.coverage in ('OBSERVED', 'EXPLICIT_ABSENCE')
                        and type(value) is type(pointer.observed_value)
                        and value == pointer.observed_value)
        return False
