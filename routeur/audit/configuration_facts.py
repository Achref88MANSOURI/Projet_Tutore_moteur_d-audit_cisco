"""Private, operation-bound facts extracted before configuration redaction.

No operational output is accepted. Serialized facts cannot authorize a verdict.
"""
from datetime import datetime
import hmac
import json
import secrets
import time
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, StrictBool, StrictInt, StrictStr, model_validator
from .models import AuditStatus


class FamilyCoverage(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True)
    family: StrictStr
    relevant: StrictInt = Field(ge=0)
    recognized: StrictInt = Field(ge=0)

    @model_validator(mode='after')
    def bounded_counts(self):
        if self.recognized > self.relevant:raise ValueError('Invalid command coverage counts')
        return self

    @property
    def covered(self):
        return self.relevant > 0 and self.recognized == self.relevant


class ParsingPipeline(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True)
    relevant_commands: StrictInt = Field(ge=0)
    unrecognized_commands: StrictInt = Field(ge=0)
    recognized_not_validated: StrictInt = Field(ge=0)
    validated_not_projected: StrictInt = Field(ge=0)
    projected_commands: StrictInt = Field(ge=0)

    @model_validator(mode='after')
    def partition(self):
        if (self.unrecognized_commands + self.recognized_not_validated + self.validated_not_projected
                + self.projected_commands != self.relevant_commands):
            raise ValueError('Invalid parsing stage partition')
        return self


class IKEv2CoverageIssue(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True)
    family: Literal['xe17_vpn_ikev2']
    source_line: StrictInt = Field(ge=1)
    stage: Literal['unrecognized_commands', 'recognized_not_validated', 'validated_not_projected']
    rule: Annotated[StrictStr, Field(pattern=r'^[a-zA-Z0-9_]{1,100}$')] | None = None
    fields: tuple[Literal['name', 'direction', 'credential_format', 'auth_method', 'keyring_kind', 'operands'], ...] = ()
    reason: Literal['AMBIGUOUS_MATCH', 'NO_SUPPORTED_RULE', 'FIELD_OR_CONTEXT_VALIDATION', 'NO_QUALIFIED_PROJECTION']


class CoverageDiagnostics(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True)
    pipeline: ParsingPipeline
    incomplete_families: tuple[FamilyCoverage, ...]
    ikev2_issues: tuple[IKEv2CoverageIssue, ...] = Field(default=(), max_length=128, exclude_if=lambda v: not v)


class ConfigurationFacts(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True)
    forbidden_152_active: StrictBool | None = None
    forbidden_153_active: StrictBool | None = None
    forbidden_152_removed: StrictBool = False
    forbidden_153_removed: StrictBool = False
    exhaustive: Literal[False] = False
    coverage: tuple[FamilyCoverage, ...] = ()
    pipeline: ParsingPipeline | None = Field(default=None, exclude_if=lambda value: value is None)
    ikev2_issues: tuple[IKEv2CoverageIssue, ...] = Field(default=(), max_length=128, exclude_if=lambda v: not v)


class ConfigurationEvidence(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True)
    version: Literal['0.2.0'] = '0.2.0'
    operation_id: str = Field(pattern=r'^[0-9a-f]{32}$')
    source: Literal['SUPPLIED_CONFIGURATION_ONLY'] = 'SUPPLIED_CONFIGURATION_ONLY'
    origin_authenticated: Literal[False] = False
    declared_os_family: Literal['ios', 'iosxe']
    configuration_source: Literal['running_config_all'] | None = Field(default=None, exclude_if=lambda value: value is None)
    received_at: datetime
    facts: ConfigurationFacts
    limitations: tuple[str, ...] = (
        'NO_ORIGIN_AUTHENTICATION', 'NO_EXHAUSTIVE_INVENTORY',
        'NO_OPERATIONAL_STATE_CLAIM',
    )
    _key: bytes = PrivateAttr(default=b'')
    _mac: bytes = PrivateAttr(default=b'')
    _expires: float = PrivateAttr(default=0)

    def _payload(self, document):
        return json.dumps([document, self.model_dump(mode='json')], sort_keys=True,
                          separators=(',', ':'), ensure_ascii=True).encode()

    @classmethod
    def _create(cls, document, **kwargs):
        result = cls(**kwargs)
        result._key = secrets.token_bytes(32)
        result._expires = time.monotonic() + 300
        result._mac = hmac.digest(result._key, result._payload(document), 'sha256')
        return result

    def valid_for(self, document, *, operation_id):
        try:
            return bool(self._key and operation_id == self.operation_id
                        and time.monotonic() <= self._expires
                        and hmac.compare_digest(
                            self._mac, hmac.digest(self._key, self._payload(document), 'sha256')))
        except Exception:
            return False

    def diagnostics(self):
        if self.facts.pipeline is None:
            return None
        return CoverageDiagnostics(pipeline=self.facts.pipeline, incomplete_families=tuple(
            item for item in self.facts.coverage if not item.covered and ':' not in item.family),
            ikev2_issues=self.facts.ikev2_issues)


def evaluate_forbidden_community(control_id, document, context):
    """Decide from a positive witness or a qualified sealed inventory.

    Community values never cross this boundary. A negative result is authorized
    only for a complete input whose relevant command coverage is intact.
    """
    if control_id not in ('1.5.2', '1.5.3'):
        raise ValueError('Unsupported configuration fact')
    unknown = ('No active forbidden-community category is demonstrated after redaction; '
               'no exhaustive absence of a forbidden community is inferred')
    from .resolvers.effective_configuration import effective_context
    effective = effective_context(context)
    evidence = effective.configuration_evidence if effective is not None else None
    if not (isinstance(evidence, tuple) and len(evidence) == 2
            and isinstance(evidence[0], ConfigurationEvidence)
            and evidence[0].valid_for(document, operation_id=evidence[1])):
        return AuditStatus.NEEDS_REVIEW, [], unknown
    suffix = '152' if control_id == '1.5.2' else '153'
    configuration = evidence[0]
    if getattr(configuration.facts, 'forbidden_' + suffix + '_active') is True:
        if configuration.declared_os_family == 'iosxe':
            return AuditStatus.FAIL, [], (
                'A forbidden-community category is present in a validated persistent configuration declaration; '
                'value withheld')
        return AuditStatus.FAIL, [], (
            'An active forbidden-community category is demonstrated by validated '
            'configuration captures; value withheld')
    if effective.qualifies(family='snmp_communities'):
        return AuditStatus.PASS, [], (
            'The forbidden community category is absent from the qualified, '
            'complete and sealed community inventory; values remain withheld')
    return AuditStatus.NEEDS_REVIEW, [], unknown


def relevant_coverage_gap(document, evidence, family):
    """Only a live producing transaction can report rejected command coverage.

    Covered syntax does NOT authorize a universal PASS or infer device defaults.
    Imported counts have no trust; no verdict can be supplied by the caller.
    """
    if not (isinstance(evidence, tuple) and len(evidence)==2
            and isinstance(evidence[0], ConfigurationEvidence)
            and evidence[0].valid_for(document, operation_id=evidence[1])):
        return False
    return any(c.family==family and not c.covered for c in evidence[0].facts.coverage)
