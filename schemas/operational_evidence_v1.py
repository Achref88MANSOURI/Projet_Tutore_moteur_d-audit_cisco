"""Versioned public projection of manually supplied CLI observations."""
import re
from types import MappingProxyType
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Completeness = Literal['complete', 'partial', 'unknown']
ParseStatus = Literal['SUCCESS', 'EMPTY_CONFIRMED', 'PARTIAL', 'UNSUPPORTED', 'INVALID']
Command = Literal['show version', 'show line', 'show snmp user', 'show snmp engineid',
                  'show snmp community', 'show snmp group', 'show snmp host', 'show snmp',
                  'show crypto key mypubkey rsa', 'show ip ssh', 'show ip interface',
                  'show ip access-lists']
Identifier = Annotated[str, Field(pattern=r'^[A-Za-z0-9_][A-Za-z0-9_./:-]{0,79}$')]
InterfaceName = Annotated[str, Field(pattern=r'^[A-Za-z][A-Za-z-]*[0-9][A-Za-z0-9./:-]{0,60}$')]
CaptureId = Annotated[str, Field(pattern=r'^capture-[1-9][0-9]?$')]
ControlId = Annotated[str, Field(pattern=r'^[1-3](\.[0-9]{1,2}){2,4}$')]
Timestamp = Annotated[str, Field(max_length=35, pattern=r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,6})?(Z|[+-]([01]\d|2[0-3]):[0-5]\d)$')]
Diagnostic = Literal['NO_ADAPTER', 'EMPTY_OUTPUT', 'PAGINATED', 'FILTERED', 'TRUNCATED',
                     'CLI_ERROR', 'COMMAND_MISMATCH', 'DEVICE_MISMATCH', 'TERMINAL_CONTROL',
                     'DUPLICATE', 'CONFLICTING_OUTPUTS', 'PARSER_ERROR', 'MULTIPLE_COMMANDS']
MAX_CAPTURES = 16
MAX_CAPTURE_BYTES = 256 * 1024
MAX_TOTAL_BYTES = 1024 * 1024


class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True, strict=True, hide_input_in_errors=True, revalidate_instances='always')


class SecurityContext(StrictModel):
    snmp_required: bool | None = None
    snmp_notifications_required: bool | None = None
    high_risk_interfaces: Annotated[tuple[InterfaceName, ...], Field(max_length=128)] | None = None
    external_interfaces: Annotated[tuple[InterfaceName, ...], Field(max_length=128)] | None = None

    @field_validator('high_risk_interfaces', 'external_interfaces', mode='before')
    @classmethod
    def accept_json_array(cls, value):
        return tuple(value) if isinstance(value, list) else value

    @model_validator(mode='after')
    def unique_interfaces(self) -> Self:
        for names in (self.external_interfaces, self.high_risk_interfaces):
            if names and len(set(name.casefold() for name in names)) != len(names):
                raise ValueError('Duplicate context interface')
        return self


class CommandTarget(StrictModel):
    command: Command
    arguments: tuple[Identifier, ...] = Field(default=(), max_length=1)

    @model_validator(mode='after')
    def validate_arguments(self) -> Self:
        if not self.arguments:
            return self
        patterns = {
            'show line': r'(0|[1-9][0-9]{0,4})',
            'show ip interface': r'[A-Za-z][A-Za-z-]*[0-9][A-Za-z0-9./:-]{0,60}',
            'show ip access-lists': r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}',
        }
        if not re.fullmatch(patterns.get(self.command, r'(?!)'), self.arguments[0]):
            raise ValueError('Invalid command target')
        return self

    @property
    def scope(self):
        if self.arguments:
            return {'show line': 'line', 'show ip interface': 'interface',
                    'show ip access-lists': 'acl'}[self.command]
        return 'global'


# These are the properties a future adapter must account for. Missing fields stay unknown.
RELEVANT_FIELDS = MappingProxyType({
    'show version': ('os_family', 'version', 'iosd_version', 'model', 'image', 'hostname'),
    'show line': ('tty_inventory', 'line_identity', 'line_type', 'idle_exec_seconds', 'timeout_state'),
    'show snmp': ('snmp_agent_enabled',),
    'show snmp user': ('users', 'engine_id', 'group', 'privacy_protocol', 'auth_protocol', 'acl'),
    'show snmp engineid': ('local_engine', 'remote_engines'),
    'show snmp community': ('forbidden_categories', 'active', 'acl'),
    'show snmp group': ('group', 'security_model', 'context', 'acl'),
    'show snmp host': ('destination', 'version', 'notification_mode'),
    'show crypto key mypubkey rsa': ('key_identity', 'public_key_size', 'usage'),
    'show ip ssh': ('ssh_version', 'enabled', 'timeout', 'retries'),
    'show ip interface': ('interface_identity', 'vrf', 'proxy_arp', 'local_proxy_arp', 'urpf', 'acl'),
    'show ip access-lists': ('acl_identity', 'ordered_entries'),
})

# Expand this closed vocabulary only with the adapter that validates the new field.
LineOrdinal = Annotated[int, Field(ge=0, le=99999)]


class TerminalLine(StrictModel):
    absolute_id: LineOrdinal
    relative_id: LineOrdinal | None = None
    displayed_id: Identifier
    line_type: Annotated[str, Field(pattern=r'^[A-Z][A-Z0-9_-]{0,15}$')]


FactName = Literal['idle_exec_seconds', 'snmp_agent_enabled', 'tty_inventory', 'line_identity',
                   'line_type', 'timeout_state', 'os_family', 'version', 'iosd_version', 'model',
                   'image', 'hostname']
FactValue = bool | Annotated[int, Field(ge=0, le=2147483647)] | Annotated[str, Field(
    min_length=1, max_length=180, pattern=r'^[A-Za-z0-9_./:()+-]+$')]


class ObservedField(StrictModel):
    name: FactName
    coverage: Literal['OBSERVED', 'EXPLICIT_ABSENCE', 'UNKNOWN']
    value: FactValue | Annotated[tuple[TerminalLine, ...], Field(max_length=2048)] | None = None

    @model_validator(mode='after')
    def typed_value(self) -> Self:
        if self.coverage == 'OBSERVED':
            expected = {'snmp_agent_enabled': bool, 'idle_exec_seconds': int,
                        'line_identity': int, 'tty_inventory': tuple}.get(self.name, str)
            if type(self.value) is not expected:
                raise ValueError('Invalid observed value')
        elif self.value is not None:
            raise ValueError('Unobserved field has a value')
        return self


class FieldCoverage(StrictModel):
    name: Identifier
    state: Literal['OBSERVED', 'EXPLICIT_ABSENCE', 'UNKNOWN']


class ParserResult(StrictModel):
    status: ParseStatus
    # An adapter must explicitly establish exhaustive coverage of its target.
    exhaustive: bool = False
    fields: tuple[ObservedField, ...] = Field(default=(), max_length=64)

    def value(self, name):
        return next((f.value for f in self.fields if f.name == name and f.coverage == 'OBSERVED'), None)

    @model_validator(mode='after')
    def consistent(self) -> Self:
        if len({f.name for f in self.fields}) != len(self.fields):
            raise ValueError('Duplicate observed field')
        if self.status in ('UNSUPPORTED', 'INVALID') and self.fields:
            raise ValueError('Unparsed observation has fields')
        if self.exhaustive and self.status not in ('SUCCESS', 'EMPTY_CONFIRMED'):
            raise ValueError('Incomplete parser outcome')
        if self.status == 'EMPTY_CONFIRMED' and (not self.exhaustive or self.fields):
            raise ValueError('Empty inventory requires positive recognition')
        return self


class Capture(StrictModel):
    capture_id: CaptureId
    target: CommandTarget
    scope: Literal['global', 'interface', 'line', 'acl']
    collected_at: Timestamp | None
    time_relation: Literal['undated', 'declared_only', 'different_collection_times']
    identity: Literal['unverified', 'hostname_matches', 'mismatch']
    parser: Identifier
    result: ParserResult
    field_coverage: tuple[FieldCoverage, ...] = Field(max_length=64)
    declared_completeness: Completeness
    qualified_completeness: Completeness
    diagnostics: tuple[Diagnostic, ...] = Field(max_length=12)

    @model_validator(mode='after')
    def consistent(self) -> Self:
        known = {f.name: f.coverage for f in self.result.fields}
        expected = RELEVANT_FIELDS[self.target.command]
        if not known.keys() <= set(expected) or self.field_coverage != tuple(
                FieldCoverage(name=name, state=known.get(name, 'UNKNOWN')) for name in expected):
            raise ValueError('Inconsistent field coverage')
        if self.scope != self.target.scope:
            raise ValueError('Invalid capture scope')
        if self.parser == 'common-preflight-v1' and (self.result.fields or self.result.exhaustive or
                self.result.status in ('SUCCESS', 'EMPTY_CONFIRMED')):
            raise ValueError('Preflight cannot establish fields')
        if self.qualified_completeness == 'complete' and (
                not self.result.exhaustive or self.declared_completeness != 'complete' or
                self.diagnostics or self.identity == 'mismatch'):
            raise ValueError('Unqualified capture')
        if self.diagnostics and (self.result.fields or self.result.exhaustive):
            raise ValueError('Unusable capture contains facts')
        return self


class EvidenceNeed(StrictModel):
    reason_code: Literal['CAPTURE_REQUIRED', 'CONTEXT_REQUIRED', 'MANUAL_CONTROL',
                         'NORMATIVE_AMBIGUITY', 'INTERNAL_ERROR']
    controls: tuple[ControlId, ...] = Field(min_length=1, max_length=90)
    target: CommandTarget | None = None
    required_fields: tuple[Identifier, ...] = Field(default=(), max_length=16)
    # Optional prerequisite for a future targeted request.
    condition: Literal['identified_target_missing_field'] | None = None


    @model_validator(mode='after')
    def consistent_need(self) -> Self:
        if (self.target is not None) != (self.reason_code == 'CAPTURE_REQUIRED'):
            raise ValueError('Invalid supplementary request target')
        if len(set(self.controls)) != len(self.controls):
            raise ValueError('Duplicate control in supplementary request')
        if self.reason_code in ('CAPTURE_REQUIRED', 'CONTEXT_REQUIRED') and not self.required_fields:
            raise ValueError('Missing supplementary request fields')
        return self


class OperationalEvidenceV1(StrictModel):
    version: Literal['1.0.0'] = '1.0.0'
    operation_id: Annotated[str, Field(pattern=r'^[a-f0-9]{32}$')]
    limitation: Literal['MANUAL_CAPTURE_ORIGIN_AND_FRESHNESS_UNVERIFIED'] = 'MANUAL_CAPTURE_ORIGIN_AND_FRESHNESS_UNVERIFIED'
    security_context: SecurityContext
    captures: tuple[Capture, ...] = Field(max_length=MAX_CAPTURES)
    needs: tuple[EvidenceNeed, ...] = Field(max_length=128)

    @model_validator(mode='after')
    def unique_captures(self) -> Self:
        if len({c.capture_id for c in self.captures}) != len(self.captures):
            raise ValueError('Duplicate capture identity')
        return self


class OperationalPointer(StrictModel):
    operation_id: Annotated[str, Field(pattern=r'^[a-f0-9]{32}$')]
    source: Literal['operational']
    capture_id: CaptureId
    json_pointer: Annotated[str, Field(pattern=r'^/result/fields/(0|[1-9][0-9]?)/value$')]
    observed_value: FactValue | None
