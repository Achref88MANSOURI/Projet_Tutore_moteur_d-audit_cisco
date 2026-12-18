"""Versioned public projection of manually supplied CLI observations."""
import re
from types import MappingProxyType
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, ValidationInfo, field_validator, model_validator

from .xe17_show_rows import InterfaceBriefRow, NTPAssociationRow, WebAuthMapRow, ACLRow, InterfaceACLRow

Completeness = Literal['complete', 'partial', 'unknown']
ParseStatus = Literal['SUCCESS', 'EMPTY_CONFIRMED', 'PARTIAL', 'UNSUPPORTED', 'INVALID']
Command = Literal['show version', 'show line', 'show snmp user', 'show snmp engineid',
                  'show snmp community', 'show snmp group', 'show snmp host', 'show snmp',
                  'show crypto key mypubkey rsa', 'show ip ssh', 'show ip interface',
                  'show ip access-lists', 'show cdp', 'show logging', 'show ip http server status',
                   'show ip http server secure status', 'show ntp associations', 'show ip interface brief',
                   'show ip admission status banners']
Identifier = Annotated[str, Field(pattern=r'^[A-Za-z0-9_][A-Za-z0-9_./:-]{0,79}$')]
InterfaceName = Annotated[str, Field(pattern=r'^[A-Za-z][A-Za-z-]*[0-9][A-Za-z0-9./:-]{0,60}$')]
COMMAND_ARGUMENT_PATTERNS = MappingProxyType({
    'show line': r'(0|[1-9][0-9]{0,4})',
    'show ip interface': r'[A-Za-z][A-Za-z-]*[0-9][A-Za-z0-9./:-]{0,60}',
    'show ip access-lists': r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}',
})
CaptureId = Annotated[str, Field(pattern=r'^capture-[1-9][0-9]?$')]
ControlId = Annotated[str, Field(pattern=r'^[1-3](\.[0-9]{1,2}){2,4}$')]
Timestamp = Annotated[str, Field(max_length=35, pattern=r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,6})?(Z|[+-]([01]\d|2[0-3]):[0-5]\d)$')]
Diagnostic = Literal['NO_ADAPTER', 'EMPTY_OUTPUT', 'PAGINATED', 'FILTERED', 'TRUNCATED',
                     'CLI_ERROR', 'COMMAND_MISMATCH', 'DEVICE_MISMATCH', 'TERMINAL_CONTROL',
                     'DUPLICATE', 'CONFLICTING_OUTPUTS', 'PARSER_ERROR', 'MULTIPLE_COMMANDS',
                     'LINE_ID_MISMATCH', 'CONFLICTING_LINE_TYPE', 'CONFLICTING_FIELDS']
MAX_CAPTURES = 16
MAX_CAPTURE_BYTES = 256 * 1024
MAX_TOTAL_BYTES = 1024 * 1024


class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True, strict=True, hide_input_in_errors=True, revalidate_instances='always')


class SecurityContext(StrictModel):
    snapshot_id: str | None = Field(default=None, pattern=r'^[0-9a-f]{64}$', exclude_if=lambda v: v is None)
    interface_classification_complete: bool | None = Field(default=None, exclude_if=lambda v: v is None)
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
        if self.interface_classification_complete and (
                self.external_interfaces is None or self.high_risk_interfaces is None):
            raise ValueError('Both selections must be explicit')
        for names in (self.external_interfaces, self.high_risk_interfaces):
            if names and len(set(name.casefold() for name in names)) != len(names):
                raise ValueError('Duplicate context interface')
        return self


class CommandTarget(StrictModel):
    command: Command
    arguments: tuple[Identifier, ...] = Field(default=(), max_length=1)

    @field_validator('arguments')
    @classmethod
    def canonicalize_interface_argument(cls, arguments, info: ValidationInfo):
        if info.data.get('command') == 'show ip interface':
            return tuple(argument.casefold() for argument in arguments)
        return arguments

    @model_validator(mode='after')
    def validate_arguments(self) -> Self:
        if not self.arguments:
            return self
        if not re.fullmatch(COMMAND_ARGUMENT_PATTERNS.get(self.command, r'(?!)'), self.arguments[0]):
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
    'show line': ('tty_inventory', 'line_identity', 'line_type', 'idle_exec_seconds', 'timeout_state',
                  'transport_input', 'transport_output'),
    'show cdp': ('cdp_enabled',),
    'show logging': ('logging_enabled', 'console_enabled', 'console_severity', 'trap_enabled', 'trap_severity'),
    'show snmp': ('snmp_agent_enabled',),
    'show snmp user': ('users',),
    'show snmp engineid': ('local_engine', 'remote_engines'),
    'show snmp community': ('communities', 'snmp_agent_enabled'),
    'show snmp group': ('groups',),
    'show snmp host': ('hosts',),
    'show crypto key mypubkey rsa': ('rsa_keys',),
    'show ip ssh': ('ssh_version', 'enabled', 'timeout', 'retries', 'rsa_keys_absent'),
    'show ip interface': ('interface_identity', 'vrf', 'proxy_arp', 'local_proxy_arp', 'urpf', 'acl'),
    'show ip access-lists': ('acl_identity', 'ordered_entries'),
    'show ip http server status': ('http_enabled','https_enabled','http_auth_method','http_max_connections','http_idle_seconds','http_life_seconds','http_request_limit'),
    'show ip http server secure status': ('https_enabled',),
    'show ntp associations': ('ntp_associations',),
    'show ip interface brief': ('interface_brief',),
    'show ip admission status banners': ('webauth_maps',),
})

# Expand this closed vocabulary only with the adapter that validates the new field.
LineOrdinal = Annotated[int, Field(ge=0, le=99999)]


class TerminalLine(StrictModel):
    inbound_acl_sha256: str | None = Field(default=None, pattern=r'^[0-9a-f]{64}$',
                                           exclude_if=lambda value: value is None)
    absolute_id: LineOrdinal
    relative_id: LineOrdinal | None = None
    displayed_id: Identifier
    line_type: Annotated[str, Field(pattern=r'^[A-Z][A-Z0-9_-]{0,15}$')]


TransportProtocol = Literal['acercon', 'lat', 'mop', 'nasi', 'pad', 'rlogin', 'ssh', 'telnet', 'udptn', 'v120']


class TerminalTransports(StrictModel):
    mode: Literal['none', 'all', 'protocols', 'conflict']
    protocols: tuple[TransportProtocol, ...] = Field(default=(), max_length=10)

    @model_validator(mode='after')
    def valid_protocols(self) -> Self:
        if ((self.mode == 'protocols') != bool(self.protocols)
                or len(set(self.protocols)) != len(self.protocols)):
            raise ValueError('Invalid transport selection')
        return self


Pseudonym = Annotated[str, Field(pattern=r'^snmp-[a-f0-9]{64}$')]
EngineID = Annotated[str, Field(pattern=r'^(?:[0-9A-F]{2}){5,32}$')]
PrivacyProtocol = Literal['AES128', 'AES192', 'AES256', 'DES', '3DES', 'NONE', 'UNKNOWN']
RowState = Literal['active', 'inactive', 'unknown']


class SNMPACL(StrictModel):
    state: Literal['present', 'absent', 'unknown'] = 'unknown'
    name: Identifier | None = None

    @model_validator(mode='after')
    def consistent(self) -> Self:
        if (self.state == 'present') != (self.name is not None):
            raise ValueError('Invalid SNMP ACL observation')
        return self


class SNMPUser(StrictModel):
    user_id: Pseudonym
    engine_id: EngineID | None = None
    group_id: Pseudonym | None = None
    auth_protocol: Literal['MD5', 'SHA', 'SHA224', 'SHA256', 'SHA384', 'SHA512', 'NONE', 'UNKNOWN'] = 'UNKNOWN'
    privacy_protocol: PrivacyProtocol = 'UNKNOWN'
    state: RowState = 'unknown'
    acl: SNMPACL = Field(default_factory=SNMPACL)


class SNMPCommunity(StrictModel):
    # Never retain the string, index, or security name (not even a digest).
    category: Literal['public', 'private', 'other']
    state: RowState = 'unknown'
    acl: SNMPACL = Field(default_factory=SNMPACL)


class SNMPGroup(StrictModel):
    group_id: Pseudonym
    security_model: Literal['v1', 'v2c', 'v3', 'unknown'] = 'unknown'
    security_level: Literal['priv', 'auth', 'noauth', 'unknown'] = 'unknown'
    context_id: Pseudonym | None = None
    context_known: bool = False
    read_view: Pseudonym | None = None
    write_view: Pseudonym | None = None
    notify_view: Pseudonym | None = None
    state: RowState = 'unknown'
    acl: SNMPACL = Field(default_factory=SNMPACL)


class SNMPHost(StrictModel):
    destination: Annotated[str, Field(max_length=45, pattern=r'^[0-9a-fA-F:.]+$')]
    port: Annotated[int, Field(ge=1, le=65535)]
    version: Literal['1', '2c', '3', 'unknown'] = 'unknown'
    notification_mode: Literal['traps', 'informs']
    security_level: Literal['priv', 'auth', 'noauth', 'unknown'] = 'unknown'
    user_id: Pseudonym | None = None
    identity_present: bool = False


class SNMPRemoteEngine(StrictModel):
    engine_id: EngineID
    address: Annotated[str, Field(max_length=45, pattern=r'^[0-9a-fA-F:.]+$')]
    port: Annotated[int, Field(ge=1, le=65535)]


RSAKeyName = Annotated[str, Field(max_length=128, pattern=r'^[A-Za-z0-9_][A-Za-z0-9_.:/@+-]*$')]
RSABits = Annotated[int, Field(ge=1, le=65536)]


class RSAKeyObservation(StrictModel):
    key_name: RSAKeyName
    usage: Literal['general_purpose', 'signature', 'encryption', 'unknown'] = 'unknown'
    generated_at: Annotated[str, Field(max_length=80, pattern=r'^[A-Za-z0-9 :+/-]+$')] | None = None
    announced_bits: RSABits | None = None
    decoded_bits: RSABits | None = None
    decode_state: Literal['VALID_DER', 'ABSENT', 'INVALID_DER', 'NON_RSA', 'UNSUPPORTED_FORMAT']
    size_consistency: Literal['consistent', 'conflict', 'unknown']
    fingerprint: Annotated[str, Field(pattern=r'^[a-f0-9]{64}$')] | None = None
    storage: Literal['private-config', 'nvram', 'not specified', 'unknown'] = 'unknown'
    protection: Literal['locked', 'unlocked', 'unknown'] = 'unknown'
    exportable: bool | None = None

    @model_validator(mode='after')
    def consistent(self) -> Self:
        if (self.decode_state == 'VALID_DER') != (self.decoded_bits is not None):
            raise ValueError('Invalid RSA decoding projection')
        expected = ('conflict' if self.announced_bits is not None and self.decoded_bits is not None
                    and self.announced_bits != self.decoded_bits else
                    'consistent' if self.decoded_bits is not None else 'unknown')
        if self.size_consistency != expected or self.fingerprint is not None and self.decoded_bits is None:
            raise ValueError('Invalid RSA consistency projection')
        return self


FactName = Literal['rsa_keys', 'enabled', 'ssh_version', 'timeout', 'retries', 'rsa_keys_absent',
                   'users', 'communities', 'groups', 'hosts', 'local_engine', 'remote_engines',
                   'idle_exec_seconds', 'snmp_agent_enabled', 'tty_inventory', 'line_identity',
                   'line_type', 'timeout_state', 'os_family', 'version', 'iosd_version', 'model',
                   'image', 'hostname', 'cdp_enabled', 'logging_enabled', 'console_enabled',
                   'console_severity', 'trap_enabled', 'trap_severity', 'transport_input', 'transport_output',
                   'http_enabled','https_enabled','http_auth_method','http_max_connections','http_idle_seconds','http_life_seconds','http_request_limit',
                   'ntp_associations','interface_brief','webauth_maps','interface_identity','proxy_arp','local_proxy_arp','urpf','acl','acl_identity','ordered_entries']
FactValue = bool | Annotated[int, Field(ge=0, le=2147483647)] | Annotated[str, Field(
    min_length=1, max_length=180, pattern=r'^[A-Za-z0-9_./:()+-]+$')]


class ObservedField(StrictModel):
    name: FactName
    coverage: Literal['OBSERVED', 'EXPLICIT_ABSENCE', 'UNKNOWN']
    value: (FactValue | TerminalTransports | Annotated[tuple[TerminalLine, ...], Field(max_length=2048)]
            | Annotated[tuple[RSAKeyObservation, ...], Field(max_length=64)]
            | Annotated[tuple[SNMPUser, ...], Field(max_length=512)]
            | Annotated[tuple[SNMPCommunity, ...], Field(max_length=512)]
            | Annotated[tuple[SNMPGroup, ...], Field(max_length=512)]
            | Annotated[tuple[SNMPHost, ...], Field(max_length=512)]
            | Annotated[tuple[SNMPRemoteEngine, ...], Field(max_length=512)]
            | Annotated[tuple[InterfaceBriefRow,...], Field(max_length=2048)]
            | Annotated[tuple[NTPAssociationRow,...], Field(max_length=512)]
            | Annotated[tuple[WebAuthMapRow,...], Field(max_length=512)]
            | Annotated[tuple[ACLRow,...], Field(max_length=512)]
            | Annotated[tuple[InterfaceACLRow,...], Field(max_length=2)] | None) = None

    @model_validator(mode='after')
    def typed_value(self) -> Self:
        if self.coverage == 'OBSERVED':
            expected = {'enabled': bool, 'rsa_keys_absent': bool, 'timeout': int, 'retries': int,
                        'rsa_keys': tuple, 'snmp_agent_enabled': bool, 'idle_exec_seconds': int,
                        'line_identity': int, 'tty_inventory': tuple, 'users': tuple,
                        'communities': tuple, 'groups': tuple, 'hosts': tuple,
                        'remote_engines': tuple, 'cdp_enabled': bool, 'logging_enabled': bool,
                        'console_enabled': bool, 'trap_enabled': bool, 'console_severity': int,
                        'trap_severity': int, 'transport_input': TerminalTransports,
                        'transport_output': TerminalTransports, 'http_enabled':bool,'https_enabled':bool,'proxy_arp':bool,'local_proxy_arp':bool,
                        'http_max_connections':int,'http_idle_seconds':int,'http_life_seconds':int,'http_request_limit':int,
                        'ntp_associations':tuple,'interface_brief':tuple,'webauth_maps':tuple,'acl':tuple,'ordered_entries':tuple}.get(self.name, str)
            if type(self.value) is not expected:
                raise ValueError('Invalid observed value')
            if self.name in ('console_severity', 'trap_severity') and not 0 <= self.value <= 7:
                raise ValueError('Invalid syslog severity')
            row_type = {'rsa_keys': RSAKeyObservation, 'users': SNMPUser, 'communities': SNMPCommunity, 'groups': SNMPGroup,
                        'hosts': SNMPHost, 'remote_engines': SNMPRemoteEngine,
                        'tty_inventory': TerminalLine, 'ntp_associations':NTPAssociationRow,'interface_brief':InterfaceBriefRow,
                        'webauth_maps':WebAuthMapRow,'acl':InterfaceACLRow,'ordered_entries':ACLRow}.get(self.name)
            if row_type and any(type(row) is not row_type for row in self.value):
                raise ValueError('Invalid observed inventory type')
            if self.name == 'local_engine' and not re.fullmatch(r'(?:[0-9A-F]{2}){5,32}', self.value):
                raise ValueError('Invalid engine ID')
            if self.name in ('timeout', 'retries') and not 0 <= self.value <= (120 if self.name == 'timeout' else 5):
                raise ValueError('SSH observation outside qualified IOS domain')
            if self.name == 'ssh_version' and not re.fullmatch(r'[0-9]+\.[0-9]+', self.value):
                raise ValueError('Invalid exact SSH version')
        elif self.value is not None:
            raise ValueError('Unobserved field has a value')
        return self


class FieldCoverage(StrictModel):
    name: Identifier
    state: Literal['OBSERVED', 'EXPLICIT_ABSENCE', 'UNKNOWN']


class ParserResult(StrictModel):
    status: ParseStatus
    diagnostics: tuple[Diagnostic, ...] = Field(default=(), max_length=12, exclude_if=lambda v: not v)
    # An adapter must explicitly establish exhaustive coverage of its target.
    exhaustive: bool = False
    fields: tuple[ObservedField, ...] = Field(default=(), max_length=64)

    def value(self, name):
        return next((f.value for f in self.fields if f.name == name and f.coverage == 'OBSERVED'), None)

    @model_validator(mode='after')
    def consistent(self) -> Self:
        if self.diagnostics and (self.status != 'INVALID' or self.fields or self.exhaustive):
            raise ValueError('Rejected parser outcome must not contain usable facts')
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
        if not set(self.result.diagnostics) <= set(self.diagnostics):
            raise ValueError('Missing parser rejection diagnostic')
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
                         'NORMATIVE_AMBIGUITY', 'INTERNAL_ERROR', 'EVIDENCE_INSUFFICIENT', 'SOURCE_CONFLICT',
                         'INVENTORY_INCOMPLETE', 'UNSUPPORTED_FORMAT', 'HARDWARE_APPLICABILITY_UNKNOWN',
                         'TOPOLOGY_REQUIRED', 'RESOURCE_LIMIT']
    controls: tuple[ControlId, ...] = Field(min_length=1, max_length=90)
    target: CommandTarget | None = None
    required_fields: tuple[Identifier, ...] = Field(default=(), max_length=16)
    # Optional prerequisite for a future targeted request.
    condition: Literal['identified_target_missing_field', 'qualified_platform_prerequisite',
                       'qualify_existing_inventory', 'complete_inventory_required',
                       'hardware_inventory_required'] | None = None


    @model_validator(mode='after')
    def consistent_need(self) -> Self:
        if (self.target is not None) != (self.reason_code == 'CAPTURE_REQUIRED'):
            raise ValueError('Invalid supplementary request target')
        if self.condition is not None and self.target is None:
            raise ValueError('A request condition needs a capture target')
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
    json_pointer: Annotated[str, Field(pattern=r'^/result/fields/(0|[1-9][0-9]?)/value(?:/(0|[1-9][0-9]?)/(key_name|usage|announced_bits|decoded_bits|decode_state|size_consistency))?$')]
    observed_value: FactValue | None
