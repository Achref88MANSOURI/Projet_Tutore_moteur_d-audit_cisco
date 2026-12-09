"""Junos facts are separate from the historical configured RouterContractV1."""
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, StrictBool, StrictInt, StrictStr


class Model(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True)


class Source(Model):
    source_kind: Literal['configuration', 'inherited', 'observation', 'declared_context', 'documented_default'] = 'configuration'
    source_file: StrictStr = 'input'
    source_lines: tuple[StrictInt, ...] = ()
    inherited_from: StrictStr | None = None
    device_scope: tuple[StrictStr, ...] = ()
    capture_time: StrictStr | None = None


class Fact(Model):
    path: tuple[StrictStr, ...]
    literal_positions: tuple[StrictInt, ...] = ()
    active: StrictBool = True
    source: Source
    secret_kind: StrictStr | None = None
    annotations: dict[StrictStr, StrictBool | StrictInt | StrictStr] = Field(default_factory=dict)


class Issue(Model):
    code: StrictStr
    scope: tuple[StrictStr, ...] = ()
    source_lines: tuple[StrictInt, ...] = ()
    detail: StrictStr


class ParsedConfiguration(Model):
    format: Literal['hierarchical', 'set', 'xml']
    facts: tuple[Fact, ...]
    issues: tuple[Issue, ...] = ()


class BusinessContext(Model):
    role: StrictStr | None = None
    required_management_services: tuple[StrictStr, ...] | None = None
    approved_management_networks: tuple[StrictStr, ...] | None = None
    expected_routing_protocols: tuple[StrictStr, ...] | None = None
    expected_external_aaa: StrictBool | None = None
    required_dhcp_service: StrictBool | None = None
    required_lldp: StrictBool | None = None
    unused_interfaces: tuple[StrictStr, ...] | None = None
    external_interfaces: tuple[StrictStr, ...] | None = None
    internal_prefixes: tuple[StrictStr, ...] | None = None
    oob_management_interfaces: tuple[StrictStr, ...] | None = None
    firewall_filter_purposes: dict[StrictStr, Literal['security', 'qos', 'forwarding', 'unknown']] = Field(default_factory=dict)
    approved_exceptions: tuple[StrictStr, ...] = ()
    automation_accounts: tuple[StrictStr, ...] | None = None
    emergency_account: StrictStr | None = None
    non_auth_vrrp_protected: StrictBool | None = None
    bgp_peer_hop_limits: dict[StrictStr, StrictInt] = Field(default_factory=dict)
    approved_ca_fingerprints: tuple[StrictStr, ...] | None = None


class JunosConfiguration(Model):
    _producer_seal: str | None = PrivateAttr(default=None)
    envelope_version: Literal['1.0.0'] = '1.0.0'
    vendor: Literal['juniper'] = 'juniper'
    os_family: Literal['junos'] = 'junos'
    platform: StrictStr | None = None
    software_version: StrictStr | None = None
    source_format: Literal['hierarchical', 'set', 'xml']
    source_kind: Literal['committed', 'candidate', 'unknown'] = 'unknown'
    input_completeness: Literal['complete', 'partial', 'unknown'] = 'unknown'
    document_id: StrictStr
    common: dict
    facts: tuple[Fact, ...]
    declarations: tuple[Fact, ...] = ()
    issues: tuple[Issue, ...] = ()

    def under(self, *prefix, active=True):
        prefix = tuple(prefix)
        return tuple(f for f in self.facts if f.path[:len(prefix)] == prefix and (not active or f.active))

    def covered(self, *prefix):
        prefix = tuple(prefix)
        return self.input_completeness == 'complete' and self.source_kind == 'committed' and not any(
            prefix[:len(i.scope)] == i.scope or i.scope[:len(prefix)] == prefix for i in self.issues)
