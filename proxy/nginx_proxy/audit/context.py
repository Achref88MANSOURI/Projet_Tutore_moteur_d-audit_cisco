"""Versioned organizational policy supplied independently of observed facts."""
from datetime import date
from ipaddress import ip_address, ip_network
import json
from typing import Annotated, Literal

from pydantic import Field, StringConstraints, field_validator, model_validator

from ..models import StrictModel

Positive = Annotated[int, Field(gt=0)]
Nonnegative = Annotated[int, Field(ge=0)]
Label = Annotated[str, StringConstraints(min_length=1, max_length=512)]
Method = Annotated[str, StringConstraints(pattern=r'^[A-Z][A-Z0-9_-]{0,63}$')]


def networks(values):
    if values is None:
        return None
    return [str(ip_network(value, strict=True)) for value in values]


class ApprovedListener(StrictModel):
    address: Label
    port: Annotated[int, Field(ge=1, le=65535)]
    transport: Literal['tcp', 'udp']

    @field_validator('address')
    @classmethod
    def numeric_address(cls, value):
        if '%' in value:
            raise ValueError('Expected an unscoped IP address')
        return str(ip_address(value))


class DurationRange(StrictModel):
    min_ms: Positive
    max_ms: Positive

    @model_validator(mode='after')
    def ordered(self):
        if self.min_ms > self.max_ms:
            raise ValueError('Invalid duration range')
        return self


class RateLimit(StrictModel):
    requests: Positive
    period: Literal['second', 'minute']
    max_burst: Nonnegative


class ScopePolicy(StrictModel):
    frontend_tls: Literal['nginx', 'external', 'direct_http'] | None = None
    upstream_transport: Literal['clear', 'tls', 'mtls'] | None = None
    trusted_proxy_networks: list[Label] | None = None
    client_ip_chain: Literal['first_hop', 'trusted_forwarded_chain'] | None = None
    critical_logging: bool | None = None
    error_log_levels: list[Literal['debug','info','notice','warn','error','crit','alert','emerg']] | None = None
    allowed_networks: list[Label] | None = None
    allowed_methods: list[Method] | None = None
    client_header_timeout: DurationRange | None = None
    client_body_timeout: DurationRange | None = None
    send_timeout: DurationRange | None = None
    max_body_bytes: Positive | None = None
    rate_limit: RateLimit | None = None
    max_connections_per_ip: Positive | None = None

    _valid_networks = field_validator('trusted_proxy_networks','allowed_networks')(networks)


class ApprovedException(StrictModel):
    control_id: Annotated[str, StringConstraints(pattern=r'^\d+\.\d+(\.\d+)?$')]
    scope_id: Label
    justification: Label
    valid_from: date
    valid_until: date

    @model_validator(mode='after')
    def ordered(self):
        if self.valid_from > self.valid_until:
            raise ValueError('Invalid exception validity')
        return self


class ProxyAuditContextV1(StrictModel):
    schema_version: Literal['1.0'] = '1.0'
    as_of: date | None = None
    approved_listeners: list[ApprovedListener] | None = None
    approved_necessary_modules: list[Label] | None = None
    scopes: dict[Label, ScopePolicy] = Field(default_factory=dict)
    exceptions: list[ApprovedException] = Field(default_factory=list)

    @model_validator(mode='after')
    def dated_exceptions(self):
        if self.exceptions and self.as_of is None:
            raise ValueError('An explicit as_of date is required with exceptions')
        return self

    @classmethod
    def from_input(cls, value):
        if isinstance(value, (str, bytes)):
            return cls.model_validate_json(value)
        if isinstance(value, dict):
            # Accept the same ISO date strings as the JSON entry point.
            def encode(item):
                if type(item) is date:
                    return item.isoformat()
                raise ValueError('Unsupported business policy value')
            return cls.model_validate_json(json.dumps(value,default=encode))
        return cls.model_validate(value)
