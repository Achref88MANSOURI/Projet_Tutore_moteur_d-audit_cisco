"""Opt-in IOS 15 policy v1. A null family is explicitly unknown."""
from hashlib import sha256
import re
from ipaddress import IPv4Address, IPv4Network, ip_address
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictStr, model_serializer, model_validator

FIELDS = ('protected_internal_prefixes', 'authorized_vty_sources', 'authorized_snmp_sources',
          'approved_snmp_destinations', 'required_snmp_notifications')
CATEGORIES = frozenset(('authentication', 'linkup', 'linkdown', 'coldstart', 'warmstart'))
CONTROLS = ('3.2.2', '3.2.1', '1.2.4', '1.2.5', '1.5.5', '1.5.6', '1.5.7', '1.5.8')


class Model(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True)


class ScopeList(Model):
    values: list[StrictStr] = Field(max_length=128, strict=True)
    complete: StrictBool


def endpoint(value):
    if '|' not in value:
        return (str(IPv4Address(value)), '-', 162, 'traps')
    address, vrf, port, mode = value.split('|')
    if ('%' in address or len(address)>253 or not re.fullmatch(r'[A-Za-z0-9_.-]{1,63}',vrf)
            or mode not in ('traps','informs') or not re.fullmatch(r'[1-9][0-9]{0,4}',port)
            or int(port)>65535):
        raise ValueError('Invalid SNMP endpoint')
    try:
        literal = ip_address(address)
    except ValueError:
        if ('.' not in address or re.fullmatch(r'[0-9.]+', address) or
                not all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?',p)
                        for p in address.split('.'))):
            raise ValueError('Invalid declared DNS name') from None
        address = address.lower()
    else:
        address = str(literal)
    return address, vrf, int(port), mode


class SecurityPolicy(Model):
    version: Literal['1.0.0', '1.1.0'] = '1.0.0'
    protected_internal_prefixes: ScopeList | None = None
    authorized_vty_sources: ScopeList | None = None
    authorized_snmp_sources: ScopeList | None = None
    approved_snmp_destinations: ScopeList | None = None
    required_snmp_notifications: ScopeList | None = None

    @model_validator(mode='after')
    def canonical(self):
        for field in FIELDS:
            entry = getattr(self, field)
            if entry is None:
                continue
            seen = set()
            for item in entry.values:
                if field == FIELDS[3] and self.version == '1.1.0':
                    key = endpoint(item)
                    if key in seen:
                        raise ValueError(field)
                    seen.add(key)
                    continue
                if len(item) > 32:
                    raise ValueError(field)
                if field == FIELDS[4]:
                    if item not in CATEGORIES:
                        raise ValueError(field)
                    key = item
                elif field == FIELDS[3]:
                    key = IPv4Address(item)
                else:
                    key = IPv4Network(item, strict=True)
                    if '/' in item and str(key) != item:
                        raise ValueError(field)
                if key in seen:
                    raise ValueError(field)
                seen.add(key)
        return self

    def bind(self, text, context):
        if any(getattr(self, f) is not None for f in FIELDS):
            if context is None or context.snapshot_id != sha256(text.encode()).hexdigest():
                raise ValueError('Snapshot required')
        req = self.required_snmp_notifications
        if req and context:
            if (req.values and (context.snmp_notifications_required is False or context.snmp_required is False)
                    or not req.values and req.complete and context.snmp_notifications_required is True):
                raise ValueError('Inconsistent notification requirements')

    @model_serializer(mode='wrap')
    def preserve_unknown(self, handler):
        return {k:v for k,v in handler(self).items() if k in self.model_fields_set}

    def supplied(self):
        return self.model_dump(mode='json', exclude_unset=True)


class Need(Model):
    evaluation_id: StrictStr
    kind: Literal['context', 'capture', 'conflict', 'boundary', 'manual']
    reason: StrictStr
    field: StrictStr | None
    prerequisite: StrictStr
    capture: StrictStr | None = None
    resolution: StrictStr


class Decision(Model):
    evaluation_id: StrictStr
    control_id: StrictStr
    evaluation_type: Literal['technical', 'organizational']
    status: Literal['PASS', 'FAIL', 'NEEDS_REVIEW', 'NOT_APPLICABLE']
    applicability: Literal['APPLICABLE', 'NOT_APPLICABLE', 'APPLICABILITY_UNKNOWN']
    reason: StrictStr
    scope: list[StrictStr] = Field(max_length=256)
    context_fields: list[StrictStr]
    configuration_proofs: list[StrictStr] = Field(max_length=1024)
    operational_sources: list[StrictStr]
    limitations: list[StrictStr]
    counterexample: dict[StrictStr, StrictStr] | None = None
    shadowed: list[StrictStr] = Field(max_length=512)


class ContextualPolicy(Model):
    version: Literal['1.0.0'] = '1.0.0'
    benchmark: Literal['CIS_IOS15_V4_1_1'] = 'CIS_IOS15_V4_1_1'
    operation_id: StrictStr = Field(pattern='^[0-9a-f]{32}$')
    snapshot_id: StrictStr = Field(pattern='^[0-9a-f]{64}$')
    security_policy: SecurityPolicy
    results: list[Decision] = Field(min_length=8, max_length=8)
    needs: list[Need] = Field(max_length=32)
    coverage_gaps: list[StrictStr]
    integrity: StrictStr = Field(pattern='^[0-9a-f]{64}$')

    @model_validator(mode='after')
    def identifiers(self):
        for control, row in zip(CONTROLS, self.results):
            if row.control_id != control or row.evaluation_id != 'IOS15-' + control:
                raise ValueError('Unexpected contextual decision')
        return self

