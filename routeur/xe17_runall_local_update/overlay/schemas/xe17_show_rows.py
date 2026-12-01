"""Bounded public projections for optional local observations.

Never store raw command output, banner text, ACE operands or secrets.
Inventory rows are observations, not an exhaustive hardware inventory.
"""
from ipaddress import ip_address
from typing import Annotated, Literal
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

class Row(BaseModel):
    model_config=ConfigDict(extra='forbid', frozen=True, strict=True, hide_input_in_errors=True, revalidate_instances='always')

Name = Annotated[str, Field(pattern=r'^[A-Za-z0-9_][A-Za-z0-9_.:/-]{0,79}$')]

class InterfaceBriefRow(Row):
    name: Name
    ipv4: str | None = None
    status: Literal['up','down','administratively_down','reset','deleted']
    protocol: Literal['up','down']
    @field_validator('ipv4')
    @classmethod
    def ipv4_only(cls,v):
        if v is not None and ip_address(v).version!=4: raise ValueError('Expected IPv4')
        return v

class NTPAssociationRow(Row):
    address: str
    stratum: Annotated[int, Field(ge=0,le=16)]
    reach: Annotated[int, Field(ge=0,le=255)]
    selected: bool
    configured: bool
    @field_validator('address')
    @classmethod
    def address_only(cls,v):
        return str(ip_address(v))

class WebAuthMapRow(Row):
    ordinal: Annotated[int, Field(ge=1,le=512)]
    kind: Literal['text','file','not_configured','unknown']
    text_present: bool | None = None

class ACERow(Row):
    sequence: Annotated[int, Field(ge=1,le=2147483647)] | None = None
    action: Literal['permit','deny','remark']
    # No operand semantics claimed. This is an ordered action preview only.

class ACLRow(Row):
    name: Name
    kind: Literal['standard','extended']
    entries: Annotated[tuple[ACERow,...], Field(max_length=4096)]

class InterfaceACLRow(Row):
    direction: Literal['in','out']
    configured: bool
    name: Name | None = None
    @model_validator(mode='after')
    def consistent(self):
        if self.configured != (self.name is not None):raise ValueError('Inconsistent ACL binding')
        return self
