"""Raw request data stays inside the authorized analysis transaction."""
from datetime import datetime
from typing import Literal, Self

from pydantic import Field, field_validator, model_validator

from schemas.operational_evidence_v1 import (
    Completeness, MAX_CAPTURES, MAX_CAPTURE_BYTES, MAX_TOTAL_BYTES, SecurityContext,
    StrictModel, Timestamp,
)
from .registry import identify


class CaptureLimitExceeded(ValueError):
    pass


class RawCapture(StrictModel):
    command: str = Field(max_length=256)
    output: str = Field(repr=False)
    declared_completeness: Completeness = 'unknown'
    collected_at: Timestamp | None = None

    @field_validator('command')
    @classmethod
    def known_command(cls, value):
        identify(value)
        return value

    @field_validator('collected_at')
    @classmethod
    def valid_date(cls, value):
        if value is not None:
            datetime.fromisoformat(value)
        return value


class SupplementInput(StrictModel):
    audit_mode: Literal['configuration_only', 'enriched'] = 'configuration_only'
    show_outputs: tuple[RawCapture, ...] = Field(default=(), max_length=MAX_CAPTURES, repr=False)
    security_context: SecurityContext | None = None

    @field_validator('show_outputs', mode='before')
    @classmethod
    def accept_json_array(cls, value):
        return tuple(value) if isinstance(value, list) else value

    @model_validator(mode='after')
    def explicit_mode(self) -> Self:
        if self.audit_mode == 'configuration_only' and (self.show_outputs or self.security_context is not None):
            raise ValueError('Supplementary input requires enriched mode')
        return self

    def check_size(self):
        sizes = [len(item.output.encode('utf-8')) for item in self.show_outputs]
        if any(size > MAX_CAPTURE_BYTES for size in sizes) or sum(sizes) > MAX_TOTAL_BYTES:
            raise CaptureLimitExceeded('Supplementary input limit exceeded')
