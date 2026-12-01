"""Raw XE captures. No precomputed observations or external context."""
from pydantic import Field, field_validator
from schemas.operational_evidence_v1 import MAX_CAPTURES
from .inputs import RawCapture, SupplementInput
from .registry import identify, XE17_REGISTRY

class XE17RawCapture(RawCapture):
    @field_validator('command')
    @classmethod
    def known_command(cls,value):
        identify(value,registry=XE17_REGISTRY)
        return value

class XE17Supplement(SupplementInput):
    show_outputs: tuple[XE17RawCapture,...] = Field(default=(),max_length=MAX_CAPTURES,repr=False)
    security_context: None = None
