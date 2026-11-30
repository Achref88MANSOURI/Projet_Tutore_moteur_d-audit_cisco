"""Opt-in raw observation input; never a public API parameter for this phase."""
from pydantic import Field, field_validator
from schemas.operational_evidence_v1 import StrictModel, MAX_CAPTURES, MAX_CAPTURE_BYTES, MAX_TOTAL_BYTES
from .inputs import RawCapture, CaptureLimitExceeded
from .registry import identify, XE17_REGISTRY

class XE17RawCapture(RawCapture):
    @field_validator('command')
    @classmethod
    def known_command(cls,value):
        identify(value,registry=XE17_REGISTRY)
        return value

class XE17Supplement(StrictModel):
    show_outputs: tuple[XE17RawCapture,...] = Field(default=(),max_length=MAX_CAPTURES,repr=False)
    security_context: None = None
    @field_validator('show_outputs',mode='before')
    @classmethod
    def accept_json_array(cls,value):
        return tuple(value) if isinstance(value,list) else value
    def check_size(self):
        sizes=[len(c.output.encode('utf-8')) for c in self.show_outputs]
        if any(n>MAX_CAPTURE_BYTES for n in sizes) or sum(sizes)>MAX_TOTAL_BYTES:
            raise CaptureLimitExceeded('Supplementary input limit exceeded')
