from typing import Literal
from pydantic import BaseModel, ConfigDict, Field

class Model(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True, hide_input_in_errors=True)

class Statement(Model):
    line: int
    parents: tuple[int, ...] = ()
    indent: int = 0
    marker: Literal['~','*',''] = ''
    status: Literal['recognized','unknown','invalid','structure','metadata','protected']
    command: str | None = None
    args: dict = Field(default_factory=dict)
    undo: bool = False
    source: str | None = None
    impact_namespace: Literal['info-center'] | None = Field(default=None, exclude_if=lambda value: value is None)

class Parsed(Model):
    statements: tuple[Statement,...]
    issues: tuple[str,...]
    platform: str | None = None
    release: str | None = None
    export_kind: Literal['include-default','current-configuration','all','inactive','unknown'] = 'unknown'
    declared_complete: bool = False
    terminator_seen: bool = False
    platform_qualified: bool = False
    observed_release: str | None = None
    capture_echo_seen: bool = False

class Fact(Model):
    scope: tuple[int,...]
    key: str
    value: bool | int | str | dict | list | None
    lines: tuple[int,...]
    state: Literal['declared','unresolved','conflict','offline','effective']
    origin: Literal['unmarked','marker_unqualified','offline_marker']

class HuaweiConfiguration(Model):
    envelope_version: Literal['0.4.0'] = '0.4.0'
    vendor: Literal['huawei'] = 'huawei'
    parsed: Parsed
    facts: tuple[Fact,...]
    issues: tuple[str,...]
    coverage: dict
    common: dict | None = None
    projection_status: str
    inheritance_status: Literal['not_observed','unresolved'] = 'not_observed'
    effective_facts: tuple[Fact,...] = ()
    effective_status: Literal['not_qualified','direct_configuration_only'] = 'not_qualified'
