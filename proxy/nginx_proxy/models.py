from typing import Literal
from pydantic import BaseModel, ConfigDict, Field

class StrictModel(BaseModel):
    model_config=ConfigDict(extra='forbid',strict=True)

class Source(StrictModel):
    file: str
    line: int = Field(ge=1)

class Issue(StrictModel):
    code: str
    file: str
    line: int = Field(ge=1)
    scope_id: str | None = None
    directive: str | None = None

class Include(StrictModel):
    file: str
    line: int
    pattern: str
    matches: list[str]

class Listener(StrictModel):
    endpoint: str
    port: int | None = Field(default=None,ge=1,le=65535)
    transport: Literal['tcp','udp','unix','unknown']
    tls: bool
    default_server: bool
    options: list[str]

class Target(StrictModel):
    scheme: str | None
    destination: str | None
    dynamic: bool
    upstream_scope_id: str | None = None

class Fact(StrictModel):
    id: str
    scope_id: str
    domain: str
    directive: str
    source: Source
    args: list[str]
    state: Literal['observed','unsupported_value','redacted'] = 'observed'
    boolean: bool | None = None
    milliseconds: int | None = None
    bytes: int | None = None
    listener: Listener | None = None
    target: Target | None = None
    tokens: list[str] | None = None
    header_name: str | None = None
    header_value: str | None = None
    always: bool | None = None

class Effective(StrictModel):
    state: Literal['explicit','inherited','unknown','unresolved']
    fact_ids: list[str]
    default_args: list[str] | None = None
    default_source: str | None = None

class Scope(StrictModel):
    id: str
    parent_id: str | None
    kind: str
    args: list[str]
    source: Source | None
    fact_ids: list[str]
    children: list[str]
    effective: dict[str,Effective]

class Unknown(StrictModel):
    name: str
    scope_id: str
    argument_count: int
    source: Source

class ListenerGroup(StrictModel):
    id: str
    address: str | None
    port: int | None
    transport: Literal['tcp','udp','unix','unknown']
    server_scope_ids: list[str]
    listen_fact_ids: list[str]
    default_server_scope_id: str | None
    default_selection: Literal['explicit','first','unresolved']
    tls: bool
    state: Literal['resolved','unresolved']
    unresolved_parameters: list[str] = Field(default_factory=list)

class ProxyContractV1(StrictModel):
    schema_version: Literal['1.0']='1.0'
    technology: Literal['nginx']='nginx'
    profile: Literal['reverse_proxy_http']='reverse_proxy_http'
    target_version: str | None
    backend: Literal['ttp','python-reference']
    root: str
    source_kind: Literal['files','nginx-T']
    declared_completeness: Literal['complete','partial','unknown']
    include_resolution: Literal['resolved_in_supplied_files','unresolved']
    semantic_validation: Literal['not_validated_by_nginx']='not_validated_by_nginx'
    audit_ready: Literal[False]=False
    scopes: list[Scope]
    facts: list[Fact]
    includes: list[Include]
    unknown: list[Unknown]
    diagnostics: list[Issue]
    listener_groups: list[ListenerGroup] = Field(default_factory=list)
