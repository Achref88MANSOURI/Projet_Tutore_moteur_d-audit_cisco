"""Inspect transport boundaries before handing a body to a command-specific parser."""
from collections import defaultdict
from datetime import datetime
from dataclasses import dataclass
import re

from schemas.operational_evidence_v1 import Capture, FieldCoverage, ParserResult, RELEVANT_FIELDS
from .registry import REGISTRY, identify
from .rsa import _GENERATED
from .ssh import SSH_NEGATIVES
from .cdp import CDP_DISABLED
from .logging import LOG_BUFFER
from .snmp import AGENT_DISABLED

_COLOR = re.compile(r'\x1b\[[0-9;]{0,32}m')
_PROMPT = re.compile(r'([A-Za-z0-9_.-]{1,80})[>#]\s*(.*)')
_ERROR = re.compile(r'^\s*(?:command authorization failed|permission denied)\b', re.I)
_SYSLOG_EVENT = re.compile(r'^\s*%[A-Z0-9_]+-[0-7]-[A-Z0-9_]+:', re.I)
_TRUNCATION = re.compile(r'^\s*(?:\.{3}|…|\[truncated\]|<truncated>)\s*$|(?:\.{3}|…)\s*$', re.I)


@dataclass
class Inspection:
    body: str
    identity: str
    issues: list[tuple[str, str]]
    hosts: frozenset[str]


def inspect(raw, target, filtered, hostname, *, registry=None):
    text = _COLOR.sub('', raw.output.removeprefix('\ufeff')).replace('\r\n', '\n')
    issues = []
    if filtered:
        issues.append(('FILTERED', 'PARTIAL'))
    if re.search(r'--\s*more\s*--', text, re.I):
        issues.append(('PAGINATED', 'PARTIAL'))
    if re.search(r'[\x00-\x08\x0b-\x1f\x7f-\x9f]', text):
        issues.append(('TERMINAL_CONTROL', 'INVALID'))
    lines = text.strip('\n').split('\n')
    hosts = set()
    body = []
    log_buffer = False
    for index, line in enumerate(lines):
        prompt = _PROMPT.fullmatch(line.strip())
        content = prompt[2] if prompt else line.strip()
        if prompt:
            hosts.add(prompt[1].casefold())
        is_echo = re.match(r'^show(?:\s|$)', content, re.I)
        if is_echo:
            if index:
                issues.append(('MULTIPLE_COMMANDS', 'INVALID'))
            try:
                echoed, echo_filter = identify(content, registry=registry)
                if echoed != target:
                    issues.append(('COMMAND_MISMATCH', 'INVALID'))
                if echo_filter:
                    issues.append(('FILTERED', 'PARTIAL'))
            except ValueError:
                issues.append(('COMMAND_MISMATCH', 'INVALID'))
            continue
        if prompt:
            if content or index not in (0, len(lines) - 1):
                issues.append(('MULTIPLE_COMMANDS', 'INVALID'))
            continue
        expected_negative = (target.command in ('show snmp', 'show snmp community')
                             and content.casefold() == AGENT_DISABLED)
        expected_negative |= target.command == 'show ip ssh' and line.strip().casefold() in SSH_NEGATIVES
        expected_negative |= target.command == 'show crypto key mypubkey rsa' and bool(_GENERATED.fullmatch(line.strip()))
        expected_negative |= target.command == 'show cdp' and bool(CDP_DISABLED.fullmatch(content))
        if target.command == 'show logging' and LOG_BUFFER.fullmatch(content):
            log_buffer = True
        percent_error = line.lstrip().startswith('%') and not (log_buffer and _SYSLOG_EVENT.match(line))
        if not expected_negative and (percent_error or _ERROR.match(line)):
            issues.append(('CLI_ERROR', 'INVALID'))
        if _TRUNCATION.search(line):
            issues.append(('TRUNCATED', 'PARTIAL'))
        body.append(line)
    identity = 'unverified'
    if len(hosts) > 1 or (hosts and hostname and hosts != {hostname.casefold()}):
        identity = 'mismatch'
        issues.append(('DEVICE_MISMATCH', 'INVALID'))
    elif hosts and hostname:
        identity = 'hostname_matches'
    cleaned = '\n'.join(body).strip()
    if not cleaned:
        issues.append(('EMPTY_OUTPUT', 'INVALID'))
    return Inspection(cleaned, identity, list(dict.fromkeys(issues)), frozenset(hosts))


def normalize_captures(raw_captures, hostname, *, registry=None):
    registry = REGISTRY if registry is None else registry
    prepared = []
    groups = defaultdict(list)
    for raw in raw_captures:
        target, filtered = identify(raw.command, registry=registry)
        item = inspect(raw, target, filtered, hostname, registry=registry)
        prepared.append((raw, target, item))
        groups[target].append(item)
    observed_hosts = set().union(*(item.hosts for _, _, item in prepared))
    if not hostname and len(observed_hosts) > 1:
        for _, _, item in prepared:
            if item.hosts:
                item.identity = 'mismatch'
                if ('DEVICE_MISMATCH', 'INVALID') not in item.issues:
                    item.issues.append(('DEVICE_MISMATCH', 'INVALID'))
    times = defaultdict(set)
    for raw, target, _ in prepared:
        if raw.collected_at:
            times[target].add(datetime.fromisoformat(raw.collected_at))
    for items in groups.values():
        if len(items) > 1:
            # Distinct text for the same target is an unresolved source conflict.
            same = all(item.body == items[0].body for item in items)
            for item in items:
                item.issues.append(('DUPLICATE' if same else 'CONFLICTING_OUTPUTS', 'PARTIAL'))
    captures = []
    for index, (raw, target, item) in enumerate(prepared, 1):
        adapter = registry[target.command]
        parser = 'common-preflight-v1'
        if item.issues:
            status = 'INVALID' if any(s == 'INVALID' for _, s in item.issues) else 'PARTIAL'
            result = ParserResult(status=status)
        elif adapter is None:
            item.issues.append(('NO_ADAPTER', 'UNSUPPORTED'))
            result = ParserResult(status='UNSUPPORTED')
        else:
            parser = adapter.version
            try:
                result = ParserResult.model_validate(adapter.parse(target, item.body))
                if any(f.name not in RELEVANT_FIELDS[target.command] for f in result.fields):
                    raise ValueError('Unexpected adapter field')
                item.issues.extend((code, 'INVALID') for code in result.diagnostics)
                reported_host = result.value('hostname')
                if reported_host:
                    expected_hosts = item.hosts | ({hostname.casefold()} if hostname else set())
                    if expected_hosts and expected_hosts != {reported_host.casefold()}:
                        item.identity = 'mismatch'
                        item.issues.append(('DEVICE_MISMATCH', 'INVALID'))
                        result = ParserResult(status='INVALID')
                    elif hostname:
                        item.identity = 'hostname_matches'
            except Exception:
                result = ParserResult(status='INVALID')
                item.issues.append(('PARSER_ERROR', 'INVALID'))
        completeness = 'unknown'
        if raw.declared_completeness == 'partial' or result.status == 'PARTIAL':
            completeness = 'partial'
        elif raw.declared_completeness == 'complete' and result.exhaustive:
            completeness = 'complete'
        time_relation = 'declared_only' if raw.collected_at else 'undated'
        if raw.collected_at and len(times[target]) > 1:
            time_relation = 'different_collection_times'
        known = {field.name: field.coverage for field in result.fields}
        coverage = tuple(FieldCoverage(name=name, state=known.get(name, 'UNKNOWN'))
                         for name in RELEVANT_FIELDS[target.command])
        captures.append(Capture(capture_id=f'capture-{index}', target=target, scope=target.scope,
                                collected_at=raw.collected_at, time_relation=time_relation, identity=item.identity, parser=parser,
                                result=result, field_coverage=coverage, declared_completeness=raw.declared_completeness,
                                qualified_completeness=completeness,
                                diagnostics=tuple(code for code, _ in item.issues)))
    return tuple(captures)
