"""Relate a sealed terminal inventory to normalized line ranges in their native namespaces."""
from bisect import bisect_left, bisect_right
from dataclasses import dataclass

from normalizer.common.line_intervals import identity
from schemas.operational_evidence_v1 import Capture, TerminalLine


@dataclass(frozen=True)
class ResolvedTerminal:
    line: TerminalLine
    config_indices: tuple[int, ...]
    ambiguous_alias: bool
    detail: Capture | None


@dataclass(frozen=True)
class TerminalInventory:
    capture: Capture
    complete: bool
    conflict: bool
    terminals: tuple[ResolvedTerminal, ...]
    conflicting_details: tuple[str, ...] = ()


@dataclass(frozen=True)
class ObservedPlatform:
    sources: tuple[str, ...]
    family: str | None
    version: str | None
    diagnostic: str | None

    @property
    def conflict(self):
        # Historical eligibility veto. Only some vetoes are contradictions.
        return self.diagnostic in {'DUPLICATE', 'DEVICE_MISMATCH', 'CONFLICTING_OUTPUTS',
                                   'VERSION_MISMATCH', 'FAMILY_MISMATCH'}

    @property
    def blocked(self):
        return self.conflict or self.diagnostic == 'UNQUALIFIED_RELEASE'

    @property
    def reason(self):
        if self.diagnostic in {'CONFLICTING_OUTPUTS', 'VERSION_MISMATCH', 'FAMILY_MISMATCH'}:
            return 'SOURCE_CONFLICT'
        return 'EVIDENCE_INSUFFICIENT'


def resolve_platform(document, captures, platform_family):
    versions = [c for c in captures if c.target.command == 'show version']
    if not versions:
        return None
    sources = tuple(c.capture_id for c in versions)
    issues = {code for c in versions for code in c.diagnostics}
    for code in ('DEVICE_MISMATCH', 'CONFLICTING_OUTPUTS', 'DUPLICATE'):
        if code in issues:
            return ObservedPlatform(sources, None, None, code)
    capture = versions[0]
    family = capture.result.value('os_family')
    version = capture.result.value('version')
    release = document['device'].get('software_version')
    diagnostic = None
    if family and platform_family != family:
        diagnostic = 'FAMILY_MISMATCH'
    elif family == 'ios' and release and version and release != version and not version.startswith(release + '('):
        diagnostic = 'VERSION_MISMATCH'
    elif version and not version.startswith('15.'):
        diagnostic = 'UNQUALIFIED_RELEASE'
    elif not version:
        # A rejected single import supplies no fact and does not veto independent configuration.
        diagnostic = next(iter(capture.diagnostics), capture.result.status)
    return ObservedPlatform(sources, family, version, diagnostic)


def resolve_terminals(document, captures, platform_family, platform):
    summaries = [c for c in captures if c.target.command == 'show line' and not c.target.arguments]
    if len(summaries) != 1:
        return None
    summary = summaries[0]
    rows = summary.result.value('tty_inventory')
    if not rows or summary.diagnostics:
        return None
    conflict = platform_family != 'ios'
    if platform and platform.blocked:
        conflict = True
    ranges = {'absolute': [], 'tty': []}
    for index, item in enumerate(document['system']['management'].get('lines') or []):
        try:
            span = identity(item['name'])
        except ValueError:
            continue
        if span.kind in ranges:
            ranges[span.kind].append((span.first, span.last, index))
    for spans in ranges.values():
        spans.sort()
    starts = {k: [first for first, _, _ in spans] for k, spans in ranges.items()}
    details = {int(c.target.arguments[0]): c for c in captures
               if c.target.command == 'show line' and c.target.arguments}
    complete = summary.qualified_completeness == 'complete'
    conflicting_details = []
    if complete:
        types = {row.absolute_id: row.line_type for row in rows}
        ids = sorted(types)
        for first, last, _ in ranges['absolute']:
            if bisect_right(ids, last) - bisect_left(ids, first) != last - first + 1:
                conflict = True
        for ordinal, detail in details.items():
            if detail.result.value('line_identity') == ordinal and (
                    ordinal not in types or detail.result.value('line_type') not in (None, types[ordinal])):
                conflict = True
                conflicting_details.append(detail.capture_id)
    resolved = []
    for row in rows:
        if row.line_type != 'TTY':
            continue
        matches = []
        for kind, number in (('absolute', row.absolute_id), ('tty', row.relative_id)):
            if number is not None:
                pos = bisect_right(starts[kind], number) - 1
                if pos >= 0 and ranges[kind][pos][1] >= number:
                    matches.append(ranges[kind][pos][2])
        ambiguous = bool(ranges['tty'] and row.relative_id is None) or len(matches) > 1
        resolved.append(ResolvedTerminal(row, tuple(matches), ambiguous, details.get(row.absolute_id)))
    if complete and ranges['tty'] and all(e.line.relative_id is not None for e in resolved):
        relative_ids = sorted(e.line.relative_id for e in resolved)
        for first, last, _ in ranges['tty']:
            if bisect_right(relative_ids, last) - bisect_left(relative_ids, first) != last - first + 1:
                conflict = True
    return TerminalInventory(summary, complete, conflict, tuple(resolved), tuple(conflicting_details))
