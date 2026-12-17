"""CIS 1.1.5 and 1.2.8 over an explicitly resolved terminal inventory."""
from dataclasses import dataclass

from ..models import AuditStatus as S
from .cis_relations import authentication_lines


@dataclass
class TerminalAssessment:
    result: tuple
    sources: tuple[str, ...]
    missing: tuple[int, ...] = ()
    reason_code: str | None = None


def evaluate_tty(raw, control_id, context):
    inv = context.tty
    sources = [inv.capture.capture_id]
    if inv.conflict:
        return TerminalAssessment((S.NEEDS_REVIEW, [], 'Terminal inventory conflicts with the platform or configured TTY scope.'),
                                  (*sources, *inv.conflicting_details), reason_code='SOURCE_CONFLICT')
    if inv.complete and not inv.terminals:
        return TerminalAssessment((S.NOT_APPLICABLE, [], 'The qualified physical line inventory contains no TTY.'), tuple(sources))

    login = control_id == '1.1.5'
    prop = 'auth' if login else 'timeout'
    gaps = context.incomplete_families
    header_gap = any(f'line_{kind}_{prop}_header' in gaps for kind in ('tty', 'absolute'))
    aaa_gap = bool({'aaa_login', 'aaa_enabled_effective', 'aaa_members', 'aaa_servers'} & gaps)
    lines = raw['system']['management'].get('lines') or []
    aaa = raw['system'].get('aaa') or {}
    lists = {m['name'] for m in aaa.get('authentication_method_lists') or ()
             if m.get('service') == 'login' and m.get('privilege_level') is None}
    unresolved = not inv.complete or not inv.terminals
    paths = []
    missing = []
    conflicts = []
    rejected = []
    failures = []
    login_results = {}
    for entry in inv.terminals:
        ordinal = entry.line.absolute_id
        index = entry.config_indices[0] if entry.config_indices else None
        line = lines[index] if index is not None else {}
        prefix = ['system', 'management', 'lines', str(index)]
        kind = 'tty' if line.get('name', '').startswith('tty ') else 'absolute'
        gap = header_gap or f'line_{kind}_{prop}_subject:{line.get("name")}' in gaps
        if entry.ambiguous_alias or gap:
            unresolved = True
            continue
        if login:
            if aaa_gap:
                unresolved = True
                continue
            association = (line.get('authentication') or {}).get('method_list')
            if context.qualifies() and (not association or association not in lists):
                reason = ('the explicit login authentication association required by CIS 1.1.5 is absent; '
                          'this does not establish absence of effective authentication, since a default list may apply.'
                          if not association else 'the explicit login association references a nonexistent login method list.')
                failures.append(f'TTY {ordinal}: {reason}')
                if association:
                    paths.append(prefix + ['authentication', 'method_list'])
                continue
            if index is None:
                unresolved = True
                continue
            if index not in login_results:
                login_results[index] = authentication_lines(raw, kind, context, selected=[(index, line)])
            status, proof, reason = login_results[index]
            if proof and not isinstance(proof[0], list):
                proof = [proof]
            paths.extend(proof)
            if status == S.FAIL:
                failures.append(f'TTY {ordinal}: {reason}')
            if status != S.PASS or not context.qualifies():
                unresolved = True
            continue
        configured = line.get('idle_timeout_seconds')
        detail = entry.detail
        observed = None
        if detail:
            sources.append(detail.capture_id)
            if detail.diagnostics or detail.result.value('line_type') not in (None, 'TTY'):
                if detail.diagnostics and not {'CONFLICTING_OUTPUTS', 'CONFLICTING_FIELDS',
                                               'CONFLICTING_LINE_TYPE'}.intersection(detail.diagnostics):
                    rejected.append(ordinal)
                    unresolved = True
                    missing.append(ordinal)
                else:
                    conflicts.append(ordinal)
                continue
            observed = detail.result.value('idle_exec_seconds')
        if configured is not None:
            paths.append(prefix + ['idle_timeout_seconds'])
        if observed is not None and configured is not None and observed != configured:
            conflicts.append(ordinal)
            continue
        seconds = observed if observed is not None else configured
        if seconds is None:
            missing.append(ordinal)
            unresolved = True
        elif not 1 <= seconds <= 600:
            failures.append(f'TTY {ordinal}: Idle EXEC is disabled or exceeds 600 seconds.')
        elif not ((configured is not None and context.qualifies()) or
                  (observed is not None and detail.qualified_completeness == 'complete')):
            unresolved = True
            missing.append(ordinal)

    if failures:
        status, reason = S.FAIL, failures[0]
    elif conflicts:
        status, reason = S.NEEDS_REVIEW, f'Conflicting line evidence for TTY {conflicts[0]}.'
    elif unresolved:
        status, reason = S.NEEDS_REVIEW, 'TTY inventory, identity mapping or required properties remain incomplete.'
    else:
        status = S.PASS
        reason = ('Every inventoried TTY has a configured AAA association with resolved login methods.'
                  if login else 'Idle EXEC is within 1 to 600 seconds on every inventoried TTY.')
    code = ('SOURCE_CONFLICT' if conflicts else 'CAPTURE_UNUSABLE' if rejected
            else 'INVENTORY_INCOMPLETE' if not inv.complete else None)
    unique_paths = [list(p) for p in dict.fromkeys(tuple(p) for p in paths)]
    return TerminalAssessment((status, unique_paths, reason), tuple(dict.fromkeys(sources)), tuple(missing), code)
