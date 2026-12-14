"""Conservative source gates and impact of uninterpreted declarations."""
from dataclasses import dataclass

PLATFORM = 'PLATFORM_OR_RELEASE_UNQUALIFIED'
SOURCE = 'CAPTURE_SOURCE_OR_COMPLETENESS_UNPROVEN'
INHERITANCE = 'INHERITANCE_UNRESOLVED'
STRUCTURE = 'CAPTURE_CONTAINS_UNQUALIFIED_LINES'


def command_namespace(syntax):
    tokens = syntax.split()
    return tokens[1] if tokens[0] == 'undo' else tokens[0]


def dependency_namespaces(control):
    directives = control['cli_commands'] + control['dependencies']['relations']
    return frozenset(command_namespace(row['syntax']) for row in directives)


@dataclass(frozen=True)
class Qualification:
    global_reasons: tuple[str, ...]
    global_lines: tuple[int, ...]
    namespace_lines: dict[str, tuple[int, ...]]

    def for_control(self, control):
        dependencies = dependency_namespaces(control)
        lines = tuple(sorted({*self.global_lines, *(
            line for namespace, lines in self.namespace_lines.items() if namespace in dependencies
            for line in lines
        )}))
        reasons = self.global_reasons
        if lines and STRUCTURE not in reasons:
            reasons += (STRUCTURE,)
        return reasons, lines

    @property
    def reasons(self):
        if self.namespace_lines and STRUCTURE not in self.global_reasons:
            return self.global_reasons + (STRUCTURE,)
        return self.global_reasons


def qualify(configuration):
    parsed = configuration.parsed
    reasons = []
    if not parsed.platform_qualified:
        reasons.append(PLATFORM)
    if not (parsed.capture_echo_seen and parsed.export_kind == 'include-default'
            and parsed.declared_complete and parsed.terminator_seen):
        reasons.append(SOURCE)
    if configuration.inheritance_status != 'not_observed':
        reasons.append(INHERITANCE)

    # Only root leaves of a documented closed namespace can be localized.
    # Unknown parents, markers, malformed rows and inheritance remain global.
    parents = {line for statement in parsed.statements for line in statement.parents}
    scoped = {}
    unsafe = []
    for s in parsed.statements:
        if not s.marker and s.status in ('recognized', 'structure', 'metadata'):
            continue
        if (s.impact_namespace and s.status == 'unknown' and not s.marker
                and not s.parents and not s.indent and s.line not in parents):
            scoped.setdefault(s.impact_namespace, []).append(s.line)
        else:
            unsafe.append(s.line)

    source_issues = {'MISSING_RETURN', 'PLATFORM_NOT_DOCUMENTED', 'EXPORT_KIND_UNKNOWN'}
    if unsafe or any(issue.split(':', 1)[0] not in source_issues for issue in parsed.issues):
        reasons.append(STRUCTURE)
    return Qualification(tuple(reasons), tuple(unsafe), {key: tuple(lines) for key, lines in scoped.items()})
