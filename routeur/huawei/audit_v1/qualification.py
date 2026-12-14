"""Local impact of configuration lines that did not yield trustworthy facts."""
from dataclasses import dataclass

INHERITANCE = 'INHERITANCE_UNRESOLVED'
STRUCTURE = 'DEPENDENCY_LINES_UNRESOLVED'
INVENTORY = 'INVENTORY_UNRESOLVED'
ALIASES = {'ntp': 'ntp-service'}


def command_namespace(syntax):
    tokens = syntax.split()
    return tokens[1] if tokens[0] == 'undo' else tokens[0]


def dependency_namespaces(control, revision=None):
    directives = control['cli_commands'] + control['dependencies']['relations']
    namespaces = {command_namespace(row['syntax']) for row in directives}
    for row in directives:
        namespaces.update(command_namespace(view) for view in row['view'].split(' > ')[1:] if view.strip())
    if revision is None and control['core_classification'] == 'CORE-B':
        namespaces.add('sysname')
    if control['control_id'] in ('MP-27', 'MP-28', 'MP-29', 'CP-14', 'CP-15', 'CP-16'):
        namespaces.add('interface')
    namespaces.update((revision or {}).get('dependencies', ()))
    return {ALIASES.get(name, name) for name in namespaces}


@dataclass(frozen=True)
class Qualification:
    uncertain: tuple
    recognized: bool
    namespaces: dict[int, str]

    def for_control(self, control, *, evidence=(), inventory=False, revision=None):
        dependencies = dependency_namespaces(control, revision)
        evidence = set(evidence)
        related = []
        inheritance = []
        for row in self.uncertain:
            namespace = ALIASES.get(row.impact_namespace, row.impact_namespace)
            # Apply-group may override all values in its attached view.
            if row.impact_namespace == 'apply-command-group':
                if (not row.parents or evidence.intersection(row.parents)
                        or (inventory and any(self.namespaces.get(parent) in dependencies for parent in row.parents))):
                    inheritance.append(row.line)
                continue
            if row.parents:
                scope_depends = any(self.namespaces.get(parent) in dependencies for parent in row.parents)
                may_change_fact = namespace is None or namespace in dependencies
                if may_change_fact and (evidence.intersection(row.parents) or (inventory and scope_depends)):
                    related.append(row.line)
            elif namespace in dependencies or (inventory and namespace is None):
                related.append(row.line)
        reasons = ()
        if inheritance:
            reasons += (INHERITANCE,)
        if related:
            reasons += (STRUCTURE,)
        if inventory and not self.recognized:
            reasons += (INVENTORY,)
        return reasons, tuple(sorted(set(related + inheritance)))

    @property
    def reasons(self):
        return (STRUCTURE,) if self.uncertain else ()


def qualify(configuration):
    statements = configuration.parsed.statements
    groups = {s.line for s in statements if s.command == 'command_group'}
    return Qualification(
        tuple(s for s in statements if
              (s.marker or s.impact_namespace == 'apply-command-group'
               or s.status not in ('recognized', 'structure', 'metadata'))
              and not groups.intersection(s.parents)),
        any(s.status == 'recognized' and s.command != 'command_group' for s in statements),
        {s.line: s.impact_namespace for s in statements if s.impact_namespace},
    )
