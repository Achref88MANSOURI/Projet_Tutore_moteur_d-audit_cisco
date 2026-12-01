"""Uncertainty over normalized facts only; no configuration text or file I/O."""
from .registry import affected_groups


class Uncertainty:
    def __init__(self, scopes, facts, unknown, diagnostics, completeness):
        self.scopes = {s.id: s for s in scopes}
        self.global_gap = completeness != 'complete'
        self.gaps = []
        for u in unknown:
            self.gaps.append((u.scope_id, affected_groups(u.name)))
        for issue in diagnostics:
            # Older contracts have no scope metadata: keep their broad caution.
            groups = {issue.directive} if issue.directive else None
            self.gaps.append((issue.scope_id, groups))
        for fact in facts:
            if fact.directive == 'load_module':
                self.global_gap = True
            elif fact.directive in {'more_set_headers', 'more_clear_headers', 'add_header_inherit'}:
                self.gaps.append((fact.scope_id, affected_groups(fact.directive)))

    def ancestors(self, sid):
        seen = set()
        while sid is not None and sid not in seen:
            seen.add(sid)
            sid = self.scopes[sid].parent_id
        return seen

    def affects(self, sid, names):
        if self.global_gap:
            return True
        lineage = self.ancestors(sid)
        return any((scope is None or scope in lineage) and
                   (groups is None or bool(groups.intersection(names)))
                   for scope, groups in self.gaps)
