"""First-match evaluation over a caller-qualified packet class."""
from .resolution import Resolved, read, read_collection


def ordered_decision(obj, path, classify, action, default):
    """Evaluate an entire class using disjoint, covered or unknown matches."""
    entries = read_collection(obj, path, ('entry',), keys=('entry-id',))
    if entries.status in ('INVALID', 'AMBIGUOUS'):
        return entries.observation
    ordered = {}
    for entry, target in entries.entries:
        key = read(entry, target, ('entry-id',), valid=lambda value: type(value) is int and value > 0)
        if key.status != 'RESOLVED':
            return key
        if key.value in ordered:
            previous = ordered[key.value][1]
            return Resolved('entry-id', key.scope, 'AMBIGUOUS', paths=(previous, target),
                            reason='Duplicate filter rule ordering key')
        ordered[key.value] = entry, target
    for _, (entry, target) in sorted(ordered.items()):
        relation = classify(entry, target)
        if relation.status != 'RESOLVED':
            return relation
        if relation.value:
            return action(entry, target, default)
    return default
