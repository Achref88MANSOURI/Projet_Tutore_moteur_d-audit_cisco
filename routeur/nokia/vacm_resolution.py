"""View-based SNMP access decisions over the configured VACM inventory."""
from dataclasses import replace
import re

from .resolution import UNOBSERVED, read, read_collection

SNMP = ('system', 'security', 'snmp')
KEYS = ('group', 'context', 'security-model', 'security-level')
LEVELS = ('no-auth-no-privacy', 'auth-no-privacy', 'privacy')
MODELS = ('snmpv1', 'snmpv2c', 'usm')
RFC = 'https://www.rfc-editor.org/rfc/rfc3415.html'


def name(value):
    return isinstance(value, str) and bool(value.strip())


def read_rules(root, path):
    return read_collection(root, path, SNMP + ('access',), keys=KEYS)


def rule_fields(obj, path):
    return (read(obj, path, ('group',), valid=name),
            read(obj, path, ('context',), valid=lambda value: isinstance(value, str)),
            read(obj, path, ('security-model',), valid=lambda value: value in MODELS),
            read(obj, path, ('security-level',), valid=lambda value: value in LEVELS))


def select(rules, group, context, model, level):
    """Select an exact context, then the longest prefix and highest eligible level."""
    if rules.status not in ('OBSERVED', 'EMPTY', 'ABSENT'):
        return rules.observation
    choices = []
    for obj, path in rules.entries:
        group_key, prefix, security, minimum = rule_fields(obj, path)
        if group_key.status == 'RESOLVED' and group_key.value != group.value:
            continue
        for item in (group_key, prefix, security, minimum):
            if item.status != 'RESOLVED':
                return item
        if security.value != model or LEVELS.index(minimum.value) > LEVELS.index(level):
            continue
        mode = read(obj, path, ('prefix-match',), valid=lambda value: value in ('exact', 'prefix'))
        if mode.status != 'RESOLVED' and mode.reason != UNOBSERVED:
            return mode
        exact = context == prefix.value
        if not exact and (mode.value != 'prefix' or not context.startswith(prefix.value)):
            continue
        rank = (exact, len(prefix.value), LEVELS.index(minimum.value))
        choices.append((rank, obj, path))
    if not choices:
        return replace(group, status='UNKNOWN', value=None, reference=RFC,
                       reason='No matching VACM row in the configured inventory')
    highest = max(item[0] for item in choices)
    winners = [(obj, path) for rank, obj, path in choices if rank == highest]
    if len(winners) != 1:
        return replace(group, status='AMBIGUOUS', value=None, paths=group.paths + tuple(p for _, p in winners),
                       reference=RFC, reason='Duplicate effective VACM access rows')
    return replace(group, origin='DERIVED', value=winners[0], paths=group.paths + (winners[0][1],), reference=RFC)


def view_has_objects(views, reference):
    """Prove a nonempty view for explicit, unmasked OID subtrees."""
    if reference.reason == UNOBSERVED:
        return replace(reference, status='RESOLVED', origin='DERIVED', value=False, reference=RFC)
    if reference.status != 'RESOLVED':
        return reference
    if views.status in ('INVALID', 'AMBIGUOUS'):
        return views.observation
    if reference.value in ('iso', 'no-security') and not any(
            read(obj, path, ('view-name',)).value == reference.value for obj, path in views.entries):
        return replace(reference, origin='DERIVED', value=True, reference=RFC)
    selected = []
    for obj, path in views.entries:
        if read(obj, path, ('view-name',)).value != reference.value:
            continue
        subtree = read(obj, path, ('subtree',), valid=lambda value: isinstance(value, str) and len(value) <= 256
                       and re.fullmatch(r'\.?[0-9]{1,10}(?:\.[0-9]{1,10})*', value) is not None)
        kind = read(obj, path, ('type',), valid=lambda value: value in ('included', 'excluded'))
        mask = read(obj, path, ('mask',), valid=lambda value: isinstance(value, str)
                    and re.fullmatch(r'(?:0[xX])?(?:[0-9a-fA-F]{2}){1,8}', value) is not None)
        if subtree.status != 'RESOLVED' or kind.status != 'RESOLVED':
            return replace(reference, status='UNKNOWN', value=None, paths=reference.paths + (path,),
                           reason='View contains an unqualified subtree or inclusion type')
        if mask.reason != UNOBSERVED and (
                mask.status != 'RESOLVED' or set(mask.value.lower().removeprefix('0x')) != {'f'}):
            return replace(reference, status='UNKNOWN', value=None, paths=reference.paths + (path,),
                           reason='View mask does not describe an exact OID subtree')
        oid = tuple(map(int, subtree.value.lstrip('.').split('.')))
        selected.append((oid, kind.value, path))
    if not selected:
        return replace(reference, status='UNKNOWN', value=None, reason='Referenced VACM view is not resolved')
    if len(set(oid for oid, _, _ in selected)) != len(selected):
        return replace(reference, status='AMBIGUOUS', value=None,
                       paths=reference.paths + tuple(p for _, _, p in selected), reason='Duplicate OID subtrees')
    # An included subtree's root is a witness that no strictly longer
    # excluded prefix can remove. A covering shorter prefix loses precedence.
    return replace(reference, value=any(kind == 'included' for _, kind, _ in selected),
                   origin='DERIVED', paths=reference.paths + tuple(p for _, _, p in selected), reference=RFC)


def access_views(root, path):
    return read_collection(root, path, SNMP + ('view',), keys=('view-name', 'subtree'))
