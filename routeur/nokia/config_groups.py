"""Hierarchical Nokia group resolution for qualified scalar and existing list targets."""
import re

from .audit_scope import DEPENDENCIES
from .core import ROOT, pointer
from .defaults import DEFAULTS
from .inventory import KEYS
from .resolution import Resolved, read, reference_to, rows

SCALARS = frozenset(
    tuple(path.split('/')) for path in (
        'system/login-control/ssh/inbound-max-sessions',
        'system/login-control/ssh/outbound-max-sessions',
        'system/login-control/pre-login-message/message',
        'system/login-control/idle-timeout',
        'system/security/user-params/attempts/count',
        'system/security/user-params/attempts/lockout',
        'system/security/user-params/local-user/password/complexity-rules/minimum-length',
        'system/security/user-params/local-user/password/complexity-rules/required/lowercase',
        'system/security/user-params/local-user/password/complexity-rules/required/uppercase',
        'system/security/user-params/local-user/password/complexity-rules/required/numeric',
        'system/security/user-params/local-user/password/complexity-rules/required/special-character',
        *(f'{instance}/bgp/{level}{leaf}'
          for instance in ('router','service/vprn') for level in ('','group/','neighbor/')
          for leaf in ('enforce-first-as','peer-as','ttl-security','type','local-address',
                       'local-as/as-number','family/ipv4','family/ipv6','admin-state')),
        *DEPENDENCIES[768], *DEPENDENCIES[772], *DEPENDENCIES[773],
        'service/vprn/admin-state', 'service/vprn/bgp-ipvpn/mpls/admin-state',
        'service/vprn/bgp-ipvpn/mpls/route-distinguisher',
        *(path for path in DEFAULTS if path.startswith((
            'system/security/ssh/', 'system/security/user-params/local-user/user/',
            'system/security/aaa/remote-servers/',
        )) and '/tacplus/accounting/' not in path and '/tacplus/authorization/' not in path),
    )
)
PREFIXES = frozenset(path[:length] for path in SCALARS for length in range(len(path)))


def schema_parts(path):
    return tuple(part for part in path if isinstance(part,str))


def match_identity(selector, value):
    if type(selector) is str and selector.startswith('<') and selector.endswith('>'):
        pattern = selector[1:-1]
        if not re.fullmatch(r'[A-Za-z0-9_:/-]*\.\*', pattern):
            return None
        return type(value) is str and value.startswith(pattern[:-2])
    return type(selector) is type(value) and selector == value


def scalar_template(obj, path, native, prefix=(), identity_keys=()):
    values = {}
    if not isinstance(obj, dict):
        return None
    seen = set()
    for raw, value in obj.items():
        key = raw.removeprefix('nokia-conf:')
        if key in seen:
            return None
        seen.add(key)
        if (not prefix and key == 'name') or key in identity_keys:
            continue
        qualified = prefix + (key,)
        schema = schema_parts(qualified)
        if schema in SCALARS and type(value) in (str, int, bool):
            values[qualified] = value, path + (raw,)
        elif schema in PREFIXES and isinstance(value, dict):
            child = scalar_template(value, path + (raw,), read(native,(ROOT,),(key,)).value, qualified)
            if child is None:
                return None
            values.update(child)
        elif schema in PREFIXES and isinstance(value,list) and '/'.join(schema) in KEYS:
            keys = KEYS['/'.join(schema)]
            targets = rows(native,(ROOT,),(key,))
            used = set()
            for index, template in enumerate(value):
                selectors = [read(template,(ROOT,),(identity,)).value for identity in keys]
                if not all(type(selector) in (str,int) and selector != '' for selector in selectors):
                    return None
                matches = []
                for row, row_path in targets:
                    verdicts = [match_identity(selector, read(row,row_path,(identity,)).value)
                                for identity,selector in zip(keys,selectors)]
                    if None in verdicts:
                        return None
                    if all(verdicts):
                        matches.append((row,row_path[-1]))
                if not matches and not any(isinstance(selector,str) and selector.startswith('<') for selector in selectors):
                    return None
                for row, native_index in matches:
                    if native_index in used:
                        return None
                    used.add(native_index)
                    child = scalar_template(template,path+(raw,index),row,qualified+(native_index,),keys)
                    if child is None:
                        return None
                    values.update(child)
        else:
            return None
    return values


def resolve_groups(root, diagnostics):
    """Resolve scalar applications at qualified branches in descending priority."""
    definitions = read(root, (ROOT,), ('groups', 'group'))
    if definitions.status != 'RESOLVED' or not isinstance(definitions.value, list):
        return {}, diagnostics
    candidates = rows(root, (ROOT,), ('groups', 'group'))
    if len(candidates) != len(definitions.value) or any(
            read(item, path, ('name',)).status != 'RESOLVED' for item, path in candidates):
        return {}, diagnostics
    branches = {}

    def visit(obj, path, prefix=()):
        if isinstance(obj,dict):
            branches[prefix] = (
                path, read(obj, path, ('apply-groups',)), read(obj, path, ('apply-groups-exclude',)),
            )
            for raw, child in obj.items():
                key = raw.removeprefix('nokia-conf:')
                if schema_parts(prefix) + (key,) in PREFIXES:
                    visit(child,path+(raw,),prefix+(key,))
        elif isinstance(obj,list):
            for index, child in enumerate(obj):
                visit(child,path+(index,),prefix+(index,))

    visit(root,(ROOT,))
    values = {}
    resolved_directives = set()
    qualified_groups = {}
    for prefix in sorted(branches,key=len,reverse=True):
        path, applications, exclusions = branches[prefix]
        if applications.status == 'UNKNOWN':
            continue
        names = group_names(applications)
        if names is None:
            continue
        selected = {}
        for index, name in enumerate(names):
            app_path = applications.paths[0] + (index,)
            app = Resolved('apply-groups', applications.scope, 'RESOLVED', 'EXPLICIT', name, (app_path,))
            target = reference_to(app, candidates, 'name')
            if target.status != 'RESOLVED':
                break
            template = scalar_template(*target.value, root)
            if template is None:
                break
            for key, (value, source) in template.items():
                if key[:len(prefix)] != prefix:
                    continue
                if any(name in (group_names(other_exclusions) or ()) for other, (_, _, other_exclusions) in branches.items()
                       if len(prefix) <= len(other) < len(key) and key[:len(other)] == other):
                    continue
                selected.setdefault(key, (value, (source, app_path)))
        else:
            for key, item in selected.items():
                values.setdefault(key, item)
            resolved_directives.add(pointer(path))
            qualified_groups[prefix] = names

    for prefix, (path, applications, exclusions) in branches.items():
        excluded = group_names(exclusions)
        if exclusions.status == 'UNKNOWN':
            continue
        known = {name for ancestor, names in qualified_groups.items()
                 if prefix[:len(ancestor)] == ancestor for name in names}
        if (excluded is None or not set(excluded) <= known or
                (applications.status != 'UNKNOWN' and prefix not in qualified_groups)):
            resolved_directives.discard(pointer(path))
        else:
            resolved_directives.add(pointer(path))

    remaining = []
    for diagnostic in diagnostics:
        if diagnostic['code'] != 'GROUP_INHERITANCE_UNRESOLVED':
            remaining.append(diagnostic)
            continue
        paths = [path for path in diagnostic['paths'] if path not in resolved_directives]
        if paths:
            remaining.append(dict(diagnostic, paths=paths))
    return values, remaining


def group_names(result):
    value = result.value
    if (result.status == 'RESOLVED' and isinstance(value, list) and len(value) <= 8
            and all(isinstance(name, str) and name for name in value)
            and len(set(value)) == len(value)):
        return value
    return None
