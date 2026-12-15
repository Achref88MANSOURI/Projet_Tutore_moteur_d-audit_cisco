import re
from functools import lru_cache

from platforms import candidate_families
from .catalog import typed
from .models import Parsed, Statement
from .privacy import Credentials, opens_opaque_cipher
from .ttp_engine import extract_candidates, load_templates

PLATFORMS = frozenset({'NetEngine 8000 M14', 'NetEngine 8000 M8', 'NetEngine 8000 M4'})
RELEASE = 'V800R023C00SPC500'
MAX_CHARS = 16_000_000
MAX_LINES = 200_000
MAX_LINE = 8192
MAX_DEPTH = 64
IMPACT_PREFIXES = tuple(tuple(value.split()) for value in (
    'ipv6 nd ra', 'ipv6 nd dad', 'ipv6 nd security', 'ipv6 nd neighbor-limit', 'ipv6 nd hop-limit',
    'ipv6 extension-header routing', 'ipv6 extension-header hop-by-hop', 'ipv6 extension-header destination',
    'ipv6 nd', 'ipv6 address', 'ipv6 extension-header', 'ssh server cipher',
    'ssh server hmac', 'ssh server publickey', 'ssh server key-exchange', 'ssh server acl',
    'ssh server-source', 'ssh user', 'snmp-agent group', 'snmp-agent usm-user',
    'snmp-agent local-user', 'snmp-agent blacklist', 'snmp-agent protocol',
    'info-center loghost', 'ntp-service unicast-server', 'ntp-service authentication-keyid',
    'authentication-mode', 'idle-timeout', 'protocol inbound', 'user-interface', 'rule',
    'ip ip-prefix', 'traffic-policy', 'filter-policy', 'peer', 'description', 'ip address', 'ip binding',
))
_RELEASE = re.compile(r'V800R\d{3}C\d{2}(?:SPC\d{3})?', re.ASCII)
_ECHO = re.compile(r'<[^<>]{1,128}> *display current-configuration(?: (?P<kind>include-default|all|inactive))?')
_PROMPT = re.compile(r'<[^<>]{1,128}>')
_BANNER = re.compile(r'header (?:login|shell) information ([^\w\s])', re.ASCII)
_BLOCK_PREFIXES = ('command group ', 'header ', 'rsa peer-public-key ', 'dsa peer-public-key ',
                   'ecc peer-public-key ', '-----BEGIN ')
_NON_EXPORT = ('---- More', 'Error:', '% Error', '[', '<', 'display ')


@lru_cache(maxsize=1)
def _impact_namespaces():
    from .v1_syntax import audit_template

    names = set(load_templates()[1]) | set(audit_template()[1]) | {'apply-command-group'}
    # Namespace qualifiers also occur after "undo", while dispatch uses "undo".
    return {name: name for name in names - {'undo', '*'}}


def _impact_namespace(text, credentials):
    words = text.split(maxsplit=2)
    offset = int(bool(words) and words[0] == 'undo')
    name = _impact_namespaces().get(words[offset]) if len(words) > offset else None
    return name if name and not credentials.matches(name) else None


def parse_huawei(text: str, *, platform=None, release=None, export_kind='unknown',
                 declared_complete=False, audit_v1=False, _credentials=None, _audit_foreign=False, v2=False):
    if not isinstance(text, str) or len(text) > MAX_CHARS:
        raise ValueError('INPUT_LIMIT')
    if type(declared_complete) is not bool:
        if not audit_v1:
            raise ValueError('COMPLETENESS_TYPE')
        declared_complete = False
    if export_kind not in ('include-default', 'current-configuration', 'all', 'inactive', 'unknown'):
        if not audit_v1:
            raise ValueError('EXPORT_KIND')
        export_kind = 'unknown'
    platform = platform if isinstance(platform, str) and platform in PLATFORMS | {'NE40E'} else None
    release = release if isinstance(release, str) and _RELEASE.fullmatch(release) else None
    qualified = platform in PLATFORMS and release == RELEASE
    lines = text.removeprefix('\ufeff').replace('\r\n', '\n').split('\n')
    if len(lines) > MAX_LINES:
        raise ValueError('LINE_LIMIT')

    rows, malformed, root_lines = [], set(), set()
    credentials = _credentials if _credentials is not None else Credentials(audit_v1=audit_v1)
    for i, raw in enumerate(lines, 1):
        if len(raw) > MAX_LINE:
            raise ValueError('LINE_LENGTH_LIMIT')
        command = raw.strip(' ')
        if command.startswith(('~', '*')):
            command = command[1:].lstrip(' ')
        if command:
            credentials.scan(command)
        if any(c < ' ' or c in '\x7f\x85\u2028\u2029' for c in raw):
            malformed.add(i)
            continue
        if command:
            rows.append((i, command))
            if not raw.startswith(' '):
                root_lines.add(i)
    candidates = extract_candidates(rows, root_lines=root_lines, credentials=credentials, audit_v1=audit_v1, v2=v2)
    del rows

    statements, issues, stack = [], [], []
    ended, capture, configuration_seen = False, False, False
    group, multiline_end, header_version = None, None, None
    is_command_group = False
    template_line = None
    opaque_cipher = False
    for i, raw in enumerate(lines, 1):
        s = raw.strip(' ')
        indent = len(raw) - len(raw.lstrip(' '))
        if i in malformed:
            issues.append(f'CONTROL_OR_TAB:{i}')
            parents = tuple(node.line for node in stack if node.indent < indent) if audit_v1 else ()
            stack.clear()
            namespace = _impact_namespace(s, credentials) if audit_v1 else None
            statements.append(Statement(line=i, status='invalid', parents=parents,
                                        indent=indent if audit_v1 else 0, impact_namespace=namespace))
            continue
        if not s:
            continue
        if template_line is not None:
            if s == 'end-group' and not indent:
                statements.append(Statement(line=i, parents=(template_line,), status='structure'))
                template_line = None
                stack.clear()
                continue
            if not indent and s != '#':
                raise ValueError('INVALID_COMMAND_GROUP_BOUNDARY')
        if group is not None:
            if (s == multiline_end and not indent) or (opaque_cipher and s.endswith('%+%#')):
                statements.append(Statement(line=i, parents=(group,), status='structure'))
                group, multiline_end = None, None
                if not opaque_cipher:
                    stack.clear()
                opaque_cipher = False
                continue
            if s == 'return' and not indent and is_command_group:
                issues.append(f'GROUP_BOUNDARY_UNVERIFIED:{group}')
                group = None
                stack.clear()
            else:
                statements.append(Statement(line=i, parents=(group,), indent=indent, status='unknown'))
                continue
        if not statements and not indent and (echo := _ECHO.fullmatch(s)):
            observed_kind = echo['kind'] or 'current-configuration'
            capture = observed_kind == 'include-default'
            if export_kind not in ('unknown', observed_kind):
                issues.append(f'EXPORT_KIND_MISMATCH:{i}')
                qualified = False
            export_kind = observed_kind
            statements.append(Statement(line=i, status='metadata'))
            continue
        if not indent and not configuration_seen and not ended and s.startswith('!Software Version '):
            version = s.removeprefix('!Software Version ').strip()
            if _RELEASE.fullmatch(version):
                if ((header_version and version != header_version) or (release and version != release)):
                    issues.append(f'RELEASE_MISMATCH:{i}')
                    qualified = False
                header_version = version
            else:
                issues.append(f'INVALID_RELEASE_HEADER:{i}')
                qualified = False
            statements.append(Statement(line=i, status='metadata'))
            continue
        if ended:
            status = 'metadata' if not indent and _PROMPT.fullmatch(s) else 'invalid'
            if status == 'invalid':
                issues.append(f'AFTER_RETURN:{i}')
            statements.append(Statement(line=i, status=status))
            continue
        if s == 'return' and not indent:
            ended = True
            stack.clear()
            statements.append(Statement(line=i, status='structure'))
            continue
        if s == '#':
            while stack and stack[-1].indent >= indent:
                stack.pop()
            statements.append(Statement(line=i, indent=indent, status='structure'))
            continue
        if s.startswith(_NON_EXPORT) or s in ('commit', 'system-view', 'quit', 'save'):
            issues.append(f'NON_EXPORT_LINE:{i}')
            stack.clear()
            statements.append(Statement(line=i, status='invalid'))
            continue

        configuration_seen = True
        marker = s[0] if s[0] in '~*' else ''
        if marker:
            if not indent and s[1:2] == ' ':
                issues.append(f'MARKER_INDENT_AMBIGUOUS:{i}')
                stack.clear()
                statements.append(Statement(line=i, status='invalid', marker=marker))
                continue
            s = s[1:].lstrip(' ')
        while stack and stack[-1].indent >= indent:
            stack.pop()
        if len(stack) >= MAX_DEPTH:
            raise ValueError('DEPTH_LIMIT')
        parents = tuple(statement.line for statement in stack)
        context = 'root'
        if stack:
            context = stack[-1].command if stack[-1].status == 'recognized' else 'opaque'
            if context == 'v1_group_link':
                context = 'interface'
            if context == 'v1_acl6_named':
                context = 'v1_acl6'
            if context == 'v1_acl_named':
                context = 'acl'
            if context == 'v1_bgp_multicast':
                context = 'bgp_family'
            if context == 'v1_traffic_shared':
                context = 'traffic_policy'
        elif indent:
            context = 'opaque'
            issues.append(f'ORPHAN_INDENT:{i}')

        matches = candidates.get((i, context), ())
        if opens_opaque_cipher(s, audit_v1=audit_v1):
            issues.append(f'OPAQUE_MULTILINE:{i}')
            group = i
            is_command_group = False
            opaque_cipher = True
            statements.append(Statement(line=i, parents=parents, indent=indent, marker=marker, status='unknown',
                                        impact_namespace=_impact_namespace(s, credentials) if audit_v1 else None))
            continue
        statement = _statement(i, parents, indent, marker, s, matches, credentials, issues, audit_v1=audit_v1)
        if statement.status == 'recognized' and statement.command in ('interface_mtu', 'interface_ipv6_mtu'):
            if stack[-1].args.get('name','').lower().startswith(('loopback', 'null')):
                issues.append(f'INVALID_CONTEXT:{i}')
                statement = statement.model_copy(update={'status': 'invalid', 'args': {}})
        if statement.status == 'recognized' and statement.command in ('acl_any', 'acl_rule', 'acl_bare'):
            if not 2000 <= stack[-1].args['id'] <= 2999:
                issues.append(f'INVALID_CONTEXT:{i}')
                statement = statement.model_copy(update={'status': 'invalid', 'args': {}})
        if statement.status == 'recognized' and statement.command in ('v1_acl_advanced_source', 'v1_acl_advanced_pair',
                                                                      'v1_acl_advanced_any'):
            if not 3000 <= stack[-1].args['id'] <= 3999:
                issues.append(f'INVALID_CONTEXT:{i}')
                statement = statement.model_copy(update={'status': 'invalid', 'args': {}})
        if statement.status == 'recognized' and (
            (statement.command in ('v1_mbgp_limit', 'v1_mbgp_import', 'v1_mbgp_export')
             and stack[-1].command != 'v1_bgp_multicast' and not (v2 and statement.command != 'v1_mbgp_limit'))
            or (statement.command == 'v1_bgp_export' and stack[-1].args.get('family') != 'unicast')
        ):
            issues.append(f'INVALID_CONTEXT:{i}')
            statement = statement.model_copy(update={'status': 'invalid', 'args': {}})
        if audit_v1:
            namespace = _impact_namespace(s, credentials)
            if v2 and statement.status != 'recognized':
                # Only public grammar keywords can qualify the impact of an opaque row.
                tokens = s.removeprefix('undo ').split()
                for prefix in IMPACT_PREFIXES:
                    if tokens[:len(prefix)] == list(prefix):
                        namespace = '.'.join(prefix)
                        break
            statement = statement.model_copy(update={'impact_namespace': namespace})
        statements.append(statement)
        stack.append(statement)
        if v2 and statement.command == 'command_group' and statement.status == 'recognized':
            template_line = i
        elif not parents and not indent and s.startswith(_BLOCK_PREFIXES):
            group = i
            is_command_group = s.startswith('command group ')
            multiline_end = 'end-group' if is_command_group else None
            if banner := _BANNER.fullmatch(s):
                multiline_end = banner[1]
            if s.startswith('-----BEGIN ') and s.endswith('PRIVATE KEY-----'):
                multiline_end = s.replace('BEGIN', 'END', 1)
            issues.append(f'INHERITANCE_UNRESOLVED:{i}' if is_command_group else f'OPAQUE_MULTILINE:{i}')
        if not v2 and s.startswith(('apply-command-group', 'undo apply-command-group')):
            issues.append(f'INHERITANCE_UNRESOLVED:{i}')

    if template_line is not None:
        issues.append(f'GROUP_BOUNDARY_UNVERIFIED:{template_line}')
    if group is not None:
        issues.append(f'GROUP_BOUNDARY_UNVERIFIED:{group}')
    if not ended:
        issues.append('MISSING_RETURN')
    if not statements:
        issues.append('EMPTY_INPUT')
    # Opaque bodies are excluded from family detection. A recognizable foreign
    # line there is text belonging to its enclosing declaration.
    foreign_input = '\n'.join(lines[s.line-1] for s in statements
                              if not s.parents and s.line not in malformed)
    if any(family != 'huawei_vrp8' for family in candidate_families(foreign_input)):
        if not _audit_foreign:
            raise ValueError('HUAWEI_FOREIGN_CONFIGURATION_SIGNATURE')
        issues.append('FOREIGN_CONFIGURATION_SIGNATURE')
    if any(credentials.matches(value) for value in (platform, release, header_version)):
        platform = release = header_version = None
        qualified = False
        issues.append('PROTECTED_METADATA')
    if not qualified:
        issues.append('PLATFORM_NOT_DOCUMENTED')
    if export_kind != 'include-default':
        issues.append('EXPORT_KIND_UNKNOWN')
    return Parsed(statements=tuple(statements), issues=tuple(issues), platform=platform, release=release,
                  export_kind=export_kind, declared_complete=declared_complete, terminator_seen=ended,
                  platform_qualified=qualified, observed_release=header_version, capture_echo_seen=capture)


def _statement(line, parents, indent, marker, text, matches, credentials, issues, *, audit_v1=False):
    fields = dict(line=line, parents=parents, indent=indent, marker=marker, undo=text.startswith('undo '))
    if len(matches) > 1:
        issues.append(f'AMBIGUOUS_TTP_MATCH:{line}')
        return Statement(status='invalid', **fields)
    if not matches:
        return Statement(status='unknown', **fields)
    rule, captures = matches[0]
    try:
        args = typed(rule, captures, audit_v1=audit_v1)
    except (ValueError, KeyError, TypeError) as exc:
        code = 'INVALID_CAPTURE_DOMAIN' if exc.args == ('CAPTURE_DOMAIN',) else 'INVALID_ARGUMENT'
        issues.append(f'{code}:{line}')
        return Statement(status='invalid', command=rule.id, **fields)
    if credentials.matches(captures) or credentials.matches(args):
        issues.append(f'PROTECTED_ARGUMENT:{line}')
        return Statement(status='protected', command=rule.id, source=rule.source, **fields)
    return Statement(status='recognized', command=rule.id, args=args, source=rule.source, **fields)
