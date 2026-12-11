"""Role-aware credential discovery and public export protection.

Aliases use an ephemeral process HMAC key: stable within an operation/process,
unrelated across processes, never persisted. This is not reversible encryption.
Producer-owned syntax and contract fields are preserved. Opaque values matching
a known credential are protected even without a literal role from the parser.
"""
from hashlib import sha256
import hmac
import json
import secrets
from urllib.parse import unquote

_KEY = secrets.token_bytes(32)
SENSITIVE = frozenset({'encrypted-password', 'plain-text-password', 'authentication-key',
    'secret', 'password', 'chap-secret', 'pap-password', 'key-string', 'auth-secret',
    'shared-secret', 'ascii-text', 'hexadecimal', 'key', 'authentication-password',
    'privacy-password', 'privacy-key', 'pre-shared-key', 'private-key', 'ssh-rsa',
    'ssh-dsa', 'ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384',
    'ecdsa-sha2-nistp521'})
_VALUES = SENSITIVE | frozenset({'host-name', 'domain-name', 'description', 'message',
    'announcement', 'community', 'user', 'group', 'neighbor', 'host', 'file',
    'client-list', 'client-list-name', 'interface', 'unit', 'address', 'filter',
    'term', 'prefix-list', 'policy-statement', 'route', 'server', 'peer',
    'boot-server', 'radius-server', 'tacplus-server', 'archive-sites',
    'certificate-id', 'pki-local-certificate', 'ca-profile', 'key-chain',
    'authentication-key-chain', 'authentication-keychain', 'version', 'type',
    'policy','proposal','vpn','profile','security-zone','zone','pool','access-profile',
    'dynamic-profiles','remote-engine','local-certificate','ca-certificate','certificate',
    'root-login','protocol-version','idle-timeout','connection-limit','rate-limit',
    'tries-before-disconnect','backoff-threshold','backoff-factor','minimum-time',
    'maximum-time','lockout-period','authentication-type','authentication-algorithm',
    'algorithm','mtu','hold-time','minimum-length','maximum-length','minimum-uppercase',
    'minimum-lowercase','minimum-numerics','minimum-punctuations','format','time-zone',
    'source-address','port','service-filter','maximum-sessions-per-connection',
    'peer-as','local-as','autonomous-system','router-id','match','log-prefix',
    'routing-instance','instance-type','route-distinguisher','next-hop','rib','ipsec-sa','filter-name',
    'authentication-order','ciphers','macs','key-exchange','hostkey-algorithm',
    'permissions','apply-groups','apply-groups-except','match-strings','input-list','output-list'})
_LISTS=frozenset({'authentication-order','ciphers','macs','key-exchange','hostkey-algorithm',
    'permissions','apply-groups','apply-groups-except','match-strings','input-list','output-list'})

# Exact structural tokens on a recognized prefix. Literal roles take precedence.
# An unknown segment ends the recognized prefix. Its suffix may be opaque data.
_SYNTAX = _VALUES | frozenset({
    'groups', 'logical-systems', 'routing-instances', 'interfaces', 'system', 'services',
    'snmp', 'security', 'chassis', 'firewall', 'protocols', 'routing-options',
    'policy-options', 'forwarding-options', 'class-of-service', 'access', 'event-options',
    'login', 'root-authentication', 'authentication', 'syslog', 'ntp', 'bgp',
    'ssh', 'telnet', 'ftp', 'finger', 'netconf', 'web-management', 'http', 'https',
    'rest', 'xnm-clear-text', 'xnm-ssl', 'reverse', 'reverse-telnet', 'disable',
    'dhcp', 'dhcp-local-server', 'lldp', 'family', 'inet', 'inet6', 'iso', 'mpls',
    'authorization', 'read-only', 'read-write', 'static', 'rib', 'next-hop',
    'routing-instance', 'instance-type', 'route-distinguisher', 'input', 'output',
    'filter-name', 'client-address-list', 'contents', 'ike', 'ipsec',
    'any', 'emergency', 'alert', 'critical', 'error', 'warning', 'notice', 'info', 'none',
    'change-log', 'conflict-log', 'daemon', 'dfc', 'explicit-priority', 'firewall',
    'ftp', 'interactive-commands', 'kernel', 'pfe', 'security', 'user',
})
_URI_SCHEMES = frozenset({'scp', 'sftp', 'ftp', 'http', 'https', 'ssh', 'file', 'tftp'})
_STATIC_VALUES = frozenset({
    'vendor', 'os_family', 'kind', 'method', 'native_method', 'source_kind',
    'source_origin', 'resolution', 'authentication_key_source', 'local_as_source',
    'remote_as_source', 'ipsec_sa_source', 'multihop_source', 'ttl_source',
    'evidence_pointers', 'assignment_method',
})


def alias(value, category='secret'):
    digest = hmac.new(_KEY, value.encode(), sha256).hexdigest()[:24]
    return category + '-' + digest


def uri_scheme(value):
    scheme = value.partition('://')[0].lower()
    return scheme if scheme in _URI_SCHEMES else None


def uri_alias(value):
    scheme = uri_scheme(value)
    return scheme + '://[' + alias(value) + ']' if scheme else alias(value)


def _uri_password(value):
    # Read only the userinfo in the authority. urlsplit's process-wide LRU
    # retains the full URI, including any embedded credential.
    authority = value.partition('://')[2]
    for delimiter in '/?#':
        authority = authority.partition(delimiter)[0]
    userinfo, at_sign, _ = authority.rpartition('@')
    return userinfo.partition(':')[2] if at_sign else ''


def value_positions(fact):
    """Known data slots, in addition to lexer/XML literal roles.

    Consume data slots so a hostname 'password' cannot become a credential key.
    Severity/facility keywords and service names remain syntax, even when equal
    to a credential. Unknown grammar is retained, not rewritten heuristically.
    """
    return _value_positions(fact.path, fact.literal_positions)


def _value_positions(p, literal_positions):
    positions = set(literal_positions)
    i = 0
    while i < len(p):
        if i in positions:
            i += 1
            continue
        if p[i] in _VALUES or p[i] in ('groups', 'logical-systems', 'routing-instances') or (p[i] == 'interfaces' and i+1 < len(p) and p[i+1] != 'interface-range'):
            if i+1 < len(p):
                if (p[i] == 'filter' and p[max(0, i-2):i] in (('family', 'inet'), ('family', 'inet6'))
                    and p[i+1] in ('input', 'output', 'input-list', 'output-list')):
                    # These interface filter children name the attachment
                    # direction. Their arguments are filter identities.
                    i += 1
                    if i+1 < len(p) and p[i+1] != 'filter-name':
                        positions.update(range(i+1, len(p)))
                        break
                    continue
                if p[i]=='pre-shared-key' and p[i+1] in ('ascii-text','hexadecimal'):
                    i+=1
                    continue
                # login/password is a policy container, not a password value.
                if p[i] == 'password' and p[max(0, i-2):i] == ('system', 'login'):
                    i += 1
                    continue
                positions.add(i+1)
                if p[i] in _LISTS:
                    positions.update(range(i+1,len(p)))
                    break
                i += 2
                continue
        i += 1
    return positions


def credential_index(fact):
    positions = value_positions(fact)
    p = fact.path
    for i, part in enumerate(p[:-1]):
        if i in positions:
            continue
        sensitive = part in SENSITIVE
        if part == 'password' and p[max(0, i-2):i] == ('system', 'login'):
            sensitive = False
        ntp=any(p[j:j+2]==('system','ntp') and j not in positions and j+1 not in positions for j in range(i-1))
        chain=any(p[j:j+3]==('security','authentication-key-chains','key-chain') and j not in positions for j in range(i-2))
        if part=='pre-shared-key' and p[i+1] in ('ascii-text','hexadecimal'):
            continue
        if part == 'key' and (ntp or chain):
            sensitive = False
        if part == 'authentication-key' and ntp:
            sensitive = False
        if part == 'value' and ntp and 'authentication-key' in p[:i]:
            sensitive = True
        if sensitive:
            return i+1
    return None


class ExportPolicy:
    def __init__(self, facts):
        replacements = {}
        emitted = set()
        uris = set()
        for fact in facts:
            index = credential_index(fact)
            if index is not None:
                raw = fact.path[index]
                if raw:
                    replacements.setdefault(raw, alias(raw))
            positions = value_positions(fact)
            for i, token in enumerate(fact.path[:-1]):
                if token == 'community' and i not in positions:
                    raw = fact.path[i+1]
                    if raw:
                        replacements[raw] = alias(raw, 'community')
                    emitted.add(alias(raw, 'community'))
            for part in fact.path:
                if '://' in part:
                    uris.add(part)
                    replacements.setdefault(part, uri_alias(part))
                    password = _uri_password(part)
                    if password:
                        replacements.setdefault(password, alias(password))
                        decoded = unquote(password)
                        replacements.setdefault(decoded, alias(decoded))
        # A pseudonymized account can itself reuse credential material. Preserve
        # one public identity and avoid a second alias that enables dictionary
        # attacks or breaks correlation across categories.
        for fact in facts:
            roles=value_positions(fact)
            for i,part in enumerate(fact.path[:-1]):
                if part == 'user' and i not in roles:
                    raw = fact.path[i+1]
                    account = alias(raw, 'user')
                    emitted.add(account)
                    if raw in replacements:
                        replacements[account] = replacements[raw]
        for raw in uris:
            rendered = uri_alias(raw)
            if rendered != replacements[raw]:
                replacements[rendered] = replacements[raw]
        self._replacements = replacements
        self._emitted = frozenset(emitted | set(replacements.values()))
        # Matching data stays in the producing policy. In particular, compiled
        # secret patterns must never enter the process-wide re cache.
        self._trie = [{}]
        for raw in replacements:
            node = 0
            for char in raw:
                if char not in self._trie[node]:
                    self._trie[node][char] = len(self._trie)
                    self._trie.append({})
                node = self._trie[node][char]
            self._trie[node][''] = raw

    def seal_material(self):
        return json.dumps([self._replacements, sorted(self._emitted), self._trie], sort_keys=True)

    def literal(self, value):
        if not isinstance(value, str):
            return value
        if value in self._replacements:
            return self._replacements[value]
        if value in self._emitted:
            return value
        if not self._replacements:
            return value
        parts = []
        start = offset = 0
        while offset < len(value):
            node = 0
            end = offset
            match = None
            while end < len(value) and (node := self._trie[node].get(value[end])) is not None:
                end += 1
                match = self._trie[node].get('', match)
            if match is None:
                offset += 1
                continue
            next_offset = offset + len(match)
            before = value[offset-1:offset] if offset else ''
            after = value[next_offset:next_offset+1]
            if len(match) <= 3 and (before.isalnum() or before == '_' or after.isalnum() or after == '_'):
                return alias(value)
            parts.extend((value[start:offset], self._replacements[match]))
            offset = next_offset
            start = offset
        return ''.join((*parts, value[start:])) if parts else value

    # Retained for diagnostic consumers that explicitly handle data strings.
    text = literal

    def path(self, path, positions=(), *, credential=False):
        if not self._replacements:
            return tuple(path)
        roles = _value_positions(path, positions)
        recognized = True
        public = []
        for i, token in enumerate(path):
            if i == len(path)-1 and ((credential and token == '[configured]') or
                                     (token == '[present]' and i and path[i-1] in ('message', 'announcement'))):
                public.append(token)
            elif i in roles:
                public.append(self.literal(token))
            elif recognized and token in _SYNTAX:
                public.append(token)
            else:
                recognized = False
                replacement = self.literal(token)
                # Preserve the path length and expose that the segment could
                # not safely be interpreted as public configuration syntax.
                public.append('[opaque-' + alias(token) + ']' if replacement != token else token)
        return tuple(public)

    def data(self, value, *, schema=False):
        """Protect JSON data leaves and keys in open mappings."""
        if isinstance(value, dict):
            protected = {}
            for key, item in value.items():
                name = key if schema else self.literal(key)
                if name in protected:
                    # Distinct input keys can map to one alias. Keep both
                    # values without silently overwriting a provenance entry.
                    name = alias(key, 'field')
                    while name in protected:
                        name += '_'
                if schema and key in _STATIC_VALUES:
                    protected[name] = item
                elif schema and key in ('scope', 'device_scope'):
                    protected[name] = self.path(item)
                else:
                    protected[name] = self.data(item, schema=schema and key != 'extensions')
            return protected
        if isinstance(value, (tuple, list)):
            return [self.data(v, schema=schema) for v in value]
        return self.literal(value)

    def document(self, data):
        # Only dynamic fields. Do not replace format/vendor/status/issue codes.
        result = dict(data)
        for key in ('common', 'platform', 'software_version', 'effective_bgp'):
            if key in result:
                result[key] = self.data(result[key], schema=True)
        for key in ('facts', 'declarations'):
            rows = []
            for original in result.get(key, []):
                row = dict(original)
                credential = bool(row.get('secret_kind'))
                row['path'] = self.path(row['path'], row.get('literal_positions', ()), credential=credential)
                if row.get('native_path') is not None:
                    row['native_path'] = self.path(row['native_path'], row.get('native_literal_positions', ()), credential=credential)
                row['source'] = self.source(row['source'])
                row['annotations'] = {
                    name: ann if name == 'uri_scheme' and ann in _URI_SCHEMES else self.literal(ann)
                    for name, ann in row['annotations'].items()
                }
                rows.append(row)
            result[key] = rows
        result['issues'] = [{**i, 'scope': self.path(i['scope'])} for i in result.get('issues', [])]
        return result

    def source(self, source):
        return {**source, 'source_file': self.literal(source['source_file']),
                'inherited_from': self.literal(source.get('inherited_from')),
                'device_scope': self.path(source.get('device_scope', ())),
                'capture_time': self.literal(source.get('capture_time'))}

    def observations(self, bundle):
        """The capture envelope is producer metadata. Only its data may vary."""
        from .operational import COMMANDS
        captures = []
        for capture in bundle['captures']:
            captures.append({
                **capture,
                'command': (capture['command'] if capture['command'] in COMMANDS
                            or capture['command'] == 'certificate-chain-pem'
                            else '[unsupported command omitted]'),
                'source_file': self.literal(capture['source_file']),
                'captured_at': self.literal(capture['captured_at']),
                'fields': self.data(capture['fields'], schema=True),
            })
        return {**bundle, 'captures': captures}
