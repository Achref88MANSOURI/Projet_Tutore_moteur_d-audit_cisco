"""Role-aware credential discovery and public export protection.

Aliases use an ephemeral process HMAC key: stable within an operation/process,
unrelated across processes, never persisted. This is not reversible encryption.
Syntax tokens, dictionary keys and evidence pointers are never text-replaced.
"""
from hashlib import sha256
import hmac
import re
import secrets
from urllib.parse import urlsplit, unquote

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
    'authentication-order','ciphers','macs','key-exchange','hostkey-algorithm',
    'permissions','apply-groups','apply-groups-except','match-strings','input-list','output-list'})
_LISTS=frozenset({'authentication-order','ciphers','macs','key-exchange','hostkey-algorithm',
    'permissions','apply-groups','apply-groups-except','match-strings','input-list','output-list'})


def alias(value, category='secret'):
    digest = hmac.new(_KEY, value.encode(), sha256).hexdigest()[:24]
    return category + '-' + digest


def value_positions(fact):
    """Known data slots, in addition to lexer/XML literal roles.

    Consume data slots so a hostname 'password' cannot become a credential key.
    Severity/facility keywords and service names remain syntax, even when equal
    to a credential. Unknown grammar is retained, not rewritten heuristically.
    """
    positions = set(fact.literal_positions)
    p = fact.path
    i = 0
    while i < len(p):
        if i in positions:
            i += 1
            continue
        if p[i] in _VALUES or p[i] in ('groups', 'logical-systems', 'routing-instances') or (p[i] == 'interfaces' and i+1 < len(p) and p[i+1] != 'interface-range'):
            if i+1 < len(p):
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
        self.replacements = {}
        for fact in facts:
            index = credential_index(fact)
            if index is not None:
                self.replacements[fact.path[index]] = alias(fact.path[index])
            positions = value_positions(fact)
            for i, token in enumerate(fact.path[:-1]):
                if token == 'community' and i not in positions:
                    raw = fact.path[i+1]
                    self.replacements[raw] = alias(raw, 'community')
            for part in fact.path:
                if '://' in part:
                    self.replacements[part] = part.partition('://')[0].lower() + '://[' + alias(part) + ']'
                    try:
                        password=urlsplit(part).password
                        if password:
                            self.replacements[password]=alias(password)
                            decoded=unquote(password)
                            self.replacements[decoded]=alias(decoded)
                    except ValueError:
                        pass  # The entire unrecognized URI is already protected.
        # A pseudonymized account can itself reuse credential material. Preserve
        # one public identity and avoid a second alias that enables dictionary
        # attacks or breaks correlation across categories.
        for fact in facts:
            roles=value_positions(fact)
            for i,part in enumerate(fact.path[:-1]):
                if part=='user' and i not in roles and fact.path[i+1] in self.replacements:
                    self.replacements[alias(fact.path[i+1],'user')]=self.replacements[fact.path[i+1]]

    def text(self, value):
        if not isinstance(value, str):
            return value
        # Exact data values use the same alias whatever their original category.
        if value in self.replacements:
            return self.replacements[value]
        if value in ('[configured]','[present]') or re.fullmatch(r'(?:community|secret)-[a-f0-9]{24}',value):
            return value
        patterns=[]
        for raw in sorted(self.replacements,key=len,reverse=True):
            if raw:
                patterns.append((r'(?<![\w])'+re.escape(raw)+r'(?![\w])') if len(raw)<=3 else re.escape(raw))
        if not patterns:return value
        # One pass: a newly generated alias cannot be modified by another secret.
        return re.sub('|'.join(patterns),lambda m:self.replacements[m[0]],value)

    def literal(self,value):
        if not isinstance(value,str):return value
        if value in ('[configured]','[present]'):return value
        if value in self.replacements:return self.replacements[value]
        if re.fullmatch(r'(?:community|secret|user)-[a-f0-9]{24}',value):return value
        # Unknown prose containing a short secret is withheld as a whole data
        # value. No search/replace is performed on syntax or dictionary keys.
        if any(raw and len(raw)<=3 and raw in value and
               not re.search(r'(?<![\w])'+re.escape(raw)+r'(?![\w])',value)
               for raw in self.replacements):
            return alias(value)
        return self.text(value)

    def path(self, path, positions=()):
        from .models import Fact, Source
        roles = value_positions(Fact(path=tuple(path), literal_positions=tuple(positions), source=Source()))
        return tuple(self.literal(part) if i in roles else part for i, part in enumerate(path))

    def data(self, value):
        """Protect data leaves. Mapping keys and typed structural enums stay intact."""
        if isinstance(value, dict):
            structural={'vendor','os_family','kind','method','native_method','algorithm',
                'source_kind','source_origin','status','identity','resolution','command',
                'version','exhaustive','limitation','diagnostics','required_fields','control_id',
                'suggested_command','authentication_key_source','local_as_source','remote_as_source',
                'ipsec_sa_source','multihop_source','ttl_source','evidence_pointers'}
            return {k: (v if k in structural and not isinstance(v,dict) else self.path(v) if k in ('scope','device_scope')
                        else self.data(v)) for k, v in value.items()}
        if isinstance(value, (tuple, list)):
            return [self.data(v) for v in value]
        return self.literal(value)

    def document(self, data):
        # Only dynamic fields. Do not replace format/vendor/status/issue codes.
        result = dict(data)
        for key in ('common', 'platform', 'software_version', 'effective_bgp'):
            if key in result:
                result[key] = self.data(result[key])
        for key in ('facts', 'declarations'):
            rows = []
            for original in result.get(key, []):
                row = dict(original)
                row['path'] = self.path(row['path'], row.get('literal_positions', ()))
                if row.get('native_path') is not None:
                    row['native_path'] = self.path(row['native_path'], row.get('native_literal_positions', ()))
                row['source'] = self.source(row['source'])
                rows.append(row)
            result[key] = rows
        result['issues'] = [{**i, 'scope': self.path(i['scope'])} for i in result.get('issues', [])]
        return result

    def source(self, source):
        return {**source, 'source_file': self.literal(source['source_file']),
                'inherited_from': self.literal(source.get('inherited_from')),
                'device_scope': self.path(source.get('device_scope', ()))}
