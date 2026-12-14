"""Collect credential literals locally, independently of command recognition."""
import re


_SLOT = re.compile(
    r'(?<!\S)(?:password|shared-key|pre-shared-key|community(?:-name)?|'
    r'authentication-key|authentication-password|privacy-password|simple-password|'
    r'cipher-password|secret|psk|key-string|sha|sha1|sha2-224|sha2-256|sha2-384|sha2-512|md5|aes128|aes192|aes256|des56|3des168)'
    r'(?=\s|$)', re.IGNORECASE,
)
_TOKEN = re.compile(r'"([^"\r\n]+)"|\'([^\'\r\n]+)\'|([^\s]+)')
_QUALIFIERS = frozenset({
    'simple', 'cipher', 'irreversible-cipher', 'plain', 'plain-text', 'read', 'write',
    'hex', 'key-string', 'authentication-algorithm', 'privacy-algorithm',
    'local', 'remote', 'encrypted',
})
_ENCODINGS = frozenset({'cipher', 'irreversible-cipher', 'encrypted', 'plain-text'})
_NTP = re.compile(r'^ntp-service +authentication-keyid +\d+ +authentication-mode +\S+ +(.+)$')
_PRIVATE_START = re.compile(r'(?:-----BEGIN [A-Z ]*PRIVATE KEY-----|(?:^| )private-key(?:-code)?(?: |$))')
_CIPHER_MARKER = '%+%#'


def opens_opaque_cipher(line, *, audit_v1=False):
    """Detect an unfinished exported cipher token, without interpreting its payload."""
    head, marker, value = line.partition(' cipher ')
    if not marker or not (head.startswith('ntp-service authentication-keyid ')
                          or (audit_v1 and head.startswith('dcn ospf authentication-mode ')) or _SLOT.search(head)):
        return False
    return value == '%+' or (value.startswith(_CIPHER_MARKER) and value.count(_CIPHER_MARKER) % 2 == 1)


class Credentials:
    """Transaction-local index. There is no raw input in a public model or cache."""

    def __init__(self, *, audit_v1=False):
        self._trie = {}
        self._pem = False
        self._cipher = False
        self._audit_v1 = audit_v1

    def add(self, tail):
        values = [next(v for v in match.groups() if v is not None) for match in _TOKEN.finditer(tail)]
        for i, value in enumerate(values[:-1]):
            if value.casefold() in _ENCODINGS:
                self._insert(values[i+1])
        while values and values[0].casefold() in _QUALIFIERS:
            values.pop(0)
        if values:
            self._insert(values[0])

    def _insert(self, value):
        node = self._trie
        for char in value:
            node = node.setdefault(char, {})
        node[None] = True

    def scan(self, line):
        """Inspect known secret slots even when their enclosing command is opaque."""
        if self._cipher:
            if line.endswith(_CIPHER_MARKER):
                self._cipher = False
            if line:
                self._insert(line)
            return
        self._cipher = opens_opaque_cipher(line, audit_v1=self._audit_v1)
        if self._pem:
            if line.startswith('-----END ') and line.endswith('PRIVATE KEY-----'):
                self._pem = False
            elif line:
                self._insert(line)
            return
        if _PRIVATE_START.search(line):
            self._pem = line.startswith('-----BEGIN ')
            if not self._pem:
                self.add(line.split('private-key', 1)[-1].removeprefix('-code'))
            return
        if line.startswith('ntp-service') and (match := _NTP.fullmatch(line)):
            self.add(match[1])
            return
        # The value following an authentication mode is not a password here.
        if line.startswith(('authentication-mode ', 'ssh server ', 'ssh user ')):
            return
        matches = list(_SLOT.finditer(line))
        for i, match in enumerate(matches):
            end = matches[i + 1].start() if i + 1 < len(matches) else len(line)
            self.add(line[match.end():end])

    def matches(self, value):
        if not self._trie:
            return False
        if isinstance(value, dict):
            return any(self.matches(item) for item in value.values())
        if isinstance(value, (list, tuple)):
            return any(self.matches(item) for item in value)
        if not isinstance(value, (str, int)) or isinstance(value, bool):
            return False
        value = str(value)
        for start, char in enumerate(value):
            node = self._trie.get(char)
            end = start + 1
            while node is not None:
                if None in node and (
                    end - start >= 4 or (start == 0 and end == len(value))
                    or ((start == 0 or not value[start - 1].isalnum())
                        and (end == len(value) or not value[end].isalnum()))
                ):
                    return True
                node = node.get(value[end]) if end < len(value) else None
                end += 1
        return False
