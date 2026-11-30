"""Erase routing credentials before inventory, TTP, logs or official templates.

Only safe syntax and an irreversible presence marker cross the parser boundary.
No digest or identifier is derived from a secret.
"""
import re
from .xe17_rules import NTP_ALGORITHMS

MARKER = '__ROUTING_SECRET_PRESENT__'
UNSUPPORTED = '__ROUTING_SECRET_UNSUPPORTED_SYNTAX__'
PREFIXES = (
    (re.compile(r'^(?:no\s+)?authentication\s+mode\s+hmac-sha-256\s+', re.IGNORECASE), {'0', '7'}),
    (re.compile(r'^(?:no\s+)?neighbor\s+\S+\s+password\s+', re.IGNORECASE), {'0', '7'}),
    (re.compile(r'^(?:no\s+)?ip\s+ospf\s+authentication-key\s+', re.IGNORECASE), {'0', '7'}),
    # IOS accepts an optional 0/7 storage indicator before the OSPF MD5
    # secret.  Retain only that non-secret format token and replace the
    # credential itself before TTP sees the line.
    (re.compile(r'^(?:no\s+)?ip\s+ospf\s+message-digest-key\s+\S+\s+md5\s+', re.IGNORECASE), {'0', '7'}),
    (re.compile(r'^(?:no\s+)?(?:area-password|domain-password)\s+', re.IGNORECASE), set()),
    (re.compile(r'^(?:no\s+)?key-string\s+', re.IGNORECASE), {'0', '6', '7'}),
)
_NTP_KEY = re.compile(r'^((?:no\s+)?ntp\s+authentication-key(?:\s+[0-9]+)?)(?:\s+(.*))?$', re.I)


def _redact_ntp(value, *, iosxe=False):
    match = _NTP_KEY.fullmatch(value.rstrip())
    if not match or not match[2]:
        return value
    operands = match[2].split()
    algorithm = operands[0].lower()
    if algorithm != 'md5' and not (iosxe and algorithm in NTP_ALGORITHMS):
        return match[1] + ' ' + UNSUPPORTED
    words = operands[1:]
    base = match[1] + ' ' + algorithm
    if algorithm != 'md5':
        return base + ' ' + (MARKER if len(words) == 1 and words[0] != UNSUPPORTED else UNSUPPORTED)
    if words == [MARKER] or words == [UNSUPPORTED] or (
            len(words) == 2 and words[0] in ('0', '7') and words[1] == MARKER):
        return value
    if len(words) == 1:
        return base + ' ' + MARKER
    if len(words) == 2 and words[1] in ('0', '7'):
        # IOS documents the format after the key. Canonicalize it before TTP.
        return base + ' ' + words[1] + ' ' + MARKER
    if len(words) == 2 and words[0] in ('0', '7') and not words[1].isdigit():
        # Retain prior support for an unambiguous prefix spelling.
        return base + ' ' + words[0] + ' ' + MARKER
    return base + ' ' + UNSUPPORTED


def redact_routing_secrets(text, *, iosxe=False):
    safe = []
    for raw in text.splitlines(keepends=True):
        line = raw.lstrip()
        indent = raw[:len(raw)-len(line)]
        ending = '\r\n' if raw.endswith('\r\n') else '\n' if raw.endswith('\n') else ''
        value = line.rstrip('\r\n')
        if _NTP_KEY.fullmatch(value.rstrip()):
            safe.append(indent + _redact_ntp(value, iosxe=iosxe) + ending)
            continue
        for pattern, formats in PREFIXES:
            match = pattern.match(value)
            if match is None:
                continue
            payload = value[match.end():].strip()
            if not payload:
                break
            if payload in (MARKER, UNSUPPORTED) or re.fullmatch(r'\d+ (?:' + MARKER + '|' + UNSUPPORTED + ')', payload):
                break  # Idempotent; never reinterpret our own presence marker.
            tokens = payload.split(maxsplit=1)
            # Retain an explicit numeric format, including unsupported ones so
            # that an unsupported type cannot match a bare-password rule.
            prefix = tokens[0] + ' ' if len(tokens) == 2 and tokens[0].isdigit() and formats else ''
            word_command = re.match(r'^(?:no\s+)?(?:ip\s+ospf\s+|area-password|domain-password)', value, re.IGNORECASE)
            secret_words = tokens[1].split() if prefix else payload.split()
            marker = UNSUPPORTED if word_command and len(secret_words) > 1 else MARKER
            value = value[:match.end()] + prefix + marker
            raw = indent + value + ending
            break
        safe.append(raw)
    return ''.join(safe)
