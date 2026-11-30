"""Closed command registry. Later phases add qualified adapters here."""
from collections.abc import Callable, Mapping
from dataclasses import dataclass
import re
from types import MappingProxyType
from typing import get_args

from schemas.operational_evidence_v1 import Command, CommandTarget, ParserResult
from .platform import parse_version
from .terminal import parse_line
from .snmp import parse_snmp
from .rsa import parse_rsa
from .ssh import parse_ssh
from .cdp import parse_cdp
from .logging import parse_logging
from .xe17_local import parse_http, parse_ntp, parse_interface_brief, parse_interface, parse_acl, parse_webauth

_XE_ONLY = frozenset({'show ip http server status','show ip http server secure status','show ntp associations','show ip interface brief','show ip admission status banners'})


@dataclass(frozen=True)
class Adapter:
    parse: Callable[[CommandTarget, str], ParserResult]
    version: str


# An allowlisted command with no adapter is recognized but cannot yield facts.
REGISTRY: Mapping[str, Adapter | None] = MappingProxyType({
    **dict.fromkeys(c for c in get_args(Command) if c not in _XE_ONLY),
    'show version': Adapter(parse_version, 'ios-version-v1'),
    'show line': Adapter(parse_line, 'ios-lines-v2'),
    'show cdp': Adapter(parse_cdp, 'ios-cdp-v1'),
    'show logging': Adapter(parse_logging, 'ios-logging-v1'),
    'show crypto key mypubkey rsa': Adapter(parse_rsa, 'ios-rsa-v1'),
    'show ip ssh': Adapter(parse_ssh, 'ios-ssh-v1'),
    **{command: Adapter(parse_snmp, 'ios-snmp-v1') for command in (
        'show snmp user', 'show snmp engineid', 'show snmp community',
        'show snmp group', 'show snmp host', 'show snmp')},
})


XE17_REGISTRY = MappingProxyType({**REGISTRY,
    'show ip http server status':Adapter(parse_http,'xe17-http-v1'),
    'show ip http server secure status':Adapter(parse_http,'xe17-http-v1'),
    'show ntp associations':Adapter(parse_ntp,'xe17-ntp-v1'),
    'show ip interface brief':Adapter(parse_interface_brief,'xe17-ifbrief-v1'),
    'show ip interface':Adapter(parse_interface,'xe17-interface-v1'),
    'show ip access-lists':Adapter(parse_acl,'xe17-acl-preview-v1'),
    'show ip admission status banners':Adapter(parse_webauth,'xe17-webauth-preview-v1'),
})


def identify(command: str, *, registry=None) -> tuple[CommandTarget, bool]:
    registry = REGISTRY if registry is None else registry
    if not command or len(command) > 256 or not command.isascii() or not command.isprintable():
        raise ValueError('Invalid command identifier')
    base, separator, tail = command.partition('|')
    if separator and not re.fullmatch(r' *(?:include|exclude|section|begin) +[^|]+', tail, re.I):
        raise ValueError('Invalid command filter')
    words = base.split()
    if (registry is XE17_REGISTRY and len(words) == 5
            and ' '.join(words[:3]).lower() == 'show ip interface'
            and re.fullmatch(r'[A-Za-z][A-Za-z-]*', words[3])
            and re.fullmatch(r'[0-9][A-Za-z0-9./:-]*', words[4])):
        words = [*words[:3], words[3] + words[4]]
    for length in (len(words), len(words) - 1):
        name = ' '.join(words[:length]).lower()
        if name in registry:
            arguments = words[length:]
            if name == 'show ip interface':
                arguments = [arg.casefold() for arg in arguments]
            return CommandTarget(command=name, arguments=tuple(arguments)), bool(separator)
    raise ValueError('Unsupported command identifier')
