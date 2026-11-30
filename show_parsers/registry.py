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


@dataclass(frozen=True)
class Adapter:
    parse: Callable[[CommandTarget, str], ParserResult]
    version: str


# An allowlisted command with no adapter is recognized but cannot yield facts.
REGISTRY: Mapping[str, Adapter | None] = MappingProxyType({
    **dict.fromkeys(get_args(Command)),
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


def identify(command: str) -> tuple[CommandTarget, bool]:
    if not command or len(command) > 256 or not command.isascii() or not command.isprintable():
        raise ValueError('Invalid command identifier')
    base, separator, tail = command.partition('|')
    if separator and not re.fullmatch(r' *(?:include|exclude|section|begin) +[^|]+', tail, re.I):
        raise ValueError('Invalid command filter')
    words = base.split()
    for length in (len(words), len(words) - 1):
        name = ' '.join(words[:length]).lower()
        if name in REGISTRY:
            arguments = words[length:]
            if name == 'show ip interface':
                arguments = [arg.casefold() for arg in arguments]
            return CommandTarget(command=name, arguments=tuple(arguments)), bool(separator)
    raise ValueError('Unsupported command identifier')
