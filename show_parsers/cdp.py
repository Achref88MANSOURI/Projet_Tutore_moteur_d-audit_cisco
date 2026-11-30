"""Global Cisco IOS CDP state from a command-specific response."""
import re

from schemas.operational_evidence_v1 import ParserResult
from .terminal import observed


CDP_DISABLED = re.compile(r'%\s*CDP\s+is\s+not\s+enabled', re.I)
_HEADER = re.compile(r'Global CDP information\s*:', re.I)
_TIMER = re.compile(r'Sending CDP packets every\s+[0-9]{1,5}\s+seconds', re.I)
_HOLD = re.compile(r'Sending a holdtime value of\s+[0-9]{1,5}\s+seconds', re.I)
_VERSION = re.compile(r'Sending CDPv2 advertisements is\s+(?:not\s+)?enabled', re.I)


def parse_cdp(target, body):
    lines = [line.strip() for line in body.splitlines() if line.strip()]
    if not lines:
        return ParserResult(status='UNSUPPORTED')
    if CDP_DISABLED.fullmatch(lines[0]) and len(lines) == 1:
        enabled = False
    elif (_HEADER.fullmatch(lines[0]) and len(lines) in (3, 4)
          and _TIMER.fullmatch(lines[1]) and _HOLD.fullmatch(lines[2])
          and (len(lines) == 3 or _VERSION.fullmatch(lines[3]))):
        enabled = True
    elif any(CDP_DISABLED.fullmatch(line) for line in lines) and any(
            _HEADER.fullmatch(line) for line in lines):
        return ParserResult(status='INVALID', diagnostics=('CONFLICTING_FIELDS',))
    else:
        return ParserResult(status='UNSUPPORTED')
    return ParserResult(status='SUCCESS', exhaustive=True, fields=(observed('cdp_enabled', enabled),))
