"""Read only the settings header of IOS show logging."""
import re

from schemas.operational_evidence_v1 import ParserResult
from .terminal import observed


LOG_BUFFER = re.compile(r'Log\s+Buffer\s*\(\s*[0-9]{1,10}\s+bytes\s*\)\s*:', re.I)
_SETTING = re.compile(r'(Syslog|Console|Trap)\s+logging\s*:\s*(.*)', re.I)
_GLOBAL = re.compile(r'(enabled|disabled)(?:\s+\(.*|,.*)?', re.I)
_DESTINATION = re.compile(r'(disabled|level\s+([a-z]+|[0-7]))(?:\s*,.*|\.)?', re.I)
_SEVERITIES = ('emergencies', 'alerts', 'critical', 'errors', 'warnings',
               'notifications', 'informational', 'debugging')


def parse_logging(target, body):
    fields = []
    settings = {}
    for line in body.splitlines():
        line = line.strip()
        if LOG_BUFFER.fullmatch(line):
            break
        setting = _SETTING.fullmatch(line)
        if not settings and (not setting or setting[1].lower() != 'syslog'):
            return ParserResult(status='UNSUPPORTED')
        if not setting:
            continue
        name, value = setting[1].lower(), setting[2].lower()
        if name in settings:
            code = 'DUPLICATE' if settings[name] == value else 'CONFLICTING_FIELDS'
            return ParserResult(status='INVALID', diagnostics=(code,))
        settings[name] = value
        if name == 'syslog':
            if not (state := _GLOBAL.fullmatch(value)):
                return ParserResult(status='UNSUPPORTED')
            fields.append(observed('logging_enabled', state[1] == 'enabled'))
        elif state := _DESTINATION.fullmatch(value):
            severity = state[2]
            if severity is None:
                fields.append(observed(name + '_enabled', False))
            elif severity in _SEVERITIES or severity.isdigit():
                level = int(severity) if severity.isdigit() else _SEVERITIES.index(severity)
                fields.extend((observed(name + '_enabled', True), observed(name + '_severity', level)))
    if not fields:
        return ParserResult(status='UNSUPPORTED')
    complete = all(any(f.name == name for f in fields) for name in ('console_enabled', 'trap_enabled'))
    return ParserResult(status='SUCCESS' if complete else 'PARTIAL', exhaustive=complete, fields=tuple(fields))
