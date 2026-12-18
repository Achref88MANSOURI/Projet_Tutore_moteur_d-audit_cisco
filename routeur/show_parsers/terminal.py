"""Bounded adapters for the IOS terminal summary and per-line parameter display."""
import re
from hashlib import sha256
from typing import get_args

from schemas.operational_evidence_v1 import (
    ObservedField, ParserResult, TerminalLine, TerminalTransports, TransportProtocol,
)


def observed(name, value):
    return ObservedField(name=name, coverage='OBSERVED', value=value)


_HEADER = re.compile(r'Tty\s+(Line\s+)?Typ\s+Tx/Rx\s+A\s+Modem\s+Roty\s+AccO\s+AccI\s+Uses'
                     r'(?:\s+Noise\s+Overruns(?:\s+Int)?)?', re.I)
_FOOTER = 'line(s) not in async mode -or- with no hardware support:'
_LABEL = re.compile(r'Idle EXEC|Idle Session|Modem Answer|Session Dispatch|Session|Dispatch', re.I)
_NUMBER = r'[0-9]{1,5}'
_TRANSPORT = re.compile(r'Allowed\s+(input|output)\s+transports\s+are\s+(.*?)\.?', re.I)
_PROTOCOLS = frozenset(get_args(TransportProtocol))


def _row(text, header):
    cells = re.sub(r'^([*+~]|[AI](?=\s|\d))\s*', '', text).split()
    extended = header.group(1) is not None
    if len(cells) < 8:
        return None
    display = cells.pop(0)
    absolute = cells.pop(0) if extended else display
    kind = cells.pop(0).upper()
    if not re.fullmatch(_NUMBER, absolute) or not re.fullmatch(r'[A-Z][A-Z0-9_-]{0,15}', kind):
        return None
    relative = re.fullmatch(r'(TTY|VTY|AUX|CTY)([0-9]{1,5})', display, re.I)
    if relative:
        if relative[1].upper() != kind:
            return None
    elif not re.fullmatch(r'[0-9]{1,5}(?:/[0-9]{1,5}){0,2}', display):
        return None
    if cells and re.fullmatch(r'(?:[0-9]+|auto)/(?:[0-9]+|auto)', cells[0], re.I):
        cells.pop(0)
    headers = header[0].lower().split()
    tail = headers[headers.index('a'):]
    # Older displays omit the Int heading but print its final dash.
    if tail[-1] == 'overruns' and len(cells) == len(tail) + 1 and cells[-1] == '-':
        cells.pop()
    if len(cells) != len(tail) or not cells[tail.index('uses')].isdigit():
        return None
    incoming = cells[tail.index('acci')]
    digest = (sha256(incoming.encode()).hexdigest() if kind == 'VTY' and
              re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}', incoming) else None)
    return TerminalLine(absolute_id=int(absolute), displayed_id=display, line_type=kind,
                        inbound_acl_sha256=digest,
                        relative_id=int(relative[2]) if relative else None)


def _summary(lines):
    rows = []
    ranges = []
    footer = False
    header = None
    complete = True
    for line in lines:
        text = line.strip()
        match = _HEADER.fullmatch(text)
        if match and not footer:
            header = match
        elif header is None:
            return (), False, ()
        elif text.lower() == _FOOTER and not footer:
            footer = True
        elif footer:
            for item in re.split(r'[,\s]+', text):
                span = re.fullmatch(r'([0-9]{1,5})(?:-([0-9]{1,5}))?', item)
                if not span:
                    complete = False
                    continue
                ranges.append((int(span[1]), int(span[2] or span[1])))
        else:
            row = _row(text, header)
            if row is None:
                complete = False
            else:
                rows.append(row)
                if len(rows) > 2048:
                    return (), False, ()
    ids = [row.absolute_id for row in rows]
    types = {}
    for row in rows:
        if row.absolute_id in types and types[row.absolute_id] != row.line_type:
            return (), False, ('CONFLICTING_LINE_TYPE',)
        types[row.absolute_id] = row.line_type
    relatives = [(r.line_type, r.relative_id) for r in rows if r.relative_id is not None]
    if len(set(ids)) != len(ids) or len(set(relatives)) != len(relatives):
        return (), False, ()
    next_id = 0
    for first, last in sorted(ranges + [(n, n) for n in ids]):
        if first != next_id or last < first:
            complete = False
        next_id = last + 1
    complete = (complete and (not footer or bool(ranges)) and bool(rows)
                and rows[0].absolute_id == 0 and rows[0].line_type == 'CTY'
                and any(r.line_type == 'VTY' for r in rows)
                and all(r.line_type in ('CTY', 'AUX', 'TTY', 'VTY', 'LPT') for r in rows))
    return tuple(rows), complete, ()


def _exec_column(header, row):
    offset = header.index(':') + 1
    matches = list(_LABEL.finditer(header, offset))
    names = [m[0].lower() for m in matches]
    if ' '.join(names) != ' '.join(header[offset:].lower().split()) or names.count('idle exec') != 1:
        return None
    index = names.index('idle exec')
    values = re.findall(r'not (?:set|imp)|\S+', row.lower())
    if len(values) == len(names):
        return values[index]
    # A blank value elsewhere is legitimate on IOS. Use the actual header coordinates.
    start = matches[index].start()
    end = matches[index+1].start() if index+1 < len(matches) else len(row)
    if start and len(row) >= start and row[start-1].isspace():
        return row[start:end].strip().lower()
    return None


def _transports(lines):
    sections = {'input': [], 'output': []}
    for line in lines:
        if match := _TRANSPORT.fullmatch(line.strip()):
            tokens = tuple(match[2].lower().split())
            if tokens in (('none',), ('all',)):
                value = TerminalTransports(mode=tokens[0])
            elif tokens and len(set(tokens)) == len(tokens) and set(tokens) <= _PROTOCOLS:
                value = TerminalTransports(mode='protocols', protocols=tuple(sorted(tokens)))
            else:
                value = None
            sections[match[1].lower()].append(value)
    for direction, values in sections.items():
        if not values:
            continue
        if any(value != values[0] for value in values[1:]):
            yield observed('transport_' + direction, TerminalTransports(mode='conflict'))
        elif values[0] is not None:
            yield observed('transport_' + direction, values[0])


def _detail(target, lines):
    blocks = [(i, m) for i, line in enumerate(lines)
              if (m := re.match(r'^Line\s+([0-9]{1,5}),\s*Location:', line.strip(), re.I))]
    if not blocks:
        return ParserResult(status='UNSUPPORTED')
    if len(blocks) != 1:
        return ParserResult(status='INVALID')
    if int(blocks[0][1][1]) != int(target.arguments[0]):
        return ParserResult(status='INVALID', diagnostics=('LINE_ID_MISMATCH',))
    start, _ = blocks[0]
    ordinal = int(target.arguments[0])
    facts = [observed('line_identity', ordinal)]
    if start:
        summary, _, diagnostics = _summary(lines[:start])
        if diagnostics:
            return ParserResult(status='INVALID', diagnostics=diagnostics)
        if len(summary) != 1:
            return ParserResult(status='INVALID')
        if summary[0].absolute_id != ordinal:
            return ParserResult(status='INVALID', diagnostics=('LINE_ID_MISMATCH',))
        facts.append(observed('line_type', summary[0].line_type))
    facts.extend(_transports(lines[start+1:]))
    heads = [i for i in range(start+1, len(lines)) if lines[i].lstrip().lower().startswith('timeouts:')]
    if len(heads) == 1 and heads[0]+1 < len(lines):
        i = heads[0]
        value = _exec_column(lines[i], lines[i+1])
        if value:
            duration = re.fullmatch(r'([0-9]{1,5}):([0-5][0-9]):([0-5][0-9])', value)
            if duration or value == 'never':
                seconds = int(duration[1])*3600 + int(duration[2])*60 + int(duration[3]) if duration else 0
                facts.extend((observed('idle_exec_seconds', seconds),
                              observed('timeout_state', 'enabled' if seconds else 'disabled')))
                return ParserResult(status='SUCCESS', exhaustive=True, fields=tuple(facts))
    return ParserResult(status='PARTIAL', fields=tuple(facts))


def parse_line(target, body):
    lines = [s for s in body.splitlines() if s.strip()]
    if target.arguments:
        return _detail(target, lines)
    if not lines or not _HEADER.fullmatch(lines[0].strip()):
        return ParserResult(status='UNSUPPORTED')
    if any(re.match(r'^Line\s+\d+,', s.strip(), re.I) for s in lines):
        return ParserResult(status='INVALID')
    rows, complete, diagnostics = _summary(lines)
    if diagnostics:
        return ParserResult(status='INVALID', diagnostics=diagnostics)
    return ParserResult(status='SUCCESS' if complete else 'PARTIAL', exhaustive=complete,
                        fields=(observed('tty_inventory', rows),) if rows else ())
