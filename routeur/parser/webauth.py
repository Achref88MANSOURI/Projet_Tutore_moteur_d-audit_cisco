"""Keep WebAuth banner contents and local file paths out of TTP input."""
import re


LEGACY = 'ip admission auth-proxy-banner http'
TEXT_MARKER = '__XE17_WEB_TEXT__'
FILE_MARKER = '__XE17_WEB_FILE__'
FILE = re.compile(r'(?:flash[0-9]*|bootflash|disk[0-9]*|usbflash[0-9]*):[^\s]+', re.I)
HEADER = re.compile(r'(ip\s+admission\s+auth-proxy-banner\s+http|banner\s+(?:text|file))(?:\s+(.*))?')


def header(value):
    match = HEADER.fullmatch(value)
    if match:
        return ' '.join(match[1].split()), match[2] or ''
    return None


def consume(prefix, operand, lines, index):
    """Return a safe header, optional presence flag and next physical index."""
    if prefix == 'banner file' or (prefix == LEGACY and FILE.fullmatch(operand)):
        marker = FILE_MARKER if FILE.fullmatch(operand) else '__XE17_WEB_UNSUPPORTED__'
        return f'{prefix} {marker}', None, index
    if not operand or operand in (TEXT_MARKER, FILE_MARKER):
        raise ValueError('Ambiguous WebAuth banner header')
    delimiter = operand[:2] if operand.startswith('^') and len(operand) > 1 else operand[0]
    text = operand[len(delimiter):]
    present = False
    while True:
        if delimiter in text:
            before, after = text.split(delimiter, 1)
            if after.strip():
                raise ValueError('Unexpected text after WebAuth banner delimiter')
            return f'{prefix} {TEXT_MARKER}', present or bool(before.strip()), index
        present |= bool(text.strip())
        if index >= len(lines):
            raise ValueError('Unclosed WebAuth banner')
        text = lines[index]
        index += 1


def mask_for_templates(text, nodes):
    lines = text.splitlines(keepends=True)
    for node in nodes.values():
        if node.end_line is None or not node.text.startswith((LEGACY + ' ', 'banner text ', 'banner file ')):
            continue
        for index in range(node.line - 1, node.end_line):
            old = lines[index]
            ending = '\r\n' if old.endswith('\r\n') else '\n' if old.endswith('\n') else ''
            lines[index] = '!' + ending
    return ''.join(lines)
