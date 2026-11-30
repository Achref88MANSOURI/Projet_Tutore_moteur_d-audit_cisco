"""Preflight of a supplied running-config all capture, not a CLI interpreter.

Preserve physical line numbering. No authentication of device or file origin.
The existing inventory owns banner and certificate boundaries.
"""
from dataclasses import dataclass, field
import re

_HOST = r'[A-Za-z0-9_.-]{1,80}'
_ECHO = re.compile(rf'(?:(?P<host>{_HOST})#\s*)?(?:show|sh)\s+(?:running-config|run)(?=\s|$)(?P<tail>.*)', re.I)
_PROMPT = re.compile(rf'(?P<host>{_HOST})[#>]')
_COMMAND = re.compile(rf'(?:{_HOST}[#>]\s*\S|(?:show|sh)\s+\S)', re.I)
_BAD = re.compile(r'--\s*more\s*--|^\s*(?:%|Command authorization failed|Permission denied|(?:\[truncated\]|<truncated>|\.\.\.|…)\s*$)', re.I)
_WRAPPER = re.compile(r'Building configuration(?:\.{3})?|Current configuration\s*:\s*[0-9]+\s+bytes', re.I)
_CONTROL = re.compile(r'[\x00-\x08\x0b-\x1f\x7f-\x9f]')

class SourceError(ValueError):
    pass

@dataclass(frozen=True)
class PreparedConfig:
    text: str = field(repr=False)
    source: str = 'running_config_all'
    origin: str = 'declared_only'
    completeness: str = 'unknown'
    issues: tuple[str,...] = ()

    def profile(self):
        return {'configuration_source': self.source, 'source_origin': self.origin,
                'source_completeness': self.completeness,
                'source_default_origin': 'not_distinguished',
                'source_diagnostics': ','.join(self.issues) or 'none'}

def prepare(text, *, os_family, requested='unknown'):
    from .inventory import inventory
    if requested not in ('unknown', 'partial', 'complete') or os_family != 'iosxe':
        raise SourceError('Invalid source parameters')
    if not isinstance(text,str) or not text.strip() or len(text.encode('utf-8')) > 2*1024*1024:
        raise SourceError('Invalid configuration size')
    text=text.removeprefix('\ufeff').replace('\r\n','\n')
    if '\r' in text or _CONTROL.search(text):
        raise SourceError('Unsupported terminal control characters; export plain text')
    lines = text.split('\n')
    nonempty = [i for i, line in enumerate(lines) if line.strip()]
    if not nonempty:
        raise SourceError('Empty configuration')
    first = nonempty[0]
    echo = _ECHO.fullmatch(lines[first].strip())
    origin = 'declared_only'
    if echo:
        if echo['tail'].strip().lower() != 'all':
            raise SourceError('Expected unfiltered show running-config all')
        origin = 'command_echo'
        lines[first] = ''
    elif _COMMAND.match(lines[first].strip()):
        raise SourceError('Unexpected capture command')
    # A trailing prompt can be removed only after an apparent end. Inventory
    # still has to establish that end is not inside an opaque banner.
    nonempty = [i for i in nonempty if lines[i].strip()]
    trailing_prompt = None
    if len(nonempty) > 1 and lines[nonempty[-2]].strip() == 'end':
        trailing_prompt = _PROMPT.fullmatch(lines[nonempty[-1]].strip())
        if trailing_prompt and echo and echo['host'] and echo['host'].casefold() != trailing_prompt['host'].casefold():
            raise SourceError('Inconsistent capture prompts')
    # Blanking wrappers retains the source map line numbers, including CRLF input.
    for i in nonempty:
        if not _WRAPPER.fullmatch(lines[i].strip()):
            break
        lines[i] = ''
    if trailing_prompt:
        lines[nonempty[-1]] = ''
    cleaned = '\n'.join(lines)
    try:
        nodes = inventory(cleaned, iosxe=True)
    except ValueError:
        raise SourceError('Configuration inventory could not be qualified') from None
    opaque = set()
    for n in nodes.values():
        if n.kind in ('opaque_banner','opaque_pki'):
            opaque.update(range(n.line,(n.end_line or n.line)+1))
        if n.text.startswith(('banner ','ip admission auth-proxy-banner http')):
            opaque.add(n.line)
    for i, line in enumerate(lines, 1):
        if i in opaque: continue
        if (_BAD.search(line) or _COMMAND.match(line.strip()) or _PROMPT.fullmatch(line.strip())
                or _WRAPPER.fullmatch(line.strip())):
            raise SourceError('Filtered, paginated, failed or concatenated capture')
    if not any(n.kind == 'command' for n in nodes.values()):
        raise SourceError('Missing configuration body')
    footers = [n for n in nodes.values() if n.kind == 'footer']
    if len(footers) > 1 or (footers and (footers[0].indent or any(n.line > footers[0].line for n in nodes.values()))):
        raise SourceError('Invalid configuration footer')
    if trailing_prompt and not footers:
        raise SourceError('Unexpected prompt in incomplete capture')
    issues = []
    if not footers: issues.append('MISSING_END')
    if origin=='declared_only': issues.append('ORIGIN_DECLARED_ONLY')
    # This is a supplied completeness assertion, qualified structurally only.
    # A footer can be forged; no claim of exhaustive device inventory.
    completeness = 'partial' if not footers or requested == 'partial' else requested
    if origin == 'declared_only' and completeness == 'complete':
        completeness = 'unknown'
    return PreparedConfig(cleaned, origin=origin, completeness=completeness, issues=tuple(issues))
