"""Preflight of a supplied running-config all capture, not a CLI interpreter.

Preserve physical line numbering. No authentication of device or file origin.
The existing inventory owns banner and certificate boundaries.
"""
from dataclasses import dataclass, field
import re

_ECHO = re.compile(r'(?:(?P<host>[A-Za-z0-9_.-]{1,80})#\s*)?(?:show|sh)\s+(?:running-config|run)(?P<tail>.*)', re.I)
_PROMPT = re.compile(r'[A-Za-z0-9_.-]{1,80}[#>]')
_COMMAND = re.compile(r'(?:[A-Za-z0-9_.-]{1,80}[#>]\s*)?(?:show|sh)\s+\S', re.I)
_BAD = re.compile(r'--\s*more\s*--|^\s*(?:%\s*(?:Invalid input|Incomplete command|Ambiguous command|Authorization|Error)|Command authorization failed|Permission denied|\[truncated\]|<truncated>|\.\.\.)', re.I)
_CONTROL = re.compile(r'[\x00-\x08\x0b-\x1f\x7f]')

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
                'source_diagnostics': ','.join(self.issues) or 'none'}

def prepare(text, *, os_family, requested='unknown'):
    from .inventory import inventory
    if requested not in ('unknown','partial','complete') or os_family not in ('ios','iosxe'):
        raise SourceError('Invalid source parameters')
    if not isinstance(text,str) or not text.strip() or len(text.encode('utf-8')) > 2*1024*1024:
        raise SourceError('Invalid configuration size')
    text=text.removeprefix('\ufeff').replace('\r\n','\n')
    if '\r' in text or _CONTROL.search(text):
        raise SourceError('Unsupported terminal control characters; export plain text')
    lines=text.split('\n'); nonempty=[i for i,v in enumerate(lines) if v.strip()]
    first=nonempty[0]; echo=_ECHO.fullmatch(lines[first].strip()); origin='declared_only'
    if echo:
        if echo['tail'].strip().lower() != 'all':
            raise SourceError('Expected unfiltered show running-config all')
        origin='command_echo'; lines[first]=''
    elif _COMMAND.match(lines[first].strip()):
        raise SourceError('Unexpected capture command')
    # A trailing prompt can be removed only after an apparent end. Inventory
    # still has to establish that end is not inside an opaque banner.
    nonempty=[i for i,v in enumerate(lines) if v.strip()]
    if len(nonempty)>1 and _PROMPT.fullmatch(lines[nonempty[-1]].strip()) and lines[nonempty[-2]].strip()=='end':
        lines[nonempty[-1]]=''
    cleaned='\n'.join(lines)
    try:
        nodes=inventory(cleaned,iosxe=os_family=='iosxe')
    except Exception:
        raise SourceError('Configuration inventory could not be qualified') from None
    opaque=set()
    for n in nodes.values():
        if n.kind in ('opaque_banner','opaque_pki'):
            opaque.update(range(n.line,(n.end_line or n.line)+1))
        if n.text.startswith(('banner ','ip admission auth-proxy-banner http')):
            opaque.add(n.line)
    for i,line in enumerate(lines,1):
        if i in opaque: continue
        if _BAD.search(line) or _COMMAND.match(line.strip()) or _PROMPT.fullmatch(line.strip()):
            raise SourceError('Filtered, paginated, failed or concatenated capture')
    footers=[n.line for n in nodes.values() if n.kind=='footer']
    if len(footers)>1: raise SourceError('Multiple configuration footers')
    if footers and any(n.line>footers[0] for n in nodes.values()):
        raise SourceError('Unexpected content after configuration footer')
    issues=[]
    if not footers: issues.append('MISSING_END')
    if origin=='declared_only': issues.append('ORIGIN_DECLARED_ONLY')
    # This is a supplied completeness assertion, qualified structurally only.
    # A footer can be forged; no claim of exhaustive device inventory.
    complete = 'partial' if not footers or requested=='partial' else requested
    return PreparedConfig(cleaned,origin=origin,completeness=complete,issues=tuple(issues))
