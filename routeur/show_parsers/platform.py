"""Read the operating-system banners, not the ROM or boot-loader version."""
import re

from schemas.operational_evidence_v1 import ParserResult
from .terminal import observed


_RELEASE = r'([0-9][0-9A-Za-z.()+-]{0,59})(?=[,\s]|$)'
_XE = re.compile(r'^Cisco IOS[- ]XE Software,\s*Version\s+' + _RELEASE, re.I)
_IOS = re.compile(r'^Cisco IOS Software(?:\s+\[[^\]]{1,40}\])?,\s*[^\n]{0,240}?\bVersion\s+' + _RELEASE, re.I)
_HOST = re.compile(r'^([A-Za-z0-9][A-Za-z0-9_.-]{0,79}) uptime is\s+.+$', re.I)
_IMAGE = re.compile(r'^System image file is "((?:bootflash|flash[0-9]*|disk[0-9]+|harddisk):[A-Za-z0-9_./+-]{1,150})"$', re.I)
_MODEL = re.compile(r'^cisco\s+([A-Za-z0-9][A-Za-z0-9_/-]{0,60})\s+(?:\([^)]{1,60}\)\s+)?processor\b', re.I)


def parse_version(target, body):
    facts = {}
    ios = set()
    xe = set()
    marked_xe = False
    for line in body.splitlines():
        line = line.strip()
        if match := _XE.match(line):
            xe.add(match[1])
        elif match := _IOS.match(line):
            if 'ios-xe software' in line.lower() and match[1].startswith('03.'):
                xe.add(match[1])
            else:
                ios.add(match[1])
            marked_xe |= bool(re.search(r'IOS[-_ ]?(?:XE|D)\b', line, re.I))
        elif re.match(r'^Cisco IOS[- ]XE software, Copyright', line, re.I):
            marked_xe = True
        for name, pattern in (('hostname', _HOST), ('image', _IMAGE), ('model', _MODEL)):
            if match := pattern.match(line):
                if name in facts and facts[name] != match[1]:
                    return ParserResult(status='INVALID')
                facts[name] = match[1]
    if not (ios or xe):
        return ParserResult(status='UNSUPPORTED')
    if len(ios) > 1 or len(xe) > 1:
        return ParserResult(status='INVALID')
    family = 'iosxe' if xe or marked_xe else 'ios'
    facts['os_family'] = family
    if xe or family == 'ios':
        facts['version'] = next(iter(xe or ios))
    if family == 'iosxe' and ios:
        facts['iosd_version'] = next(iter(ios))
    return ParserResult(status='SUCCESS', fields=tuple(observed(k, v) for k, v in facts.items()))
