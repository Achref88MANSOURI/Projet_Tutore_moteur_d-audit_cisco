"""Positive platform suggestions; unknown input never chooses an audit catalogue."""
import re

_JUNOS = re.compile(
    r'^ *(?:(?:set|deactivate) +(?:system|interfaces|protocols|version|groups|routing-options|routing-instances|snmp|firewall)\b'
    r'|(?:system|interfaces|protocols|groups|routing-instances|snmp|firewall) *\{)', re.M,
)
_VRP_HEADER = re.compile(
    r'\A(?:[ \t]*\r?\n)*(?:<[^<>\r\n]{1,128}> *display current-configuration +include-default\s*$'
    r'|!Software Version +V800R[0-9]{3}C[0-9]{2}(?:SPC[0-9]{3})?\s*$)', re.M,
)
_VRP_COMMAND = re.compile(r'^[~*]?(?:stelnet server enable|snetconf server enable|undo ssh server compatible-ssh1x enable) *\r?$', re.M)
_VRP_NAME = re.compile(r'^[~*]?sysname +\S+ *\r?$', re.M)
_IOS_COMMAND = re.compile(r'^(?:hostname +\S+|router +(?:bgp|ospf|rip|eigrp)\b|aaa new-model\b|version +[0-9]+\.[0-9]+[^;\r\n]*$)', re.M)
_IOS_XE_VERSION = re.compile(r'^version +17\.[0-9]+[^;\r\n]*\r?$', re.M)


def is_huawei(text):
    if not isinstance(text, str):
        return False
    text = text.removeprefix('\ufeff')
    return bool(_VRP_HEADER.search(text) or (_VRP_NAME.search(text) and _VRP_COMMAND.search(text)))


def candidate_families(text):
    """Return positive signatures so a mixed export remains distinguishable."""
    if not isinstance(text, str):
        return ()
    text = text.removeprefix('\ufeff')
    if text.lstrip().startswith('{'):
        from nokia.core import ROOT, ConfigError, load

        if ROOT in text or '\\' in text:
            try:
                load(text.encode('utf-8'), reject_aliases=True)
            except (ConfigError, UnicodeError):
                pass
            else:
                return ('nokia_sros',)
    junos = bool(re.search(r'<(?:\w+:)?configuration(?:\s|>)', text) or _JUNOS.search(text))
    huawei = is_huawei(text)
    ios = bool(_IOS_COMMAND.search(text))
    found = []
    if junos:
        found.append('junos')
    if huawei:
        found.append('huawei_vrp8')
    if ios:
        found.append('iosxe' if _IOS_XE_VERSION.search(text) else 'ios')
    return tuple(found)


def identify(text):
    found = candidate_families(text)
    return found[0] if len(found) == 1 else None
