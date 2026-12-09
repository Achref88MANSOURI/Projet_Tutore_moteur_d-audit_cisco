"""Positive platform suggestions; unknown input never chooses an audit catalogue."""
import re


def identify(text):
    if not isinstance(text,str):return None
    stripped=text.lstrip('\ufeff \t\r\n')
    if re.search(r'<(?:\w+:)?configuration(?:\s|>)',stripped) or re.search(r'^\s*(?:set|deactivate)\s+(?:system|interfaces|protocols|version|groups|routing-options|routing-instances|snmp|firewall)\b',text,re.M):return 'junos'
    if re.search(r'^\s*(?:system|interfaces|protocols|groups|routing-instances|snmp|firewall)\s*\{',text,re.M):return 'junos'
    if re.search(r'^(?:hostname\s+\S+|interface\s+\S+|router\s+(?:bgp|ospf|rip|eigrp)|aaa new-model|version\s+\d+\.\d+[^;\n]*$)',text,re.M):return 'ios'
    return None
