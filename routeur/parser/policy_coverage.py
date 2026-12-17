"""Private source qualification. No raw commands or identifiers of principals leave this module."""
from collections import Counter
from dataclasses import dataclass, field
import re

from parser.inventory import inventory


@dataclass
class Coverage:
    ingress: dict = field(default_factory=dict)
    definitions: dict = field(default_factory=dict)
    blocked: set = field(default_factory=set)
    flags: set = field(default_factory=set)


def qualify(text, doc, gaps=()):
    facts = Coverage(flags=set(gaps))
    nodes = inventory(text)
    interfaces = Counter()
    entries = Counter()
    for node in nodes.values():
        if node.kind != 'command':
            continue
        value = node.text
        root = nodes[node.root].text
        if value.startswith('interface '):
            interfaces[value[10:]] += 1
        if re.search(r'(?i)\b(?:access-group|traffic-filter)\b', value):
            if not root.startswith('interface '):
                facts.flags.add('interfaces')
                continue
            name = root[10:]
            match = re.fullmatch(r'ip access-group (\S+) (in|out)', value)
            if not match or match[2] == 'in' and name in facts.ingress:
                facts.blocked.add(name)
            elif match[2] == 'in':
                facts.ingress[name] = match[1]
        if node.family in ('acl_standard', 'acl_extended'):
            numbered = root.startswith('access-list ')
            key = root.split()[1] if numbered else root.split()[-1]
            kind = node.family[4:]
            if root.startswith('ipv6 ') or (key in facts.definitions and
                    (facts.definitions[key] != kind or not numbered and node.root == node.line)):
                facts.flags.add('acl:' + key)
            facts.definitions[key] = kind
            if numbered or node.root != node.line:
                rule = ' '.join(value.split()[2:]) if numbered else value
                if not re.match(r'^(?:\d+ )?(permit|deny|remark)\b', rule):
                    facts.flags.add('acl:' + key)
                if not re.match(r'^(?:\d+ )?remark\b', rule):
                    entries[key] += 1
        if re.match(r'(?i)^(?:no|default) (?:ip |ipv6 )?access-list\b', value):
            facts.flags.add('acl_definitions')
        if re.search(r'(?i)\baccess-class\b', value) and not re.fullmatch(r'access-class \S+ (in|out)', value):
            facts.flags.add('line_vty_acl')
        if re.match(r'(?i)^(no|default) (line vty|interface |snmp-server .+)', value) and not value.startswith(
                'no snmp-server enable traps snmp '):
            facts.flags.add('line_vty_acl' if 'line vty' in value else
                            'interfaces' if 'interface ' in value else 'snmp_activity')
        if value.startswith('snmp-server host ') and not re.fullmatch(
                r'snmp-server host \S+ (?:traps )?(?:version (?:1|2c|3 (?:priv|auth|noauth)) )?\S+', value):
            facts.flags.add('restricted')
        if 'snmp-server enable traps' in value and not re.match(
                r'^(?:no )?snmp-server enable traps snmp (?:authentication|coldstart|warmstart|linkup|linkdown)\b', value):
            facts.flags.add('generic')
    if interfaces != Counter(i['name'] for i in doc.get('interfaces') or []):
        facts.flags.add('interfaces')
    for acl in (doc.get('security') or {}).get('acls') or []:
        count = sum(row['action'] != 'remark' for row in acl.get('entries') or [])
        if count != entries[acl['name']]:
            facts.flags.add('acl:' + acl['name'])
    return facts
