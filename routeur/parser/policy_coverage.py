"""Private source qualification. No raw commands or identifiers of principals leave this module."""
from collections import Counter
from ipaddress import IPv4Network
from dataclasses import dataclass, field
import re

from parser.inventory import inventory


@dataclass
class Coverage:
    ingress: dict = field(default_factory=dict)
    networks: dict = field(default_factory=dict)
    definitions: dict = field(default_factory=dict)
    blocked: set = field(default_factory=set)
    flags: set = field(default_factory=set)
    host_filters: dict = field(default_factory=dict)


def qualify(text, doc, gaps=()):
    facts = Coverage(flags=set(gaps))
    if ((doc.get('security') or {}).get('withheld_ingress_acls') and
            'acl_gap_withheld' in facts.flags and 'acl_gap_other' not in facts.flags):
        facts.flags.discard('acl_definitions')
    nodes = inventory(text)
    interfaces = Counter()
    entries = Counter()
    invalid_groups = set()
    for node in nodes.values():
        if node.kind != 'command':
            continue
        value = node.text
        root = nodes[node.root].text
        if re.match(r'(?i)^(?:no |default )?object-group\b', root):
            header = re.fullmatch(r'object-group network ([A-Za-z][A-Za-z0-9_.-]{0,63})', root)
            if not header:
                facts.flags.add('network_groups')
                continue
            group = header[1]
            if node.root == node.line:
                if group in facts.networks:
                    invalid_groups.add(group)
                facts.networks[group] = []
            else:
                parts = value.split()
                try:
                    if len(parts) != 2 or len(facts.networks[group]) >= 64:
                        raise ValueError
                    net = IPv4Network(parts[1] if parts[0] == 'host' else '/'.join(parts))
                    if parts[0] == 'host' and '/' in parts[1] or (
                            parts[0] != 'host' and str(net.netmask) != parts[1]):
                        raise ValueError
                    facts.networks[group].append(str(net))
                except (KeyError, ValueError):
                    invalid_groups.add(group)
            continue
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
        if value.startswith('snmp-server host '):
            # Keep only non-sensitive routing identity and the category selector.
            parsed = re.fullmatch(
                r'snmp-server host (\S+)(?: vrf (\S+))?(?: (traps|informs))?'
                r'(?: version (?:1|2c|3 (?:priv|auth|noauth)))? (\S+)'
                r'(?: udp-port ([0-9]{1,5}))?((?: [a-zA-Z][a-zA-Z0-9-]*)*)',value)
            if not parsed or parsed[4] in ('version','traps','informs','vrf','udp-port') or (
                    set(parsed[6].split()) & {'version','traps','informs','vrf','udp-port'}):
                facts.flags.add('host_options')
            else:
                key = parsed[1], parsed[2], parsed[3] or 'traps'
                if parsed[2] == '-':
                    facts.flags.add('host_options')
                facts.host_filters[key] = (int(parsed[5] or 162),set(parsed[6].split()))
        if value.startswith('snmp-server host ') and not re.fullmatch(
                r'snmp-server host \S+ (?:traps )?(?:version (?:1|2c|3 (?:priv|auth|noauth)) )?\S+', value):
            facts.flags.add('restricted')
        if 'snmp-server enable traps' in value and not re.match(
                r'^(?:no )?snmp-server enable traps snmp (?:authentication|coldstart|warmstart|linkup|linkdown)\b', value):
            facts.flags.add('generic')
            if value not in ('snmp-server enable traps snmp','snmp-server enable traps'):
                facts.flags.add('other_notifications')
    if interfaces != Counter(i['name'] for i in doc.get('interfaces') or []):
        facts.flags.add('interfaces')
    for acl in (doc.get('security') or {}).get('acls') or []:
        count = sum(row['action'] != 'remark' for row in acl.get('entries') or [])
        if count != entries[acl['name']]:
            facts.flags.add('acl:' + acl['name'])
    if 'network_groups' in facts.flags:
        facts.networks.clear()
    for group in invalid_groups:
        facts.networks.pop(group, None)
    hosts = ((doc.get('system') or {}).get('snmp') or {}).get('hosts') or []
    if len(hosts) != len(facts.host_filters) or any(
            facts.host_filters.get((h['destination'],h.get('vrf'),h['type']),(None,))[0] != (h.get('udp_port') or 162)
            for h in hosts):
        facts.flags.add('host_options')
    return facts
