"""Configured translations and interface roles with independent source ownership."""
from ipaddress import IPv4Address
from normalizer.common.collections import owned_entries, publish_entries
from schemas.router_contract_v1 import NATInterfaceRole, NATRule


def handle(state, record):
    rule, values, line = record['rule'], record['values'], record['source_line']
    owner = state.c.nat
    if rule.startswith('if_nat_role'):
        entry = state.entity(line)
        if len(record['context_lines']) != 1 or not entry or values['role'] not in ('inside', 'outside'):
            return
        field = 'interface_roles'
        obj = NATInterfaceRole(interface_name=entry[0].name, role=values['role'])
    elif record['context_lines']:
        return
    elif rule.startswith('services_nat_static'):
        field = 'rules'
        obj = NATRule(type='static', source_match=str(IPv4Address(values['inside'])),
                      translated_source=str(IPv4Address(values['outside'])))
    else:
        field = 'rules'
        overload = rule.startswith('services_nat_pat')
        obj = NATRule(type='pat' if overload else 'dynamic', acl_reference=values['acl'],
                      egress_interface=values.get('interface'), pool_reference=values.get('pool'),
                      overload=overload)
    path = 'nat/' + field
    entries = owned_entries(state, owner, field, path)
    entries = [(item, origins) for item, origins in entries if item != obj and
               not (field == 'interface_roles' and not rule.endswith('_remove') and item.interface_name == obj.interface_name)]
    if not rule.endswith('_remove'):
        origins = {key: line for key in obj.model_dump(exclude_none=True)}
        entries.append((obj, origins))
    publish_entries(state, owner, field, path, entries)
