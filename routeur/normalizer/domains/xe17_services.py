"""Project validated XE HTTP and DHCP facts with source ownership."""
from schemas import router_contract_v1 as schema
from normalizer.common.collections import collection, owned_entries, publish_entries
from parser.xe17_services import network_value, lease_value


def logging_source(state, record):
    values, line = record['values'], record['source_line']
    vrf, interface = values.get('vrf'), values.get('interface')
    logging = state.c.system.logging
    path = 'system/logging/source_interfaces'
    entries = owned_entries(state, logging, 'source_interfaces', path)
    removing = 'remove' in record['rule']
    entries = [(item, owners) for item, owners in entries
               if item.vrf != vrf or removing and interface is not None and item.interface.casefold() != interface.casefold()]
    if not removing:
        entries.append((schema.SyslogSource(interface=interface, vrf=vrf), {'interface': line, 'vrf': line}))
    publish_entries(state, logging, 'source_interfaces', path, entries)
    if not removing:
        state.assign(logging, 'source_interface', interface, 'system/logging', line)
        state.assign(logging, 'source_interface_setting', 'configured', 'system/logging', line)
        if vrf is None:
            logging.source_vrf = None
            state.unbind('system/logging/source_vrf')
        else:
            state.assign(logging, 'source_vrf', vrf, 'system/logging', line)
    else:
        if logging.source_vrf == vrf and (interface is None or logging.source_interface is not None
                                         and logging.source_interface.casefold() == interface.casefold()):
            logging.source_interface = logging.source_vrf = None
            state.unbind('system/logging/source_interface')
            state.unbind('system/logging/source_vrf')
            state.assign(logging, 'source_interface_setting', 'removed', 'system/logging', line)
        state.consumed[line].update(values)


def _append_or_remove(state, owner, field, path, item, line, remove, fields):
    entries = owned_entries(state, owner, field, path)
    entries = [(value, owners) for value, owners in entries if value != item]
    if not remove:
        entries.append((item, dict.fromkeys(fields, line)))
    publish_entries(state, owner, field, path, entries)
    state.consumed[line].update(state.records[line]['values'])


def handle_relay(state, record, interface, path):
    rule, values, line = record['rule'], record['values'], record['source_line']
    item = schema.DHCPRelayTarget(address=values['address'], vrf=values.get('vrf'), global_table='_global' in rule)
    _append_or_remove(state, interface, 'dhcp_relays', path + '/dhcp_relays',
                      item, line, rule.endswith('_no'), ('address', 'vrf', 'global_table'))


def _http_acl(state, rule, values, line):
    http = state.c.system.management.http
    path = 'system/management/http/access_classes'
    family = 'ipv6' if '_ipv6' in rule else 'ipv4'
    name = values['acl']
    if name.isascii() and name.isdigit():
        name = str(int(name))
    entries = owned_entries(state, http, 'access_classes', path)
    current = next((item for item, _ in entries if item.family == family), None)
    removed = rule.endswith('_no')
    if removed and current and current.acl not in (None, name):
        state.consumed[line].update(values)
        return
    item = schema.HTTPAccessClass(family=family, acl=None if removed else name)
    entries = [(other, owners) for other, owners in entries if other.family != family]
    entries.append((item, {'family': line, 'acl': line}))
    publish_entries(state, http, 'access_classes', path, entries)


def handle_service(state, record):
    rule, values, line = record['rule'], record['values'], record['source_line']
    if rule.startswith('xe17_http_acl_'):
        return _http_acl(state, rule, values, line)
    if state.c.system.dhcp is None:
        state.c.system.dhcp = schema.DHCP()
    dhcp = state.c.system.dhcp
    if rule.startswith('xe17_dhcp_exclusion'):
        item = schema.DHCPExclusion(**values)
        return _append_or_remove(state, dhcp, 'exclusions', 'system/dhcp/exclusions',
                                 item, line, rule.endswith('_no'), tuple(values))
    pools_path = 'system/dhcp/pools'
    if rule == 'xe17_dhcp_pool_remove':
        entries = [(item, owners) for item, owners in owned_entries(state, dhcp, 'pools', pools_path)
                   if item.name != values['name']]
        publish_entries(state, dhcp, 'pools', pools_path, entries)
        state.consumed[line].update(values)
        return
    if rule == 'xe17_dhcp_pool':
        name = values['name']
    else:
        root = state.records.get(record['root_line'])
        if not root or root['rule'] != 'xe17_dhcp_pool' or not state.is_complete(root['source_line']):
            return
        name = root['values']['name']
    pools = collection(dhcp, 'pools')
    index = next((i for i, item in enumerate(pools) if item.name == name), None)
    if rule == 'xe17_dhcp_pool':
        if index is None:
            pools.append(schema.DHCPPool(name=name))
            state.bind(f'{pools_path}/{len(pools) - 1}/name', line)
        else:
            state.consumed[line].update(values)
        return
    if index is None:
        return
    pool, path = pools[index], f'{pools_path}/{index}'
    field = rule.removeprefix('xe17_dhcp_pool_')
    if field == 'network':
        state.assign(pool, field, network_value(values), path, line)
    elif field in ('default_routers', 'dns_servers'):
        state.assign(pool, field, values['operands'].split(), path, line)
    elif field == 'lease':
        state.assign(pool, 'lease_seconds', lease_value(values['operands']), path, line)
        state.assign(pool, 'lease_infinite', values['operands'] == 'infinite', path, line)
    elif field == 'vrf':
        state.assign(pool, field, values['vrf'], path, line)
    elif field.endswith('_reset'):
        reset = field.removesuffix('_reset')
        for name in ('lease_seconds', 'lease_infinite') if reset == 'lease' else (reset,):
            setattr(pool, name, None)
            state.unbind(path + '/' + name)
        state.consumed[line].update(values)
