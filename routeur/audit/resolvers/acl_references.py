"""ACL consumers represented in RouterContractV1, with their evidence paths."""
from dataclasses import dataclass


@dataclass(frozen=True)
class ACLReference:
    use: str
    name: str
    family: str | None
    path: tuple[str, ...]


def references(raw):
    raw = dict(raw)
    system = raw.get('system') or {}
    for index, line in enumerate((system.get('management') or {}).get('lines') or []):
        path = ('system', 'management', 'lines', str(index))
        use = 'VTY' if line['name'].startswith('vty ') else 'management line'
        classes = line.get('access_classes')
        if classes is not None:
            for position, item in enumerate(classes):
                if item['setting'] == 'configured' and item.get('name'):
                    yield ACLReference(use, item['name'], item['family'], path + ('access_classes', str(position), 'name'))
        elif line.get('access_list'):
            yield ACLReference(use, line['access_list'], 'ipv4', path + ('access_list',))

    interface_refs = set()
    for index, interface in enumerate(raw.get('interfaces') or []):
        for field in ('acl_ingress', 'acl_egress'):
            for position, name in enumerate(interface.get(field) or []):
                interface_refs.add((interface['name'], name, field.removeprefix('acl_')))
                # The legacy interface projection does not carry the family.
                yield ACLReference('interface', name, None, ('interfaces', str(index), field, str(position)))
    for index, item in enumerate((raw.get('security') or {}).get('acl_attachments') or []):
        key = item['interface_name'], item['acl_name'], item['direction']
        if key not in interface_refs:
            yield ACLReference('interface', item['acl_name'], None, ('security', 'acl_attachments', str(index), 'acl_name'))
            interface_refs.add(key)
    for index, rule in enumerate((raw.get('nat') or {}).get('rules') or []):
        if rule.get('acl_reference'):
            yield ACLReference('NAT', rule['acl_reference'], 'ipv4', ('nat', 'rules', str(index), 'acl_reference'))
    for index, owner in enumerate((raw.get('qos') or {}).get('class_maps') or []):
        for position, match in enumerate(owner.get('matches') or []):
            if match['kind'] == 'acl':
                family = match.get('address_family')
                yield ACLReference('QoS', match['value'], family if family in ('ipv4', 'ipv6') else None,
                                   ('qos', 'class_maps', str(index), 'matches', str(position), 'value'))
    for index, owner in enumerate((raw.get('routing_policies') or {}).get('route_maps') or []):
        for position, statement in enumerate(owner.get('statements') or []):
            for number, match in enumerate(statement.get('matches') or []):
                if match['kind'] == 'acl':
                    yield ACLReference('routing policy', match['name'], None,
                                       ('routing_policies', 'route_maps', str(index), 'statements', str(position),
                                        'matches', str(number), 'name'))

    snmp = system.get('snmp') or {}
    for collection, fields in (('communities', (('access_list', 'ipv4'), ('access_list_v6', 'ipv6'))),
                               ('groups', (('access_list', 'ipv4'),))):
        for index, item in enumerate(snmp.get(collection) or []):
            for field, family in fields:
                if item.get(field):
                    yield ACLReference('SNMP', item[field], family, ('system', 'snmp', collection, str(index), field))


def matching_definitions(acls, reference):
    return [(index, acl) for index, acl in enumerate(acls)
            if acl['name'] == reference.name and (reference.family is None or acl['family'] == reference.family)]
