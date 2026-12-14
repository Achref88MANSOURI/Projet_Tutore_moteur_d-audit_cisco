"""Explicit, per-device and per-target policy, with independent input failures."""
from ipaddress import IPv4Address
import json
import re

from ..normalize import interface_identity

INTEGER_KEYS = {'index_ligne', 'asn', 'processus_ospf', 'numéro_flux', 'port', 'code'}
IP_KEYS = {'ipv4_serveur', 'pair_ipv4'}
IDENTIFIER = re.compile(r'[\w./:@-]{1,128}')
TARGET_DOMAINS = {
    'famille_ou_non_précisée': ('ipv4', 'ipv6', 'unspecified'),
    'type_nd': ('na', 'ns', 'ra', 'rs'), 'type_ligne': ('con', 'vty'),
    'port': (22, 830), 'instance_publique': ('public',),
    'instance_pim_publique': ('public',), 'ipv4_multicast': ('multicast',),
    'ipv4_unicast': ('unicast',), 'famille_ipv4': ('ipv4',),
}


def read_policy(path):
    def unique(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('POLICY_DUPLICATE_JSON_KEY')
            result[key] = value
        return result

    def invalid_constant(_):
        raise ValueError('POLICY_INVALID_JSON_CONSTANT')

    try:
        return json.loads(path.read_text(encoding='utf-8-sig'), object_pairs_hook=unique,
                          parse_constant=invalid_constant)
    except ValueError:
        return None


def ipv4(value):
    if not isinstance(value, str):
        raise ValueError
    address = IPv4Address(value)
    if address.is_unspecified or address.is_multicast or address.is_loopback or int(address) == 0xffffffff:
        raise ValueError
    return str(address)


def identifier(value):
    if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
        raise ValueError
    return value


def interface(value):
    if not isinstance(value, str):
        raise ValueError
    name = identifier(interface_identity(value))
    if name == 'all':
        raise ValueError
    return name


def rd(value):
    if not isinstance(value, str) or not re.fullmatch(r'[0-9]{1,5}:[0-9]{1,10}', value):
        raise ValueError
    first, last = map(int, value.split(':'))
    if first > 65535 or last > 4294967295:
        raise ValueError
    return f'{first}:{last}'


def target_key(name, value):
    if name in TARGET_DOMAINS and value not in TARGET_DOMAINS[name]:
        raise ValueError
    if name == 'interface':
        return interface(value)
    if name in IP_KEYS:
        return ipv4(value)
    if name in INTEGER_KEYS:
        maximum = {'code': 255, 'index_ligne': 20, 'port': 65535, 'asn': 4294967295}.get(name, 4294967295)
        if type(value) is not int or not 0 <= value <= maximum:
            raise ValueError
        return value
    return identifier(value)


def parameter(spec, value):
    kind, bounds, name = spec['type'], spec['constraints'], spec['name']
    if kind.startswith('array<'):
        if not isinstance(value, list) or len(value) < bounds.get('minItems', 0):
            raise ValueError
        item_kind = kind[6:-1]
        items = bounds.get('items')
        values = [parameter({'name': 'expected_interface' if name == 'slaac_interfaces' else '',
                             'type': item_kind, 'constraints': items if isinstance(items, list) else {}}, item)
                  for item in value]
        if (bounds.get('uniqueItems') or name == 'slaac_interfaces') and len(set(values)) != len(values):
            raise ValueError
        return values
    if kind == 'object':
        if not isinstance(value, dict) or set(value) != set(bounds['required']):
            raise ValueError
        acl = value['acl_id']
        if type(acl) is not int or not 3000 <= acl <= 3999:
            raise ValueError
        return {key: acl if key == 'acl_id' else identifier(value[key]) for key in bounds['required']}
    if kind == 'IPv4':
        return ipv4(value)
    if kind == 'integer':
        if type(value) is not int:
            raise ValueError
        if isinstance(bounds, dict) and not bounds.get('minimum', 0) <= value <= bounds.get('maximum', 4294967295):
            raise ValueError
        if isinstance(bounds, str):
            if 'avancée' in bounds and not 3000 <= value <= 3999:
                raise ValueError
            if 'de base' in bounds and not 2000 <= value <= 2999:
                raise ValueError
            if name == 'expected_key_id' and not 1 <= value <= 4294967295:
                raise ValueError
    elif kind == 'boolean':
        if type(value) is not bool or value is not bounds['const']:
            raise ValueError
    elif kind == 'string':
        value = (interface(value) if name == 'expected_interface' else rd(value)
                 if name == 'expected_rd' else identifier(value))
    else:
        raise ValueError
    if isinstance(bounds, list) and value not in bounds:
        raise ValueError
    return value


def policies_for(profile, device, control, schema):
    """Yield (target, parameters, state, provenance) for explicit rows."""
    if not isinstance(profile, dict) or profile.get('profile_version') != '1.0':
        return [({}, {}, 'POLICY_MISSING_OR_INVALID', None)]
    controls = profile.get('controls')
    rows = controls.get(control['control_id']) if isinstance(controls, dict) else None
    if not isinstance(rows, list) or not rows:
        return [({}, {}, 'POLICY_MISSING_OR_INVALID', None)]
    specs = {spec['name']: spec for spec in schema if spec['name'] not in ('scope', 'targets')}
    keys = control['applicability_conditions']['object_key']
    selected = {}
    invalid = []
    for index, row in enumerate(rows):
        source = f"controls/{control['control_id']}/{index}"
        target = {}
        try:
            if not isinstance(row, dict) or not isinstance(row.get('target'), dict):
                raise ValueError
            supplied = row['target']
            identifier(supplied.get('device_id'))
            if supplied.get('device_id') != device:
                continue
            if set(supplied) != set(keys):
                raise ValueError
            target = {key: target_key(key, supplied[key]) for key in keys}
            identity = tuple(target.values())
            if identity in selected:
                selected[identity] = (target, {}, 'POLICY_DUPLICATE_TARGET', None)
                continue
            if row.get('scope') == 'excluded':
                # The caller supplies the approved inventory and derogation. No automatic exemption.
                if set(row) != {'target', 'scope', 'exemption'}:
                    raise ValueError
                exemption = row['exemption']
                if not isinstance(exemption, dict) or set(exemption) != {'approved', 'reference'} or exemption['approved'] is not True:
                    raise ValueError
                identifier(exemption['reference'])
                selected[identity] = (target, {}, 'POLICY_EXCLUDED', source)
                continue
            if row.get('scope') != 'applies' or set(row) != {'target', 'scope', 'parameters'}:
                raise ValueError
            values = row['parameters']
            if not isinstance(values, dict) or set(values) != set(specs):
                raise ValueError
            parsed = {name: parameter(spec, values[name]) for name, spec in specs.items()}
            selected[identity] = (target, parsed, None, source)
        except (TypeError, ValueError):
            if target:
                selected[tuple(target.values())] = (target, {}, 'POLICY_MISSING_OR_INVALID', source)
            else:
                invalid.append(({}, {}, 'POLICY_MISSING_OR_INVALID', source))
    return list(selected.values()) + invalid or [({}, {}, 'POLICY_TARGET_MISSING', None)]
