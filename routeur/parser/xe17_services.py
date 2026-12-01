"""Validate operands of the documented XE HTTP and DHCP template rules."""
from ipaddress import IPv4Address, IPv4Network
from .xe17_rules import IDENTIFIER


def network_value(values):
    mask = values['mask']
    if not mask.startswith('/') and '.' not in mask:
        raise ValueError('Expected a netmask or slash-prefixed length')
    network = IPv4Network((values['network'], mask.removeprefix('/')))
    if '.' in mask and str(network.netmask) != mask:
        raise ValueError('Expected a subnet mask, not a wildcard')
    return network


def lease_value(operand):
    if operand == 'infinite':
        return None
    tokens = operand.split()
    if not 1 <= len(tokens) <= 3 or any(not t.isascii() or not t.isdigit() or len(t) > 3 for t in tokens):
        raise ValueError('Invalid DHCP lease operands')
    parts = [int(token) for token in tokens]
    days, hours, minutes = (parts + [0, 0])[:3]
    if days > 365 or hours > 23 or minutes > 59:
        raise ValueError('Invalid DHCP lease duration')
    return days * 86400 + hours * 3600 + minutes * 60


def validate_operands(rule, values):
    for field in ('name', 'vrf', 'acl'):
        if field in values and not IDENTIFIER.fullmatch(values[field]):
            raise ValueError('Invalid XE identifier')
    if rule.startswith('xe17_http_acl_') and '_ipv6' not in rule:
        acl = values['acl']
        numeric = acl.isascii() and acl.isdigit()
        if (numeric and not 0 <= int(acl) <= 99) or (not numeric and '_legacy' in rule):
            raise ValueError('Expected a numeric standard IPv4 ACL')
    elif rule == 'xe17_dhcp_pool_network':
        network_value(values)
    elif rule in ('xe17_dhcp_pool_default_routers', 'xe17_dhcp_pool_dns_servers'):
        operands = values['operands'].split()
        if not 1 <= len(operands) <= 8:
            raise ValueError('Expected one to eight IPv4 addresses')
        for item in operands:
            IPv4Address(item)
    elif rule == 'xe17_dhcp_pool_lease':
        lease_value(values['operands'])
    elif rule.startswith('xe17_dhcp_exclusion'):
        start = IPv4Address(values['start'])
        if values.get('end') and IPv4Address(values['end']) < start:
            raise ValueError('Reversed DHCP exclusion')
    elif rule.startswith('xe17_dhcp_relay'):
        IPv4Address(values['address'])
