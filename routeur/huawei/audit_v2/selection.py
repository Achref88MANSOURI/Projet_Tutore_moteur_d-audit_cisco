"""Disjoint bit selectors. Route keys encode prefix length AND canonical network."""
from ipaddress import IPv4Address

from .acl import selector
from .resolution import scope


class UnsupportedSelection(ValueError):
    """Public, bounded diagnostic, independent of configuration contents."""


def split(space, mask, value):
    """Partition a disjoint set into matching cubes and the disjoint remainder."""
    yes, no = [], []
    for fixed,bits in space:
        if (value ^ bits) & mask & fixed:
            no.append((fixed,bits))
            continue
        extra = mask & ~fixed
        while extra:
            bit = extra & -extra
            fixed |= bit
            no.append((fixed,bits | (~value & bit)))
            bits |= bit & value
            extra ^= bit
        yes.append((fixed,bits))
        if len(yes)+len(no)>8192:
            raise UnsupportedSelection('Partition de filtrage trop complexe')
    return yes,no


def partition(space, choices):
    accepted = []
    for mask,bits in choices:
        part,space = split(space,mask,bits)
        accepted.extend(part)
        if not space:
            break
    return accepted,space


def rules_for(r, binding, proof, *, advanced=False):
    number = binding.value['id']
    definitions = r.find('acl', (), id=number)
    proof.extend(definitions)
    if len(definitions)!=1 or not (3000<=number<4000 if advanced else 2000<=number<3000):
        return []
    keys = ('v1_acl_advanced_pair v1_acl_advanced_any v1_acl_advanced_source' if advanced
            else 'acl_rule acl_bare acl_any')
    rules = r.find(keys,scope(definitions[0]))
    proof.extend(rules)
    if all('id' in x.value for x in rules):
        return sorted(rules,key=lambda x:x.value['id'])
    rules.sort(key=lambda x:x.lines[0])
    ids = [x.value['id'] for x in rules if 'id' in x.value]
    if ids != sorted(ids):
        raise UnsupportedSelection('Ordre ACL mixte ambigu')
    return rules


# High six bits hold the prefix length. Low host bits of every route are zero.
LENGTH_MASK = 63 << 32
ROUTES = [(LENGTH_MASK | ((1 << (32-n))-1), n << 32) for n in range(33)]
ALL_ROUTES = (1 << 33)-1


def route_count(space):
    return sum(1 << (38-mask.bit_count()) for mask,_ in space)


def prefix_match(space, entry):
    length = entry['length']
    low = entry.get('ge',length)
    high = entry.get('le',32 if 'ge' in entry else length)
    mask = ((1 << length)-1) << (32-length)
    address = int(IPv4Address(entry['address']))
    return partition(space, ((LENGTH_MASK | mask, (n << 32) | address)
                             for n in range(low,high+1)))


def route_filter(r, binding, space, proof):
    """Return accepted routes. None denotes a broken reference, [] a real empty set."""
    proof.append(binding)
    if 'id' in binding.value:
        rules = rules_for(r,binding,proof)
        is_prefix = False
    elif binding.key in ('v1_bgp_prefix','v1_bgp_export_prefix','v1_bgp_import_prefix',
                         'v1_ospf_export_prefix','policy_prefix'):
        rules = sorted(r.find('v1_prefix',name=binding.value['name']),key=lambda f:f.value['index'])
        if len({e.value['index'] for e in rules})!=len(rules):
            proof.extend(rules)
            raise UnsupportedSelection('Index de préfixe dupliqué')
        is_prefix = True
    else:
        return route_policy(r,binding.value['name'],space,proof)
    if not rules:
        return None
    accepted = []
    for entry in rules:
        if is_prefix:
            proof.append(entry)
            match,space = prefix_match(space, entry.value)
        else:
            # Basic routing ACL tests the network address, never a packet destination.
            mask,bits = selector(entry.value)
            match,space = split(space,mask >> 32,bits >> 32)
        if entry.value['action']=='permit':
            accepted.extend(match)
        if not space:
            break
    return accepted


def route_policy(r, name, space, proof):
    nodes = sorted(r.find('route_policy',name=name), key=lambda n:n.value['id'])
    if not nodes:
        return None
    if len({n.value['id'] for n in nodes})!=len(nodes):
        proof.extend(nodes)
        raise UnsupportedSelection('Numéro de nœud dupliqué')
    accepted = []
    for node in nodes:
        proof.append(node)
        match = space
        for test in r.find('policy_prefix v1_policy_acl',scope(node)):
            match = route_filter(r,test,match,proof)
            if match is None:
                return None
        if node.value['action']=='permit':
            accepted.extend(match)
        _,space = partition(space,match)
        if not space:
            break
    return accepted
