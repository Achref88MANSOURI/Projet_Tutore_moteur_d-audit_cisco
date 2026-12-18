"""Exact bounded first-match ACL algebra over IPv4 packet headers.

A cube is (care bits, required bits). The low 32 bits are the source.
Higher fields are destination, protocol, ports, ICMP type/code, ACK-or-RST
and noninitial fragment. Absent L4 fields are never read for fragments.
"""
from ipaddress import IPv4Address, IPv4Network
from itertools import product
from time import monotonic

from .acl_policy import BASELINE, Comparison, MAX_RULES, MAX_WORK

ANY = (0, 0)
DST, PROTO, SPORT, DPORT, TYPE, CODE, ACK_RST, FRAG = 32, 64, 72, 88, 104, 112, 120, 121
NUMBERS = {'tcp': 6, 'udp': 17, 'icmp': 1, 'ospf': 89}
MAX_CUBES = 4096


def field(number, shift, width=1):
    return ((1 << width) - 1) << shift, number << shift


def join(*items):
    mask = value = 0
    for bits, pattern in items:
        if mask & bits & (value ^ pattern):
            return None
        mask |= bits
        value |= pattern
    return mask, value


def subtract(a, b):
    """Partition A minus B by the first constrained bit that differs."""
    mask, value = a
    if mask & b[0] & (value ^ b[1]):
        yield a
        return
    extra = b[0] & ~mask
    while extra:
        # Split high prefix bits before low bits within each packet field.
        # Opposite ordering expands a single range into thousands of cubes.
        for limit in (32, 64, 72, 88, 104, 112, 120, 121, 122):
            active = extra & ((1 << limit) - 1)
            if active:
                bit = 1 << (active.bit_length() - 1)
                break
        mask |= bit
        value |= b[1] & bit
        yield mask, value ^ bit
        extra ^= bit


def prefix(text):
    net = IPv4Network(text)
    return int(net.netmask), int(net.network_address)


def addresses(item, shift, groups):
    kind = item['kind']
    if kind == 'object_group':
        cubes = [prefix(v) for v in groups[item['name']]]
        if not cubes:
            raise ValueError
    elif kind == 'any' and item.get('address_family') in (None, 'ipv4'):
        cubes = [ANY]
    elif kind == 'prefix':
        cubes = [prefix(item['prefix'])]
    elif kind in ('host', 'wildcard'):
        mask = 0xffffffff if kind == 'host' else 0xffffffff ^ int(IPv4Address(item['wildcard_mask']))
        cubes = [(mask, int(IPv4Address(item['address'])) & mask)]
    else:
        raise ValueError
    return [(mask << shift, value << shift) for mask, value in cubes]


def ports(item, shift):
    if not item:
        return [ANY]
    n = item['start']
    spans = {'eq': [(n, n)], 'neq': [(0, n-1), (n+1, 65535)], 'gt': [(n+1, 65535)],
             'lt': [(0, n-1)], 'range': [(n, item.get('end'))]}[item['operator']]
    result = []
    for lo, hi in spans:
        if not (0 <= lo <= 65536 and -1 <= hi <= 65535):
            raise ValueError
        while lo <= hi:
            size = (lo & -lo) or 65536
            while lo + size - 1 > hi:
                size >>= 1
            result.append(((65536 - size) << shift, lo << shift))
            lo += size
    if not result:
        raise ValueError
    return result


def compile_entry(row, kind, groups):
    if row['action'] not in ('permit', 'deny') or row.get('time_range') or row.get('unparsed_clauses'):
        raise ValueError
    src = addresses(row['source'], 0, groups)
    proto = row.get('protocol')
    sp, dp = row.get('source_port'), row.get('destination_port')
    est, frag = row.get('tcp_established'), row.get('fragments')
    typ, code = row.get('icmp_type'), row.get('icmp_code')
    layer4 = bool(sp or dp or est or typ is not None or code is not None)
    if kind == 'standard':
        if proto or row.get('destination') or layer4 or frag:
            raise ValueError
        yield from src
        return
    dst = addresses(row['destination'], DST, groups)
    number = int(proto) if proto in ('1','6','17','89') else NUMBERS.get(proto)
    if proto != 'ip' and number is None:
        raise ValueError
    if ((sp or dp) and number not in (6, 17) or est and number != 6 or frag and layer4
            or typ is not None and number != 1 or code is not None and typ is None):
        raise ValueError
    protocol = ANY if number is None else field(number, PROTO, 8)
    layer = join(field(1, ACK_RST) if est else ANY, field(typ, TYPE, 8) if typ is not None else ANY,
                 field(code, CODE, 8) if code is not None else ANY)
    sport, dport = ports(sp, SPORT), ports(dp, DPORT)
    for a, b in product(src, dst):
        header = join(a, b, protocol)
        if not layer4:
            yield join(header, field(1, FRAG) if frag else ANY)
            continue
        for s, d in product(sport, dport):
            yield join(header, field(0, FRAG), layer, s, d)
        # IOS permits on L3 match, but skips a deny with an untestable L4 condition.
        if row['action'] == 'permit':
            yield join(header, field(1, FRAG))


def example(value, pointer, protect):
    out = dict(source=str(IPv4Address(value & 0xffffffff)), match=pointer)
    if not protect:
        return out
    number = value >> PROTO & 255
    out.update(destination=str(IPv4Address(value >> DST & 0xffffffff)), protocol=str(number),
               fragment='noninitial' if value >> FRAG & 1 else 'initial')
    if out['fragment'] == 'initial':
        if number in (6, 17):
            out.update(source_port=str(value >> SPORT & 65535), destination_port=str(value >> DPORT & 65535))
        if number == 6:
            out['ack_or_rst'] = str(value >> ACK_RST & 1)
        if number == 1:
            out.update(icmp_type=str(value >> TYPE & 255), icmp_code=str(value >> CODE & 255))
    return out


def compare_packets(ref, policy, *, protect=False, groups=None):
    if not ref or not ref.entries:
        return Comparison('UNRESOLVED')
    if len(ref.entries) > MAX_RULES or len(policy.values) > 128:
        return Comparison('LIMIT')
    if ref.kind != ('extended' if protect else 'standard'):
        return Comparison('UNSUPPORTED')
    rows = [(i,r) for i,r in enumerate(ref.entries) if r['action'] != 'remark']
    if not rows:
        return Comparison('UNRESOLVED')
    seq = [r.get('sequence') for _,r in rows]
    if any(x is not None for x in seq) and (None in seq or any(a >= b for a,b in zip(seq,seq[1:]))):
        return Comparison('ORDER')
    deadline = monotonic() + 1.0
    work = MAX_WORK

    def charge(n):
        nonlocal work
        work -= n
        if work < 0 or monotonic() > deadline:
            raise OverflowError

    def remove(cubes, match):
        charge(1 + len(cubes))
        left = []
        for cube in cubes:
            left.extend(subtract(cube, match))
            if len(left) > MAX_CUBES:
                raise OverflowError
        return left

    try:
        targets = [prefix(s) for s in policy.values]
        if protect:
            targets.extend(map(prefix, BASELINE))
        remaining = [ANY]
        hidden, witness = [], None
        for index, row in rows:
            reached = False
            pointer = f'{ref.pointer}/entries/{index}'
            for match in compile_entry(row, ref.kind, groups or {}):
                charge(len(remaining) + 1)
                hits = [hit for cube in remaining if (hit := join(cube, match)) is not None]
                if not hits:
                    continue
                reached = True
                remaining = remove(remaining, match)
                if row['action'] != 'permit' or witness:
                    continue
                if protect:
                    for hit in hits:
                        charge(len(targets))
                        violation = next((v for t in targets if (v := join(hit, t)) is not None), None)
                        if violation:
                            witness = example(violation[1], pointer, True)
                            break
                else:
                    for target in targets:
                        hits = remove(hits, target)
                        if not hits:
                            break
                    if hits:
                        witness = example(hits[0][1], pointer, False)
            if not reached:
                hidden.append(pointer)
    except OverflowError:
        return Comparison('LIMIT')
    except (KeyError, ValueError, TypeError, AttributeError):
        return Comparison('UNSUPPORTED')
    if witness and (protect or policy.complete):
        return Comparison('SPOOF' if protect else 'EXCESS', witness, tuple(hidden))
    if not policy.complete and (protect or witness):
        return Comparison('PARTIAL', shadowed=tuple(hidden))
    return Comparison('BLOCKED' if protect else 'INCLUDED', shadowed=tuple(hidden))
