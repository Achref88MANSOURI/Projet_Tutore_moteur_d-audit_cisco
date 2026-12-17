"""Bounded IPv4 packet-space partitions. Only destination/protocol independent ACEs."""
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network

MAX_RULES = 256
MAX_PARTITIONS = 800
MAX_WORK = 250_000
BASELINE = ('0.0.0.0/8', '10.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16',
            '172.16.0.0/12', '192.0.2.0/24', '192.168.0.0/16', '224.0.0.0/3')


@dataclass(frozen=True)
class Comparison:
    reason: str
    witness: dict | None = None
    shadowed: tuple = ()


def network(value):
    net = IPv4Network(value, strict=True)
    return int(net.network_address), int(net.broadcast_address) + 1


def interval(source):
    kind = source.get('kind')
    if kind == 'any':
        return 0, 2**32
    if kind == 'prefix':
        return network(source['prefix'])
    addr = int(IPv4Address(source['address']))
    if kind == 'host':
        return addr, addr + 1
    if kind == 'wildcard':
        mask = int(IPv4Address(source['wildcard_mask']))
        if not mask & (mask + 1):
            return addr & ~mask, (addr | mask) + 1
    raise ValueError('Unsupported source')


def rule(entry, kind):
    if entry['action'] not in ('permit', 'deny') or any(entry.get(key) for key in (
            'source_port', 'destination_port', 'time_range', 'fragments', 'tcp_established',
            'icmp_type', 'icmp_code', 'unparsed_clauses')):
        raise ValueError('Conditional ACE')
    dst = entry.get('destination')
    if kind == 'standard':
        if entry.get('protocol') or dst:
            raise ValueError('Standard ACL mismatch')
    elif kind != 'extended' or entry.get('protocol') != 'ip' or (dst or {}).get('kind') != 'any':
        raise ValueError('Specific protocol or destination')
    return interval(entry['source'])


def compare(ref, policy, *, protect=False):
    """First-match over half-open atoms, with implicit deny only after qualification."""
    if ref is None or not ref.entries:
        return Comparison('UNRESOLVED')
    if len(ref.entries) > MAX_RULES or len(policy.values) > 128:
        return Comparison('LIMIT')
    if ref.kind != ('extended' if protect else 'standard'):
        return Comparison('UNSUPPORTED')
    rows = [(i, row) for i, row in enumerate(ref.entries) if row['action'] != 'remark']
    if not rows:
        return Comparison('UNRESOLVED')
    seq = [e.get('sequence') for _, e in rows]
    if any(n is not None for n in seq) and (
            None in seq or any(a >= b for a, b in zip(seq, seq[1:]))):
        return Comparison('ORDER')
    try:
        rules = [rule(e, ref.kind) for _, e in rows]
        targets = [network(s) for s in policy.values]
        if protect:
            targets.extend(map(network, BASELINE))
    except (ValueError, TypeError, KeyError, AttributeError):
        return Comparison('UNSUPPORTED')
    edges = sorted({n for pair in rules + targets for n in pair})
    if len(edges) > MAX_PARTITIONS or len(edges) * (len(rows) + len(targets)) > MAX_WORK:
        return Comparison('LIMIT')
    reached = set()
    witness = None
    for ip in edges[:-1]:
        for (index, row), (start, end) in zip(rows, rules):
            if start <= ip < end:
                reached.add(index)
                if row['action'] == 'permit' and witness is None:
                    inside = any(lo <= ip < hi for lo, hi in targets)
                    if inside == protect:
                        witness = dict(source=str(IPv4Address(ip)), match=f'{ref.pointer}/entries/{index}',
                                       protocol='ip' if protect else 'source', destination='any')
                break
    hidden = tuple(f'{ref.pointer}/entries/{i}' for i, _ in rows if i not in reached)
    if witness and (protect or policy.complete):
        return Comparison('SPOOF' if protect else 'EXCESS', witness, hidden)
    if not policy.complete and (protect or witness):
        return Comparison('PARTIAL', shadowed=hidden)
    return Comparison('BLOCKED' if protect else 'INCLUDED', shadowed=hidden)
