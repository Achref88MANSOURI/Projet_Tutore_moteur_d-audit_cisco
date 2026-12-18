"""Evidence of the displayed inbound ACL. No inference of connectivity."""
from hashlib import sha256

from normalizer.common.line_intervals import identity
from .terminal_lines import resolve_platform, resolve_terminals


def named_attachment(doc, captures):
    platform = resolve_platform(doc, captures, 'ios')
    if not platform or platform.diagnostic or platform.family != 'ios' or not platform.version:
        return ()
    version = next(c for c in captures if c.target.command == 'show version')
    if (version.diagnostics or not version.result.value('model') or
            not platform.version.startswith('15.') or ')' not in platform.version):
        return ()
    inventory = resolve_terminals(doc, captures, 'ios', platform)
    if not inventory or not inventory.complete or inventory.conflict or inventory.conflicting_details:
        return ()
    rows = [r for r in inventory.capture.result.value('tty_inventory') if r.line_type == 'VTY']
    if not rows or any(r.relative_id is None or r.inbound_acl_sha256 is None for r in rows):
        return ()
    observed = {r.relative_id: r.inbound_acl_sha256 for r in rows}
    if len(observed) != len(rows) or set(observed) != set(range(len(rows))):
        return ()
    expected = {}
    for row in doc['system']['management']['lines']:
        if not row['name'].startswith('vty'):
            continue
        span = identity(row['name'])
        if span.last >= len(rows):
            return ()
        incoming = [a for a in row.get('access_classes') or () if a['direction'] == 'in']
        if len(incoming) != 1:
            return ()
        item = incoming[0]
        if (item['family'] != 'ipv4' or item.get('vrf_also') or item['setting'] != 'configured'
                or not item.get('name')):
            return ()
        for number in range(span.first, span.last + 1):
            if number in expected:
                return ()
            expected[number] = sha256(item['name'].encode()).hexdigest()
    return (version.capture_id, inventory.capture.capture_id) if expected == observed else ()
