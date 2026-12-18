"""Consumer-independent reference checks and the IOS 15 border scope."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Reference:
    name: str
    kind: str
    entries: list
    pointer: str


def resolve(doc, coverage, name):
    if name in ((doc.get('security') or {}).get('withheld_ingress_acls') or ()):
        return None
    if not name or {'acl_definitions', 'acl:' + name} & coverage.flags:
        return None
    rows = (doc.get('security') or {}).get('acls') or []
    hits = [(i, row) for i, row in enumerate(rows) if row['name'] == name]
    if len(hits) != 1 or name not in coverage.definitions:
        return None
    i, row = hits[0]
    if row['family'] != 'ipv4' or not any(
            e['action'] in ('permit', 'deny') for e in row.get('entries') or []):
        return None
    return Reference(name, coverage.definitions[name], row['entries'], f'/security/acls/{i}')


def border(doc, coverage, context, complete):
    """Return decision, resolved bindings and non-sensitive supporting paths."""
    scope = context.external_interfaces or ()
    links, proofs = {}, ['/interfaces']
    if not complete or 'interfaces' in coverage.flags:
        return 'INCOMPLETE', links, proofs
    if not scope:
        return ('NO_EXTERNAL' if context.interface_classification_complete else 'TOPOLOGY'), links, proofs
    observations = set()
    attachments = (doc.get('security') or {}).get('acl_attachments') or []
    for i, row in enumerate(doc.get('interfaces') or []):
        name = row['name']
        if name not in scope:
            continue
        proofs.append(f'/interfaces/{i}/name')
        incoming = row.get('acl_ingress') or []
        actual = [a['acl_name'] for a in attachments if a['direction'] == 'ingress'
                  and a['interface_name'] == name]
        if row.get('acl_egress'):
            proofs.append(f'/interfaces/{i}/acl_egress')
        if (name in coverage.blocked or len(incoming) > 1 or actual != incoming
                or coverage.ingress.get(name) != next(iter(incoming), None)):
            observations.add('AMBIGUOUS')
        elif not incoming:
            observations.add('NO_INGRESS')
        else:
            proofs.append(f'/interfaces/{i}/acl_ingress')
            ref = resolve(doc, coverage, incoming[0])
            if ref is None:
                observations.add('UNRESOLVED')
            else:
                proofs.append(ref.pointer + '/name')
                links[name] = ref
    for reason in ('NO_INGRESS', 'AMBIGUOUS', 'UNRESOLVED'):
        if reason in observations:
            return reason, links, proofs
    ok = context.interface_classification_complete and len(links) == len(scope)
    return ('ASSOCIATED' if ok else 'TOPOLOGY'), links, proofs
