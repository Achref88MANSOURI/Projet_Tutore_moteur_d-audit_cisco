"""Bounded command-group inheritance for named interface views."""
from collections import defaultdict
from ..normalize import interface_identity

SUPPORTED = {'ipv6_enable','ipv6','v1_nd_rate','v1_nd_neighbors','v1_ra_on','v1_ra_off',
             'v1_send_on','v1_send_off','v1_send_key','v1_route_header_local','v1_hop_header_local',
             'v1_dest_header_local','shutdown_undo','v1_dcn','v1_dcn_off','v1_dcn_auth','v1_arp_cap_local'}


def matches(selector, name):
    identity = interface_identity(name)
    if not selector.startswith('<'):
        return interface_identity(selector) == identity
    # Restricted, bounded pattern language. Never execute an imported regex.
    pattern = selector[1:-1].casefold()
    return len(pattern) == len(identity) and all(a in ('.',b) for a,b in zip(pattern,identity))


def resolve_groups(config):
    groups = defaultdict(list)
    children = defaultdict(list)
    inherited, unresolved = [], []
    for fact in config.facts:
        children[fact.scope].append(fact)
        if fact.key == 'command_group':
            groups[fact.value['name']].append(fact)
    opaque = {parent for s in config.parsed.statements if s.status not in ('recognized','structure')
              for parent in s.parents}
    links = [f for f in children[()] if f.key=='interface']
    for apply in config.parsed.statements:
        if apply.command not in ('apply_group_root','apply_group_interface') or apply.status!='recognized':
            continue
        for name in apply.args['groups']:
            definitions = groups[name]
            if len(definitions)!=1 or definitions[0].lines[0] in opaque:
                unresolved.append(apply)
                continue
            group = definitions[0].lines[0]
            selectors = children[(group,)]
            if not selectors or any(f.value['key']!='v1_group_link' for f in selectors):
                unresolved.append(apply)
                continue
            for selector in selectors:
                for link in links:
                    if apply.parents and apply.parents != link.lines:
                        continue
                    if not matches(selector.value['value']['selector'], link.value['name']):
                        continue
                    for member in children[(group,selector.lines[0])]:
                        key = member.value['key']
                        if key not in SUPPORTED:
                            unresolved.append(apply)
                            continue
                        value = member.value['value']
                        inherited.append(member.model_copy(update={
                            'scope':link.lines, 'key':key,'value':value,
                            'lines':(*member.lines,group,*selector.lines,apply.line),
                        }))
    return config.model_copy(update={'facts':(*config.facts,*inherited)}), inherited, unresolved
