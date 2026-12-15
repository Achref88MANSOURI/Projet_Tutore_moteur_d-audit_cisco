"""NTP rights, ordered as in System Management R023, Access Authority."""
from ipaddress import IPv4Address

from .acl import selector
from .resolution import lines, scope
from .selection import partition, split


LEVELS = ('peer','server','synchronization','query','limited')


def access(d):
    r = d.r
    server,listener = r.states['ntp_server'],r.states['ntp_listener']
    if server.origin=='conflict' or (server.value and listener.origin=='conflict'):
        d.error('État de service NTP contradictoire',lines(server.facts+listener.facts))
        return
    serving = server.value and listener.value
    if not serving and not r.associations:
        return
    bindings = r.find('v1_ntp_peer_acl v1_ntp_aux_acl v1_ntp_named v1_ntp6_access v1_ntp_dual')
    ipv4 = [b for b in bindings if b.key!='v1_ntp6_access']
    by_level = {mode:[b for b in ipv4 if b.value.get('mode','peer')==mode] for mode in LEVELS}
    # Both supported client associations and server-source are IPv4 paths.
    # IPv6 ACL references cannot establish IPv4 rights.
    grants, proofs, valid = {}, {}, {}
    available = [(0,0)]
    for level in LEVELS[:3]:
        entries = by_level[level]
        if not d.unique(entries,level):
            return
        if not entries:
            continue
        # unique() has established equivalence. Keep all declarations in bindings
        # for provenance, but evaluate their identical ACL only once.
        binding = entries[0]
        ok,_,facts = r.acl_path(binding,consumer='access')
        proofs[level] = facts
        valid[level] = ok
        grants[level] = []
        if not ok:
            continue
        definition = next(f for f in facts if f.key=='acl')
        rules = [f for f in facts if f.scope==scope(definition)]
        if all('id' in f.value for f in rules):
            rules.sort(key=lambda f:f.value['id'])
        else:
            rules.sort(key=lambda f:f.lines[0])
        untested = available
        for rule in rules:
            mask,address = selector(rule.value)
            hit,untested = split(untested,mask >> 32,address >> 32)
            if rule.value['action']=='permit':
                grants[level].extend(hit)
        _,available = partition(available,grants[level])
    rights = [mode for mode in LEVELS if by_level[mode]]
    for assoc in r.associations:
        address = int(IPv4Address(assoc.value['address']))
        granted = any(address & mask == value for mask,value in grants.get('peer',[]))
        d.add(granted,dict(levels=rights,peer_authorized=granted,family='ipv4'),
              [assoc,*bindings,*proofs.get('peer',[])],
              dict(role='peer',address=assoc.value['address'],vpn=assoc.value.get('vpn_instance')),
              origin='reference')
    if serving:
        # The server may answer time requests without granting control queries.
        # A higher-priority peer grant alone is not a dedicated server restriction.
        service_grant = any(grants.get(mode) for mode in ('server','synchronization'))
        ok = service_grant and all(valid.values()) and bool(available)
        d.add(ok,dict(levels=rights,restricted=bool(available),time_service=service_grant,
                      family='ipv4'),bindings+[f for group in proofs.values() for f in group],
              'server',states=[server,listener],origin='reference')
