"""Conservative, representable mappings into the unchanged RouterContractV1.

Native facts remain authoritative. Logical-system identities, qualified static
next hops, policy languages, NAT, VPN, QoS, MPLS, multicast and PKI do not have a
demonstrated lossless mapping here. Empty native domains are never invented.
"""
from collections import defaultdict
from ipaddress import ip_network, ip_address


def _asn(value):
    if value and value.isdecimal() and 1<=int(value)<=4294967295:
        return int(value)
    return None


def project_common(document, peers):
    from .evaluation import View
    from schemas.router_contract_v1 import RouterContractV1
    common=dict(document.common)
    view=View(document); instances=[]; routes=[]; processes=[]
    for name in view.children('routing-instances'):
        path=('routing-instances',name)
        kind=view.scalar(*path,'instance-type')
        instances.append({'name':name,'kind':'L3VRF' if kind=='vrf' else 'OTHER' if kind else 'UNKNOWN',
            'route_distinguisher':view.scalar(*path,'route-distinguisher')})
    if instances:common['network_instances']=instances
    scopes=[view]+[view.in_scope('routing-instances',i['name']) for i in instances]
    for scope in scopes:
        ni=scope.base[1] if scope.base else None
        for table in (('routing-options','static'),('routing-options','rib','inet6.0','static')):
            for destination in scope.children(*table,'route'):
                path=(*table,'route',destination)
                # Only a single simple next-hop, without qualified alternatives.
                facts=scope.facts(*path)
                tails=[f.path[len(scope.base)+len(path):] for f in facts]
                if len(tails)!=1 or len(tails[0])!=2 or tails[0][0]!='next-hop':continue
                if scope.has(*path) is not True:continue
                try:
                    network=ip_network(destination,strict=False); hop=ip_address(tails[0][1])
                    if network.version!=hop.version:continue
                except ValueError:continue
                routes.append({'destination':str(network),'next_hop':str(hop),'network_instance':ni})
    grouped=defaultdict(list)
    for peer in peers:
        scope=tuple(peer['scope'])
        if scope and scope[:1]!=('routing-instances',):continue
        if _asn(peer['local_as']) is not None:grouped[scope].append(peer)
    for scope, rows in grouped.items():
        local={_asn(p['local_as']) for p in rows}
        # Per-neighbor local-AS overrides cannot describe one process local AS.
        process_view=view.in_scope(*scope)
        process_as=_asn(process_view.scalar('routing-options','autonomous-system'))
        if process_as is None or local!={process_as}:continue
        neighbors=[]
        for peer in rows:
            neighbors.append({'peer':peer['address'],'kind':'neighbor','remote_as':_asn(peer['remote_as']),
                'inherited_group':peer['group'],
                'enabled':None if peer['disabled'] is None else not peer['disabled'],
                'authentication':{'method':'tcp_md5' if peer['authentication_key_present'] is True else None,
                                  'secret_configured':peer['authentication_key_present']}})
        processes.append({'local_as':process_as,'network_instance':scope[1] if scope else None,'neighbors':neighbors})
    common['routing']={**common['routing']}
    if routes:common['routing']['static_routes']=routes
    if processes:common['routing']['bgp']=processes
    return RouterContractV1.model_validate(common).model_dump(mode='json')
