"""Routing families, multicast participants and CPU policy definitions."""
from .resolution import scope, lines
from ..audit_v1.rules import ACL_CONTROL
from ..normalize import interface_identity
from .selection import ROUTES, ALL_ROUTES, route_count, route_filter, UnsupportedSelection


def check_filter(d, bindings, base, target):
    if not bindings:
        d.add(False,'Filtre absent',base,target)
        return
    proof = list(base)
    routes = ROUTES
    stages = []
    try:
        for binding in bindings:
            routes = route_filter(d.r,binding,routes,proof)
            stages.append(dict(binding=binding.key,reference=binding.value,
                               accepted=route_count(routes) if routes is not None else None))
            if routes is None:
                break
    except UnsupportedSelection as exc:
        d.error(str(exc),lines(proof),target)
        return
    count = route_count(routes) if routes is not None else None
    valid = count is not None and 0 < count < ALL_ROUTES
    d.add(valid,dict(stages=stages,accepted=count,universe=ALL_ROUTES,selective=valid),
          proof,target,origin='reference')


def bgp(d, cid):
    r = d.r
    multicast = cid != 'CP-24'
    for family in r.find('v1_bgp_multicast' if multicast else 'bgp_family'):
        if not multicast and family.value['family']!='unicast':
            continue
        view = scope(family)
        for peer in r.find('bgp_peer_enable',view):
            address = peer.value['address']
            target = dict(peer=address,family='multicast' if multicast else 'unicast',
                          process=r.anchors[family.scope[-1]].value['asn'])
            matches = r.find('bgp_peer',family.scope,address=address)
            base = [family,peer,*matches]
            disabled = r.find('v1_bgp_peer_off',view,address=address)
            if disabled or len(matches)!=1:
                d.error('Identité ou activation BGP incohérente',lines(base+disabled),target)
                continue
            if cid=='CP-03':
                limits = r.find('v1_mbgp_limit',view,address=address)
                if not d.unique(limits,target):
                    continue
                args = limits[0].value if limits else {}
                effective = args.get('count',0)>0 and args.get('mode')!='alert-only'
                d.add('UNKNOWN' if effective else False,args,base+limits,target)
                continue
            direction = 'import' if cid=='CP-04' else 'export'
            filters = r.find('v1_mbgp_'+direction,view,address=address)
            filters += r.find('bgp_peer_policy v1_bgp_prefix',view,address=address,direction=direction)
            filters += r.find('v1_bgp_'+direction+' v1_bgp_'+direction+'_prefix',view)
            check_filter(d,filters,base,target)


def control(d,cid):
    r = d.r
    if cid in ('CP-03','CP-04','CP-05','CP-24'):
        bgp(d,cid)
    elif cid == 'CP-06':
        global_flags = r.find('v1_dcn_global v1_dcn_global_off')
        if not d.unique(global_flags,'DCN'):
            return
        for interface in r.find('interface'):
            view = scope(interface)
            local = r.find('v1_dcn v1_dcn_off',view)
            auth = r.find('v1_dcn_auth',view)
            target = interface.value['name']
            if not d.unique(local,target) or not d.unique(auth,target):
                continue
            if r.find('v1_dcn_global_off') or r.find('v1_dcn_off',view):
                continue
            if not local and not auth and target.lower().startswith(('loopback','null','tunnel')):
                continue
            if local or auth or global_flags:
                mode = auth[0].value['mode'] if auth else None
                d.add(mode=='hmac-sha256',mode,[interface,*global_flags,*local,*auth],target)
    elif cid in ('CP-09','CP-11','CP-17','CP-20'):
        feature = {'CP-09':'pim_sm','CP-11':'pim_sm','CP-17':'igmp_enable','CP-20':'v1_mld_on'}[cid]
        key,kind = ACL_CONTROL[cid]
        for active in r.find(feature):
            link = r.anchors[active.scope[-1]]
            d.acl(r.find(key,active.scope),[link,active],link.value['name'],kind,optional=True)
    elif cid == 'CP-12':
        for pim in r.find('v1_pim_view'):
            local = {f.value['address'] for f in r.local_addresses(None) if f.key!='ipv6'}
            rp = [f for f in r.find('v1_pim_rp',scope(pim)) if f.value['address'] in local]
            bindings = r.find('v1_pim_register',scope(pim))
            if rp or bindings:
                d.acl(bindings,[pim,*rp],'RP','advanced',optional=True)
    elif cid in ('CP-14','CP-15','CP-16'):
        for peer in r.find('v1_msdp_peer'):
            address = peer.value['address']
            links = r.interfaces[interface_identity(peer.value['name'])]
            if len(links)!=1 or r.find('vpn_binding',scope(links[0])):
                d.add(False,'Interface MSDP publique non résolue',[peer,*links],address)
                continue
            if cid == 'CP-16':
                limit = r.find('v1_msdp_limit',peer.scope,address=address)
                if d.unique(limit,address):
                    count = limit[0].value['count'] if limit else 0
                    d.add('UNKNOWN' if count>0 else False,count,[peer,*limit],address)
            else:
                d.acl(r.find(ACL_CONTROL[cid][0],peer.scope,address=address),[peer],address,'advanced',optional=True)
    elif cid == 'CP-23':
        for process in r.find('ospf'):
            view = scope(process)
            exports = r.find('v1_ospf_export v1_ospf_export_prefix',view)
            for source in r.find('v1_ospf_static_import v1_ospf_import v1_ospf_import_policy',view):
                target = dict(process=process.value['id'],source=source.value.get('mode','static'))
                policies = [source] if source.key == 'v1_ospf_import_policy' else []
                check_filter(d,exports+policies,[process,source],target)
    elif cid in ('CP-25','CP-26','CP-27'):
        for policy in r.find('v1_cpu_policy'):
            if len(r.find('v1_cpu_policy', name=policy.value['name']))>1:
                d.error('Définition CPU ambiguë',policy.lines,policy.value['name'])
                continue
            bindings = r.find(ACL_CONTROL[cid][0],scope(policy))
            for flow in sorted({f.value.get('flow',0) for f in bindings}):
                items = [b for b in bindings if b.value.get('flow',0)==flow]
                target = dict(policy=policy.value['name'],flow=flow or None,scope='definition')
                if len(items)>1:
                    d.error('Identité CPU ou flux dupliqué',lines(items),target)
                else:
                    d.acl(items,[policy],target,consumer='blacklist' if cid == 'CP-26' else 'filter')
    else:
        raise ValueError('UNREGISTERED_CONTROL_REQUIREMENT')
