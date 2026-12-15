"""Routing families, multicast participants and CPU policy definitions."""
from .resolution import scope, lines
from ..audit_v1.rules import ACL_CONTROL
from ..normalize import interface_identity


def policy_path(r, binding):
    proof = [binding]
    if binding.key in ('v1_bgp_prefix','v1_bgp_export_prefix'):
        entries = r.find('v1_prefix',name=binding.value['name'])
        return any(e.value['action']=='permit' for e in entries), proof + entries
    nodes = r.find('route_policy',name=binding.value['name'])
    proof.extend(nodes)
    selected = False
    if len({n.value['id'] for n in nodes}) != len(nodes):
        return False,proof
    for node in sorted(nodes,key=lambda n:n.value['id']):
        criteria = r.find('policy_prefix v1_policy_acl',scope(node))
        if not criteria:
            if node.value['action']=='permit':
                return False,proof
            break
        for condition in criteria:
            if condition.key == 'policy_prefix':
                entries = r.find('v1_prefix',name=condition.value['name'])
                proof.extend([condition,*entries])
                valid = any(e.value['action']=='permit' for e in entries)
            else:
                valid, _, evidence = r.acl_path(condition)
                proof.extend(evidence)
            if not valid:
                return False,proof
        selected |= node.value['action']=='permit'
    return selected,proof


def check_filter(d, bindings, base, target):
    if not bindings:
        d.add(False,'Filtre absent',base,target)
    for binding in bindings:
        if 'name' in binding.value:
            valid,proof = policy_path(d.r,binding)
            d.add(valid,dict(policy=binding.value['name'],selective=valid),base+proof,target,origin='reference')
        else:
            d.acl([binding],base,target)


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
            if not multicast:
                filters += r.find('v1_bgp_export v1_bgp_export_prefix',view)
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
            local = {f.value['address'] for f in r.local_addresses()}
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
            exports = r.find('v1_ospf_export',view)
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
