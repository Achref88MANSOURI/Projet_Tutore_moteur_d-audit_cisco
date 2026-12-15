"""Forwarding properties. Object roles are never inferred from descriptions."""
from ipaddress import IPv6Address, IPv6Network

from .resolution import scope, lines


def traffic(d, link, bindings):
    r = d.r
    target = link.value['name']
    if not bindings:
        d.add('UNKNOWN','Aucune politique entrante déclarée',[link],target)
        return
    for binding in bindings:
        policy = r.find('traffic_policy v1_traffic_shared',name=binding.value['name'])
        proof = [link,binding,*policy]
        pairs = r.find('traffic_classifier_binding v1_traffic_pair',scope(policy[0])) if len(policy)==1 else []
        priorities = [p.value.get('precedence',p.lines[0]) for p in pairs]
        if len(set(priorities))!=len(priorities):
            d.error('Priorités concurrentes de classification',lines(pairs),target)
            continue
        actions = []
        for _,pair in sorted(zip(priorities,pairs),key=lambda item:item[0]):
            classifiers = r.find('v1_traffic_class',name=pair.value['classifier'])
            behaviors = r.find('traffic_behavior',name=pair.value['name'])
            proof.extend([pair,*classifiers,*behaviors])
            if len(classifiers)!=1 or len(behaviors)!=1:
                actions.append('référence absente ou multiple')
                continue
            matches = r.find('v1_traffic_class_acl',scope(classifiers[0]))
            behavior = r.find('v1_traffic_permit v1_traffic_deny',scope(behaviors[0]))
            proof.extend(behavior)
            if not d.unique(behavior,target):
                break
            valid = []
            for match in matches:
                ok,_,facts = r.acl_path(match,'advanced','classifier')
                valid.append(ok)
                proof.extend(facts)
            if len(matches)>1 and classifiers[0].value['operator']=='and':
                d.error('Intersection de plusieurs ACL non démontrée',lines(proof),target)
                break
            actions.append('deny' if valid and all(valid) and behavior and behavior[0].key=='v1_traffic_deny'
                           else 'rejet non établi')
        else:
            # A preceding permit could shadow a later denial. Only count a proven
            # leading deny with every dependency resolved.
            ok = bool(actions) and all(action=='deny' for action in actions)
            d.add(ok,dict(policy=binding.value['name'],actions=actions),proof,target,origin='reference')


def vrfs(d, cid):
    r = d.r
    if cid == 'DP-10':
        for binding in r.find('vpn_binding'):
            link = r.anchors[binding.scope[-1]]
            definitions = r.find('vpn_instance',name=binding.value)
            families = r.find('vpn_family',scope(definitions[0])) if definitions else []
            declared = {f.value['family'] for f in families}
            addresses = r.find('ipv4 ipv4_secondary ipv6',binding.scope)
            required = {'ipv6-family' if a.key=='ipv6' else 'ipv4-family' for a in addresses}
            if r.find('ipv6_enable',binding.scope):
                required.add('ipv6-family')
            d.add(len(definitions)==1 and bool(declared) and required<=declared,
                  dict(vrf=binding.value,required=sorted(required),declared=sorted(declared)),
                  [binding,*definitions,*families,*addresses],link.value['name'],origin='reference')
        return
    for vpn in r.find('vpn_instance'):
        name = vpn.value['name']
        bgp = r.find('bgp_vpn',name=name)
        families = r.find('vpn_family',scope(vpn))
        if bgp and not any(f.value['family']=='ipv4-family' for f in families):
            d.add(False,'Famille IPv4 absente',[vpn,*bgp],name)
        for family in families:
            view = scope(family)
            rd = r.find('vpn_rd',view)
            base = r.find('vpn_target',view) + (bgp if family.value['family']=='ipv4-family' else [])
            if not base and not rd:
                continue
            target = dict(vpn=name,family=family.value['family'])
            if d.unique(rd,target):
                d.add(bool(rd),rd[0].value if rd else None,[vpn,family,*base,*rd],target)


def header(d,cid,link):
    r = d.r
    key = {'DP-20':'v1_route_header','DP-21':'v1_hop_header','DP-22':'v1_dest_header'}[cid]
    local = r.find(key+'_local',scope(link))
    global_rules = r.find(key,())
    codes = [0] if cid=='DP-20' else sorted({f.value['code'] for f in local+global_rules}|{'all'},key=str)
    for code in codes:
        matches = [f for f in local if f.value['code'] in (code,'all')]
        inherited = [f for f in global_rules if f.value['code'] in (code,'all')]
        facts = matches or inherited
        target = dict(interface=link.value['name'],code=code)
        if len({f.value['action'] for f in facts})>1:
            d.error('Actions incompatibles sur le même code',lines(facts),target)
            continue
        action = facts[0].value['action'] if facts else None
        if cid=='DP-20':
            ok = action=='deny'
        elif cid=='DP-22' and code=='all' and action=='deny':
            ok = False
        elif code=='all' and action=='permit' and cid=='DP-22':
            ok = True
        else:
            ok = 'UNKNOWN'
        d.add(ok,action or 'Aucune règle ciblée',[link,*facts],target,
              origin='explicit' if matches else 'inherited' if inherited else 'absence')


def ipv6(d,cid,link):
    r = d.r
    view = scope(link)
    target = link.value['name']
    if cid in ('DP-20','DP-21','DP-22'):
        header(d,cid,link)
    elif cid == 'DP-09':
        ra = r.find('v1_ra_on v1_ra_off',view)
        if not d.unique(ra,target) or not r.find('v1_ra_on',view):
            return
        prefixes = r.find('v1_ra_prefix',view)
        if prefixes and all('no-autoconfig' in f.value.get('flag',f.value.get('flags','')) for f in prefixes):
            return
        hops = r.find('v1_ra_hops')
        if d.unique(hops,target):
            value = hops[0].value['count'] if hops else None
            d.add(bool(value),value,[link,*ra,*prefixes,*hops],target,origin='inherited' if hops else 'absence')
    elif cid in ('DP-12','DP-23'):
        flags = r.find('v1_send_on v1_send_off',view)
        if not d.unique(flags,target):
            return
        enabled = bool(r.find('v1_send_on',view))
        if cid=='DP-12':
            d.add(True if enabled else 'UNKNOWN',dict(strict=enabled),[link,*flags],target)
        elif enabled:
            keys = r.find('v1_send_key',view)
            bounds = {}
            for key in keys:
                if any(field in bounds and bounds[field]!=value for field,value in key.value.items()):
                    d.error('Bornes SEND contradictoires',lines(keys),target)
                    return
                bounds.update(key.value)
            minimum = bounds.get('minimum',0)
            d.add(1024<=minimum<=bounds.get('maximum',minimum),bounds,[link,*flags,*keys],target)
    elif cid=='DP-17':
        if not any(f.value is True for f in r.find('portswitch',view)):
            quota(d,r.find('v1_nd_neighbors',view),[link],target)
    elif cid=='DP-18':
        for kind in ('na','ns','ra','rs'):
            local = r.find('v1_nd_rate',view,kind=kind)
            inherited = r.find('v1_nd_rate_global',(),kind=kind)
            quota(d,local or inherited,[link],dict(interface=target,kind=kind),not local)


def quota(d,facts,base,target,inherited=False):
    if not d.unique(facts,target):
        return
    value = facts[0].value if facts else {}
    invalid = any(value.get(field,1)<=0 for field in ('count','rate'))
    d.add(False if invalid else 'UNKNOWN',value or 'Aucun plafond explicite',base+facts,target,
          origin='absence' if not facts else 'inherited' if inherited else 'explicit')


def forwarding(d,cid):
    r = d.r
    if cid in ('DP-10','DP-11'):
        vrfs(d,cid)
    elif cid=='DP-14':
        for a in r.find('ipv6'):
            address = a.value['address']
            d.add(IPv6Address(address) not in IPv6Network('fec0::/10'),address,[a],
                  r.anchors[a.scope[-1]].value['name'])
    elif cid=='DP-15':
        state = r.states['reassembly']
        d.add(state.value==30,state.value,states=[state])
    elif cid=='DP-16':
        limits = {}
        proof = []
        for side in ('min','max'):
            entries = r.find('v1_tcp_'+side)
            if not d.unique(entries,side):
                return
            if entries:
                limits[side] = entries[0].value['count']
                proof.extend(entries)
        if limits:
            d.add(0<limits.get('min',0)<=limits.get('max',0),limits,proof)
    elif cid=='DP-08':
        for vsi in r.find('v1_vsi_static'):
            quota(d,r.find('v1_vsi_limit',scope(vsi)),[vsi],vsi.value['name'])
    elif cid=='DP-19':
        if r.find('v1_dad_off'):
            d.add('NOT_APPLICABLE','Reprise désactivée',r.find('v1_dad_off'))
        elif r.ipv6_links or r.find('v1_dad_rate'):
            rate = r.states['dad_rate']
            d.add('UNKNOWN' if rate.value else False,dict(ns_per_second=rate.value),
                  r.ipv6_links,'reprise DAD',states=[rate,r.states['dad_recovery']])
    elif cid in ('DP-01','DP-03','DP-04','DP-06'):
        for link in r.find('interface'):
            view, name = scope(link), link.value['name']
            state = r.find('shutdown_undo',view)
            physical = name.lower().startswith(('ethernet','gigabitethernet','xgigabitethernet',
                                                '10ge','25ge','40ge','50ge','100ge','400ge')) and '.' not in name
            if cid=='DP-01' and physical:
                closed = bool(state and state[0].value is False)
                d.add(True if closed else 'UNKNOWN','shutdown' if closed else 'ouverture possible',[link,*state],name)
            elif cid=='DP-03':
                bindings = r.find('v1_traffic_in',view)
                if bindings or (physical and not (state and state[0].value is False)):
                    traffic(d,link,bindings)
            elif cid=='DP-04':
                local = r.find('v1_arp_cap_local',view)
                if local or r.find('ipv4',view):
                    system = r.find('v1_arp_cap')
                    if d.unique(local,name) and d.unique(system,'global'):
                        rates = local + system
                        value = min((f.value['count'] for f in rates),default=None)
                        d.add(False if value == 0 else 'UNKNOWN',dict(maximum=value),
                              [link,*rates],name,origin='derived' if rates else 'absence')
            elif cid=='DP-06':
                guards = r.find('v1_stp_guard',view)
                switch = any(f.value is True for f in r.find('portswitch',view))
                if r.find('v1_stp_global_off') or r.find('v1_stp_off',view):
                    continue
                if guards or switch and r.find('v1_stp_global_on'):
                    d.add(False if len({f.value['guard'] for f in guards})>1 else 'UNKNOWN',
                          [f.value['guard'] for f in guards],[link,*guards],name)
        if cid=='DP-04' and not d.rows and r.find('v1_arp_cap'):
            quota(d,r.find('v1_arp_cap'),[],'global')
    elif cid in ('DP-09','DP-12','DP-17','DP-18','DP-20','DP-21','DP-22','DP-23'):
        for link in r.ipv6_links:
            ipv6(d,cid,link)
        if cid=='DP-18' and r.find('v1_nd_miss'):
            quota(d,r.find('v1_nd_miss'),[],'ND Miss')
    else:
        raise ValueError('UNREGISTERED_FORWARDING_REQUIREMENT')
