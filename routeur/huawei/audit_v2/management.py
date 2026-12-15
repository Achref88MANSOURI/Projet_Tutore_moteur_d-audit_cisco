"""Management plane requirements of the self-contained profile."""
from .resolution import lines


SERVICES = {'MP-01':'weak_disabled','MP-02':'telnet4','MP-03':'telnet6','MP-08':'ftp4','MP-09':'ftp6'}
CRYPTO = {'MP-21':'ssh_cipher','MP-22':'ssh_hmac','MP-23':'ssh_kex','MP-24':'ssh_publickey'}


def terminals(d, cid):
    r = d.r
    kinds = ['console','vty'] if cid == 'MP-07' else ['console' if cid == 'MP-04' else 'vty']
    for kind in kinds:
        if kind == 'vty' and r.states['vty_max'].origin == 'conflict':
            d.error('Capacité VTY contradictoire', lines(r.states['vty_max'].facts))
            continue
        for n, view, base, active in r.terminals(kind):
            target = f'{kind} {n}'
            if sum(f.key == kind for f in base) > 1:
                d.error('Plages de lignes superposées', lines(base), target)
                continue
            if not active.value:
                d.add('NOT_APPLICABLE', 'Accès désactivé', base, target, states=[active])
                continue
            if cid == 'MP-26':
                d.acl(r.find('vty_acl v1_acl_vty_name', view), base, target, consumer='access')
                continue
            if cid == 'MP-07':
                v = r.resolve(target+'.timeout', r.find(kind+'_timeout', view),
                              lambda f:f.value['timeout_seconds'], kind)
                ok = 0 < (v.value or 0) <= r.defaults[kind]
            elif cid == 'MP-05':
                v = r.resolve(target+'.protocol', r.find('protocol',view), lambda f:f.value, 'vty_protocol')
                ok = v.value == 'ssh'
            else:
                v = r.resolve(target+'.auth', r.find('authentication v1_console_auth',view),
                              lambda f:f.value if isinstance(f.value,str) else f.value['mode'])
                ok = v.value == 'aaa'
            d.add(ok, v.value, base, target, states=[v,active])


def snmp(d, cid):
    r = d.r
    agent, version = r.states['snmp'], r.states['snmp_version']
    if not agent.value or version.value not in ('v3','all'):
        d.add('NOT_APPLICABLE','Agent ou SNMPv3 inactif',states=[agent,version])
        return
    if cid == 'MP-14':
        for group in r.find('snmp_v3_group'):
            d.add(group.value['security']=='privacy',group.value['security'],[group],group.value['name'])
        return
    if cid in ('MP-32','MP-33'):
        if not r.usm:
            return
        block = r.states['usm_block']
        if cid == 'MP-32':
            count, window = r.states['usm_count'], r.states['usm_window']
            ok = block.value and 0 < (count.value or 0) <= 5 and (window.value or 0) >= 5
            d.add(bool(ok),dict(enabled=block.value,attempts=count.value,minutes=window.value),
                  r.usm,states=[block,count,window])
        else:
            duration = r.states['usm_duration']
            d.add(bool(block.value and (duration.value or 0) >= 5),
                  dict(enabled=block.value,minutes=duration.value),r.usm,states=[block,duration])
        return
    if cid == 'MP-34':
        v = r.resolve('minimum', r.find('v1_usm_password_min'),lambda f:f.value['count'])
        d.add((v.value or 0) >= 8,v.value,states=[v,agent])
        return
    names = sorted({u.value['name'] for u in r.usm + r.find('v1_snmp_local v1_snmp_local_service')})
    for name in names:
        usm = [u for u in r.usm if u.value['name']==name]
        users = usm or r.find('v1_snmp_local v1_snmp_local_service',name=name)
        field, key, allowed = (('auth','snmp_v3_auth_cipher',{'sha2-256','sha2-384','sha2-512'})
                               if cid=='MP-12' else ('privacy','snmp_v3_privacy_cipher',{'aes128','aes192','aes256'}))
        values = {u.value.get(field,u.value.get('algorithm')) for u in users
                  if u.key == key or field in u.value}
        if len(values)>1:
            d.error('Algorithmes concurrents',lines(users),name)
            continue
        value = next(iter(values),None)
        aaa = [] if usm else r.find('v1_snmp_local_service user_service v1_services user_level', name=name)
        d.add(value in allowed and bool(usm or aaa),
              dict(algorithm=value,source='USM' if usm else 'AAA',identity_resolved=bool(usm or aaa)),
              users+aaa,name)


def time_and_logs(d, cid):
    r = d.r
    if cid == 'MP-17':
        for key in r.find('ntp_key v1_ntp_key_extra'):
            algo = key.value['algorithm']
            d.add(algo in ('aes-128-cmac','aes-256-cmac','hmac-sha256'),algo,[key],key.value['id'])
        return
    if cid == 'MP-31':
        from .ntp import access
        access(d)
        return
    destinations = r.collectors if cid in ('MP-19','MP-20') else r.associations
    if cid in ('MP-19','MP-30') and not destinations:
        d.add(False,'Aucune destination distante')
    for dest in destinations:
        args = dest.value
        target = dict(destination=args.get('address',args.get('domain')),vpn=args.get('vpn_instance'),
                      association=dest.key)
        if cid in ('MP-19','MP-30'):
            ok,observed,proof = r.destination(dest)
            if cid == 'MP-19':
                flags = r.find('info_center v1_info_off')
                if not d.unique(flags,target):
                    continue
                proof.extend(flags)
                ok = ok and not r.find('v1_info_off')
            d.add(bool(ok),observed,proof,target,origin='derived')
        elif cid == 'MP-18':
            authentication = r.find('ntp_auth v1_ntp_auth_off')
            if not d.unique(authentication,target):
                continue
            key = args.get('id')
            definitions = r.find('ntp_key v1_ntp_key_extra',id=key)
            trust = r.find('ntp_trusted ntp_trust',id=key)
            observed = dict(enabled=bool(r.find('ntp_auth')),key=key,defined=len(definitions)==1,trusted=bool(trust))
            d.add(all(observed.values()),observed,[dest,*authentication,*definitions,*trust],target,origin='reference')
        else:
            policy = args.get('ssl_policy',args.get('name'))
            transport = {'v1_loghost_tls':'tcp','v1_loghost_udp':'udp'}.get(dest.key,args.get('transport'))
            definitions = r.find('v1_ssl_policy',name=policy) if policy else []
            verification = args.get('verify-dns-name')
            consistent = not verification or not args.get('domain') or verification.lower().rstrip('.') == args['domain']
            observed = dict(transport=transport or 'implicite',ssl_policy=policy,resolved=len(definitions)==1,
                            verify_dns=verification,security=args.get('security',False))
            d.add(transport == 'tcp' and len(definitions)==1 and consistent,observed,[dest,*definitions],target,
                  origin='reference',reason='TLS exige une liaison TCP et SSL explicite. Identité et livraison opérationnelles hors portée.')


def ssh_users(d):
    r = d.r
    service = r.states['ssh']
    if not service.value:
        d.add('NOT_APPLICABLE','Aucun chemin SSH actif',states=[service])
        return
    for name in sorted({u.value['name'] for u in r.find('ssh_user ssh_user_auth ssh_user_service')}):
        facts = r.find('ssh_user_auth',name=name)
        if d.unique(facts,name):
            mode = facts[0].value['mode'] if facts else None
            ok = 'UNKNOWN' if mode=='password' else mode in ('rsa','ecc','password-rsa','password-ecc')
            d.add(ok,mode,r.find('ssh_user ssh_user_auth ssh_user_service',name=name),name,states=[service])


def management(d, cid):
    r = d.r
    if cid in SERVICES:
        state = r.states[SERVICES[cid]]
        d.add(state.value == (cid == 'MP-01'),state.value,states=[state])
    elif cid in ('MP-04','MP-05','MP-06','MP-07','MP-26'):
        terminals(d,cid)
    elif cid == 'MP-10':
        accounts = r.find('user_service v1_services user_level')
        for name in sorted({u.value['name'] for u in accounts}):
            facts = [f for f in accounts if f.value['name']==name]
            services = {s for f in facts for s in f.value.get('service','').split()}
            if services.intersection({'telnet','ftp','ssh','terminal','http'}) or any(f.value.get('level',0)>=3 for f in facts):
                d.add(bool(services) and services <= {'ssh','terminal'},sorted(services),facts,name)
    elif cid in ('MP-12','MP-13','MP-14','MP-32','MP-33','MP-34'):
        snmp(d,cid)
    elif cid in ('MP-17','MP-18','MP-19','MP-20','MP-30','MP-31'):
        time_and_logs(d,cid)
    elif cid in ('MP-27','MP-28','MP-29'):
        service = {'MP-27':'ssh','MP-28':'snmp','MP-29':'ntp'}[cid]
        state = r.states['ntp_server' if service=='ntp' else service]
        if not state.value:
            d.add('NOT_APPLICABLE','Service inactif',states=[state])
            return
        if service=='ssh':
            for family in r.ssh_families():
                valid, observed, facts = r.listener(service, family)
                d.add(valid, observed, facts, family, states=[state], origin='reference')
            return
        valid, observed, facts = r.listener(service)
        states = [state]
        if service == 'ntp':
            states.append(r.states['ntp_listener'])
        d.add(valid,observed,facts,states=states,origin='reference' if facts else states[-1].origin)
    elif cid == 'MP-38':
        service = r.states['netconf_active']
        if not service.value:
            d.add('NOT_APPLICABLE','Aucun chemin NETCONF actif',states=[service])
            return
        for path in r.netconf:
            args = path.value if isinstance(path.value,dict) else {}
            family = args.get('family', 'ipv4')
            valid, observed, facts = r.listener('ssh', family)
            bindings = r.find('v1_ssh6_acl' if family=='ipv6' else 'ssh_acl v1_acl_ssh_name')
            if not d.unique(bindings, family):
                continue
            acl, detail, proofs = r.acl_path(next(iter(bindings),None),family,consumer='access')
            d.add(valid and acl,dict(transport='ssh',listener=observed,acl=detail),
                  [path,*facts,*proofs],dict(port=args.get('port',830 if path.key=='v1_netconf_port' else 22),
                                           family=family),states=[service])
    elif cid == 'MP-35':
        ssh_users(d)
    elif cid in CRYPTO or cid == 'MP-25':
        state = r.states['ssh']
        if state.origin == 'conflict':
            d.error('États de service SSH incompatibles', lines(state.facts))
            return
        if not state.value:
            d.add('NOT_APPLICABLE','Aucun service SSH activé',states=[state])
        elif cid == 'MP-25':
            families = r.ssh_families()
            if not families:
                d.error('Famille du chemin SSH actif non résolue',lines(state.facts))
                return
            for family in families:
                bindings = r.find('v1_ssh6_acl' if family=='ipv6' else 'ssh_acl v1_acl_ssh_name')
                d.acl(bindings,state.facts,family,family,'access')
        else:
            resolved = r.states[CRYPTO[cid]]
            if resolved.origin=='conflict':
                d.error('Listes cryptographiques SSH concurrentes',lines(resolved.facts),CRYPTO[cid])
                return
            algos = resolved.value
            d.add(bool(algos) and set(algos)<=set(d.current['expected']),algos,states=[resolved,state])
    else:
        raise ValueError('UNREGISTERED_MANAGEMENT_REQUIREMENT')
