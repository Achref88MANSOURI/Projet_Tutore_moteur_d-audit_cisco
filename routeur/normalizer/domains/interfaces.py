"""Router L3 interfaces, addressing, bindings and routed encapsulation."""
from .routing import authentication
from ipaddress import IPv4Address, ip_interface
from normalizer.common.collections import collection, owned_entries, publish_entries
from schemas import router_contract_v1 as s
from normalizer.common.validation import boolean
from normalizer.common.addresses import prefix_length, area_id


def handle(state,r):
    if r['rule'].startswith('auth_if_'):
        state.defer(r)
        return
    if r['rule']=='if_service_instance' or any(state.records.get(n,{}).get('rule')=='if_service_instance' for n in r['context_lines']):
        return
    if r['rule'] in ('catalogue_dhcp4','catalogue_sap') or r['rule']=='if_pim' and r['values'].get('mode')=='bsr-border':
        return assignment_method(state,r)
    if len(r['context_lines']) != 1:
        return
    entry = state.entity(r['source_line'])
    if not entry:
        return
    item, path = entry
    rule, v, line = (r['rule'], r['values'], r['source_line'])
    if rule.startswith('xe17_dhcp_relay') and state.os_family == 'iosxe':
        from .xe17_services import handle_relay
        return handle_relay(state, r, item, path)
    if rule in ('if_switchport', 'if_routed'):
        if v['mode'] not in ('access', 'trunk', 'dynamic auto', 'dynamic desirable', 'routed'):
            return
        state.assign(item, 'switchport_mode', v['mode'], path, line)
        return
    if rule in ('if_access_vlan', 'if_native_vlan'):
        field = 'switchport_access_vlan' if rule == 'if_access_vlan' else 'switchport_trunk_native_vlan'
        state.assign(item, field, v['vlan'], path, line)
        return
    if rule in ('if_pim_option', 'if_pim_option_remove'):
        options = {'dr-priority': ('pim_dr_priority', 0, 4294967295),
                   'query-interval': ('pim_query_interval_seconds', 1, 65535),
                   'join-prune-interval': ('pim_join_prune_interval_seconds', 1, 65535)}
        option = options.get(v['option'])
        if not option:
            return
        field, low, high = option
        if rule == 'if_pim_option_remove':
            setattr(item, field, None)
            state.unbind(path + '/' + field)
            state.consumed[line].update(v)
            return
        if not v['value'].isascii() or not v['value'].isdigit() or not low <= int(v['value']) <= high:
            setattr(item, field, None)
            state.unbind(path + '/' + field)
            state.uncertain.add(line)
            return
        value = int(v['value'])
        state.validation[line]['fields']['value'] = 'validated'
        state.assign(item, field, value, path, line, list(v))
        return
    if rule == 'if_ip_mtu':
        state.assign(item.ipv4, 'mtu', v['mtu'], path + '/ipv4', line)
        return
    if rule == 'if_ip_mtu_reset':
        item.ipv4.mtu = None
        state.unbind(path + '/ipv4/mtu')
        state.consumed[line].update(v)
        return
    fields = {'if_description': ('description', 'value'), 'if_mtu': ('mtu', 'mtu'), 'if_vrf': ('vrf', 'vrf'), 'if_legacy_vrf': ('vrf', 'vrf')}
    if rule in fields:
        field, key = fields[rule]
        if field == 'vrf' and item.vrf != v[key]:
            # Documented IOS binding effect: previously configured addresses
            # must be reconfigured after moving the interface into a VRF.
            for family in ('ipv4', 'ipv6') if rule == 'if_vrf' else ('ipv4',):
                addresses = getattr(item, family)
                if addresses is not None and addresses.addresses:
                    state.unbind(path + '/' + family + '/addresses')
                    state.assign(addresses, 'addresses', [], path + '/' + family, line, explicit_empty=True)
        state.assign(item, field, v[key], path, line)
    elif rule in ('if_shutdown', 'if_no_shutdown'):
        state.assign(item, 'admin_enabled', boolean(v['enabled']), path, line)
    elif rule in ('if_ipv4', 'if_ipv4_secondary'):
        state.unbind(path + '/ipv4/addresses',descendants=False)
        length = prefix_length(v['mask'])
        address = str(IPv4Address(v['address']))
        cidr = f'{address}/{length}'
        official = state.official_interfaces.get(item.name, {})
        match = next((s for s in official.get('ipv4_addresses', []) if s.get('ip') == cidr), None)
        if match:
            parsed = ip_interface(match['ip'])
            address, length = (str(parsed.ip), parsed.network.prefixlen)
        address_path=path+'/ipv4/addresses'
        entries=owned_entries(state,item.ipv4,'addresses',address_path)
        if rule=='if_ipv4':
            entries=[entry for entry in entries if entry[0].secondary is True]
        else:
            entries=[entry for entry in entries if not (str(entry[0].address)==address and entry[0].prefix_length==length and entry[0].secondary is True)]
        state.absences.confirmed_empty.discard('/'+address_path)
        publish_entries(state,item.ipv4,'addresses',address_path,entries)
        collection(item.ipv4, 'addresses').append(s.IPv4InterfaceAddress(address=address, prefix_length=length, secondary=rule == 'if_ipv4_secondary'))
        state.bind(path + f'/ipv4/addresses/{len((item.ipv4.addresses or [])) - 1}', line)
    elif rule == 'if_ipv6':
        collection(item.ipv6, 'addresses').append(s.IPv6InterfaceAddress(address=v['address'], prefix_length=v['prefix_length']))
        state.bind(path + f'/ipv6/addresses/{len((item.ipv6.addresses or [])) - 1}', line)
    elif rule in ('if_acl4', 'if_acl6') and v['direction'] in ('in', 'out'):
        field = 'acl_ingress' if v['direction'] == 'in' else 'acl_egress'
        collection(item, field).append(v['acl'])
        state.bind(path + f'/{field}/{len(getattr(item, field)) - 1}', line)
        collection(state.c.security, 'acl_attachments').append(s.ACLAttachment(acl_name=v['acl'], interface_name=item.name, direction='ingress' if v['direction'] == 'in' else 'egress'))
        state.bind(f'security/acl_attachments/{len((state.c.security.acl_attachments or [])) - 1}', line)
    elif rule == 'if_lag':
        name = 'Port-channel' + str(v['lag_id'])
        lag = next((x for x in (state.c.interface_aggregations or []) if x.name == name), None)
        if lag is None:
            lag = s.LAG(name=name, lacp_mode=v['mode'])
            collection(state.c, 'interface_aggregations').append(lag)
        if lag.lacp_mode != v['mode']:
            return
        collection(lag, 'members').append(item.name)
        state.assign(item, 'lag', name, path, line)
        state.bind(f'interface_aggregations/{(state.c.interface_aggregations or []).index(lag)}', line)
    elif rule == 'if_ospf2':
        # A newer interface-level OSPF selection replaces the prior OSPFv2
        # selection. Other interfaces keep their original contribution owners.
        ospf_path = path + '/ospf_bindings'
        previous = owned_entries(state, item, 'ospf_bindings', ospf_path)
        if any(binding.version == 2 for binding, _ in previous):
            publish_entries(state, item, 'ospf_bindings', ospf_path,
                            [(binding, owners) for binding, owners in previous if binding.version != 2])
            remove_ospf_area_membership(state, item.name, item.vrf)
        # IOS interface participation is independent configuration. A later
        # explicit process removal invalidates its target, not the local fact.
        removed_later = any(n > line and event[0] == 'removed' and event[2] == ('ospf', str(v['process']), item.vrf)
                            for n, event in state.lifecycle_events.items())
        if removed_later and not any(rec['rule'] in ('ospf_header', 'ospf_header_vrf') and
            str(rec['values']['process']) == str(v['process']) and rec['values'].get('vrf') == item.vrf
            for rec in state.records.values()):
            collection(item, 'ospf_bindings').append(s.OSPFBinding(version=2, process=v['process'], area=area_id(v['area'])))
            state.bind(path + '/ospf_bindings', line)
            return
        process = next((p for p in (state.c.routing.ospf or []) if p.identifier == v['process'] and p.version == 2 and p.network_instance == item.vrf), None)
        if process is None:
            process = s.OSPFProcess(identifier=v['process'], network_instance=item.vrf, version=2)
            collection(state.c.routing, 'ospf').append(process)
            state.bind(f'routing/ospf/{len((state.c.routing.ospf or [])) - 1}/identifier', line)
            state.bind(f'routing/ospf/{len((state.c.routing.ospf or [])) - 1}/version', line)
        if process.network_instance is not None:
            state.bind(f'routing/ospf/{(state.c.routing.ospf or []).index(process)}/network_instance', line)
        area = area_id(v['area'])
        group = next((s for s in (process.areas or []) if s.area_id == area), None)
        if group is None:
            group = s.OSPFArea(area_id=area)
            collection(process, 'areas').append(group)
        collection(group, 'interfaces').append(item.name)
        collection(item, 'ospf_bindings').append(s.OSPFBinding(version=2, process=v['process'], area=area))
        state.bind(path + '/ospf_bindings', line)
        state.bind(f'routing/ospf/{(state.c.routing.ospf or []).index(process)}/areas/{(process.areas or []).index(group)}', line)
    elif rule == 'if_ospf2_remove':
        # `no ip ospf <pid> area <area>` detaches an interface; the area object
        # is retained (an empty area carries no asserted state) and the network
        # statement, if any, applies again once the explicit binding is gone.
        target = lambda b: b.version == 2 and b.process == v['process'] and b.area == area_id(v['area'])
        entries = owned_entries(state, item, 'ospf_bindings', path + '/ospf_bindings')
        if any(target(b) for b, _ in entries):
            remove_ospf_area_membership(state, item.name, item.vrf, v['process'], area_id(v['area']))
        publish_entries(state, item, 'ospf_bindings', path + '/ospf_bindings', [(b, owners) for b, owners in entries if not target(b)])
        state.consumed[line].update(v)
    elif rule in ('if_no_ipv4_specific','if_no_ipv4_secondary_specific'):
        target=(str(IPv4Address(v['address'])),prefix_length(v['mask']),rule=='if_no_ipv4_secondary_specific')
        address_path=path+'/ipv4/addresses'
        entries=owned_entries(state,item.ipv4,'addresses',address_path)
        kept=[entry for entry in entries if (str(entry[0].address),entry[0].prefix_length,entry[0].secondary)!=target]
        if len(kept)!=len(entries):
            publish_entries(state,item.ipv4,'addresses',address_path,kept)
            if not kept:state.assign(item.ipv4,'addresses',[],path+'/ipv4',line,explicit_empty=True)
    elif rule == 'if_no_ipv4':
        prefix = '/' + path + '/ipv4/addresses'
        previous_owners = {b.record for b in state.bindings if b.path.startswith(prefix + '/')}
        state.unbind(prefix)
        state.assign(item.ipv4, 'addresses', [], path + '/ipv4', line, explicit_empty=True)
        for previous in previous_owners:
            # Ancestor eligibility is bookkeeping, not a surviving address fact.
            if not any(b.record == previous and b.path.startswith(prefix + '/') for b in state.bindings):
                state.consumed[previous].clear()
    else:
        pass
    obj = item
    direct = {'if_duplex': ('ethernet.duplex', 'duplex'), 'if_negotiation': ('ethernet.negotiation', 'negotiation'), 'if_media': ('ethernet.media', 'media'), 'if_proxyarp': ('proxy_arp', 'enabled'), 'if_proxyarp_on': ('proxy_arp', 'enabled'), 'if_redirects_on': ('redirects', 'enabled'), 'if_redirects': ('redirects', 'enabled'), 'if_keepalive_on': ('keepalive_enabled', 'enabled'), 'if_keepalive_period': ('keepalive_enabled', 'enabled'), 'if_keepalive_off': ('keepalive_enabled', 'enabled'), 'if_ipv6_enable_off': ('ipv6.enabled', 'enabled'), 'if_ipv6_enable': ('ipv6.enabled', 'enabled'), 'if_unnumbered': ('ipv4.unnumbered_interface', 'interface'), 'if_mss': ('tcp_mss', 'mss'), 'if_mpls': ('mpls_enabled', 'enabled'), 'if_pim': ('pim_mode', 'mode'), 'if_isis': ('isis_process', 'process'), 'if_isis_network': ('isis_network_type', 'network_type'), 'if_ospf_network': ('ospf_network_type', 'network_type'), 'if_cdp_on': ('cdp_enabled', 'enabled'), 'if_mpls_off': ('mpls_enabled', 'enabled'), 'if_cdp_off': ('cdp_enabled', 'enabled'), 'if_urpf_rx': ('urpf.mode', 'mode'), 'if_urpf_any': ('urpf.mode', 'mode'), 'if_urpf_legacy': ('urpf.mode', 'mode'), 'if_ipv6_urpf_rx': ('ipv6_urpf.mode', 'mode'), 'if_ipv6_urpf_any': ('ipv6_urpf.mode', 'mode')}
    if rule == 'if_proxyarp_reset':
        item.proxy_arp = None
        state.unbind(path + '/proxy_arp')
        state.consumed[line].update(v)
        return
    if rule in direct:
        target, key = direct[rule]
        fields = target.split('.')
        owner = getattr(obj, fields[0]) if len(fields) > 1 else obj
        state.assign(owner, fields[-1], v[key], path + ('/' + fields[0] if len(fields) > 1 else ''), line, [key])
    elif rule == 'if_speed':
        fields = obj.ethernet.model_dump()
        fields.update(speed_mode='auto' if v['speed'] == 'auto' else 'fixed', speed_bps=None if v['speed'] == 'auto' else int(v['speed']) * 1000000)
        obj.ethernet = s.Ethernet(**fields)
        state.bind(path + '/ethernet', line, ['speed'])
    elif rule in ('if_dot1q', 'if_dot1q_lower', 'if_qinq'):
        obj.encapsulation = s.Encapsulation(kind='qinq' if 'inner_vlan' in v else 'dot1q', outer_vlan=v['vlan'], inner_vlan=v.get('inner_vlan'))
        state.bind(path + '/encapsulation', line, list(v))
    elif rule == 'if_ppp':
        obj.encapsulation = s.Encapsulation(kind='ppp')
        state.bind(path + '/encapsulation', line, ['kind'])
    elif rule == 'if_flow':
        if v['direction'] not in ('ingress', 'egress'):
            raise ValueError('Flow direction')
        collection(obj, 'flow_directions').append(v['direction'])
        state.bind(path + '/flow_directions', line, ['direction'])
    elif rule == 'if_ospf3':
        collection(obj, 'ospf_bindings').append(s.OSPFBinding(version=3, process=v['process'], area=area_id(v['area'])))
        state.bind(path + '/ospf_bindings', line, list(v))
    elif rule in ('if_mop_on','if_mop_off'):
        field = {'enabled': 'mop_enabled', 'sysid': 'mop_sysid'}.get(v['feature'])
        if field is None:
            raise ValueError('MOP option')
        state.assign(obj, field, v['enabled'], path, line, list(v))
    elif rule in ('if_urpf_allow_default', 'if_urpf_allow_self_ping', 'if_urpf_acl', 'if_urpf_l2_src', 'if_urpf_allow_default_acl'):
        # uRPF parameters are captured as part of the main uRPF rule
        pass
    elif rule in ('if_urpf_rx', 'if_urpf_rx_params', 'if_urpf_any', 'if_urpf_any_params', 'if_urpf_legacy'):
        # Parse rest field for parameters
        rest = v.get('rest', '')
        obj.urpf.mode = 'legacy' if rule == 'if_urpf_legacy' else ('rx' if 'rx' in rule else 'any')
        if rest:
            parts = rest.split()
            i = 0
            while i < len(parts):
                if parts[i] == 'allow-default':
                    obj.urpf.allow_default = True
                    state.bind(path + '/urpf/allow_default', line, list(v))
                    i += 1
                elif parts[i] == 'allow-self-ping':
                    obj.urpf.allow_self_ping = True
                    state.bind(path + '/urpf/allow_self_ping', line, list(v))
                    i += 1
                elif parts[i] == 'l2-src':
                    obj.urpf.l2_src = True
                    state.bind(path + '/urpf/l2_src', line, list(v))
                    i += 1
                else:
                    # ACL name
                    obj.urpf.acl = parts[i]
                    state.bind(path + '/urpf/acl', line, list(v))
                    i += 1
        state.bind(path + '/urpf/mode', line, list(v))
    elif rule in ('if_urpf_off', 'if_urpf_reset'):
        obj.urpf.mode = None
        state.unbind(path + '/urpf/mode')
    elif rule == 'if_urpf_legacy_off':
        obj.urpf.mode = None
        state.unbind(path + '/urpf/mode')
    elif rule in ('if_ipv6_urpf_rx', 'if_ipv6_urpf_any', 'if_ipv6_urpf_off', 'if_ipv6_urpf_rx_params', 'if_ipv6_urpf_any_params'):
        rest = v.get('rest', '')
        if rule == 'if_ipv6_urpf_off':
            obj.ipv6_urpf.mode = None
            state.unbind(path + '/ipv6_urpf/mode')
        else:
            obj.ipv6_urpf.mode = 'rx' if rule in ('if_ipv6_urpf_rx','if_ipv6_urpf_rx_params') else 'any'
            if rest:
                parts = rest.split()
                i = 0
                while i < len(parts):
                    if parts[i] == 'allow-default':
                        obj.ipv6_urpf.allow_default = True
                        i += 1
                    elif parts[i] == 'allow-self-ping':
                        obj.ipv6_urpf.allow_self_ping = True
                        i += 1
                    else:
                        obj.ipv6_urpf.acl = parts[i]
                        i += 1
            state.bind(path + '/ipv6_urpf/mode', line, list(v))

def assignment_method(state,r):
    rule, v, line = (r['rule'], r['values'], r['source_line'])
    root = state.root(r)
    contexts = [state.nodes[n].text for n in r['context_lines']]
    def put(obj, field, value, path):
        state.assign(obj, field, value, path, line, list(v))
        for key in v:
            state.validation[line]['fields'][key] = 'validated'
    if rule in ('catalogue_dhcp4', 'catalogue_sap') or (rule == 'if_pim' and v.get('mode') == 'bsr-border'):
        if not root or root['rule'] != 'if_header' or len(contexts) != 1:
            return True
        obj = next((i for i in (state.c.interfaces or []) if i.name == root['values']['name']))
        path = f'interfaces/{(state.c.interfaces or []).index(obj)}'
        if rule == 'catalogue_dhcp4':
            if (obj.ipv4.addresses or []) or obj.ipv4.unnumbered_interface:
                raise ValueError('Conflicting address methods')
            if v['method'] != 'dhcp':
                raise ValueError('Unsupported assignment method')
            put(obj.ipv4, 'assignment_method', 'dhcp', path + '/ipv4')
        elif rule == 'catalogue_sap':
            put(obj, 'sap_listen_enabled', v['enabled'], path)
        else:
            put(obj, 'pim_bsr_border', True, path)
        return True


def remove_ospf_area_membership(state, name, vrf, process_id=None, area=None):
    for p, process in enumerate(state.c.routing.ospf or []):
        if process.version != 2 or process.network_instance != vrf or process_id is not None and process.identifier != process_id:
            continue
        for n, group in enumerate(process.areas or []):
            if area is not None and group.area_id != area:
                continue
            target = f'routing/ospf/{p}/areas/{n}/interfaces'
            entries = owned_entries(state, group, 'interfaces', target)
            if any(member == name for member, _ in entries):
                publish_entries(state, group, 'interfaces', target, [(member, owners) for member, owners in entries if member != name])



def declare(state,r):
    rule,v,line=r['rule'],r['values'],r['source_line']
    if rule == 'if_header':
        name = v['name']
        lower = name.lower()
        kind = 'subinterface' if '.' in name else 'loopback' if lower.startswith('loopback') else 'other' if lower.startswith(('vlan', 'bvi')) else 'lag' if lower.startswith('port-channel') else 'tunnel' if lower.startswith('tunnel') else 'physical'
        item = next((current for current in state.c.interfaces or [] if current.name==name),None)
        if item is None:
            item = s.Interface(name=name, kind=kind)
            collection(state.c, 'interfaces').append(item)
        if kind == 'subinterface':
            item.parent_interface, suffix = name.rsplit('.', 1)
            item.subinterface_index = int(suffix)
        path = f'interfaces/{state.c.interfaces.index(item)}'
        state.entities[line] = path
        state.bind(path + '/name', line)
        state.bind(path + '/kind', line)
        if item.parent_interface:
            state.bind(path + '/parent_interface', line)
            state.bind(path + '/subinterface_index', line)
        return True
    return False


def resolve(state, record):
    authentication.interface(state, record)
