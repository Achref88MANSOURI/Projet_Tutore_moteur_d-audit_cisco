"""Select the catalogue's normalized observations per evaluation unit."""
from ipaddress import IPv6Address

from ..normalize import interface_identity
from ..v1_facts import Unresolved
from .policy import ipv4, rd

ROOT = {
    'MP-21': ('ssh_cipher', 'algorithms'), 'MP-22': ('ssh_hmac', 'algorithms'),
    'MP-23': ('ssh_kex', 'algorithms'), 'MP-24': ('ssh_publickey', 'algorithms'),
    'MP-34': ('v1_usm_password_min', 'count'), 'DP-04': ('v1_arp_cap', 'count'),
    'DP-15': ('v1_ipv4_reassembly', 'count'),
}
EXPLICIT = {
    'MP-01': ('v1_weak_disable', 'v1_weak_enable'),
    'MP-03': ('v1_telnet6_enable', 'telnet_v6_disable'),
    'MP-08': ('ftp_enable', 'v1_ftp_disable'),
    'MP-09': ('v1_ftp6_enable', 'v1_ftp6_disable'),
    'DP-12': ('v1_send_on', 'v1_send_off'),
}
LISTENERS = {
    'MP-27': ('ssh_source_interface', 'ssh_source_all'),
    'MP-28': ('snmp_source_interface', 'v1_snmp_listen_all'),
    'MP-29': ('ntp_source_interface', 'v1_ntp_listen_all'),
}
ACL_CONTROL = {
    'MP-25': ('ssh_acl', 'basic'), 'MP-26': ('vty_acl', 'basic'),
    'MP-31': ('v1_ntp_peer_acl', 'basic'),
    'CP-04': ('v1_mbgp_import', 'basic'), 'CP-05': ('v1_mbgp_export', 'basic'),
    'CP-09': ('v1_pim_neighbor', 'basic'), 'CP-11': ('v1_pim_join', 'advanced'),
    'CP-12': ('v1_pim_register', 'advanced'),
    'CP-14': ('v1_msdp_import', 'advanced'), 'CP-15': ('v1_msdp_export', 'advanced'),
    'CP-17': ('v1_igmp_policy', 'basic'), 'CP-20': ('v1_mld_policy', 'ipv6'),
    'CP-23': ('v1_ospf_export', 'basic'), 'CP-24': ('v1_bgp_export', 'basic'),
    'CP-25': ('v1_cpu_white', 'basic'), 'CP-26': ('v1_cpu_black', 'basic'),
    'CP-27': ('v1_cpu_flow', 'basic'),
}
HEADER = {'DP-20': 'v1_route_header', 'DP-21': 'v1_hop_header', 'DP-22': 'v1_dest_header'}

# Each independent CORE-A inventory lists the declaration types that establish
# an object, including objects whose observed field is absent.
INVENTORY = {
    'MP-05': 'vty',
    'MP-12': 'snmp_v3_user snmp_v3_user_group snmp_v3_user_acl snmp_v3_auth_cipher snmp_v3_privacy_cipher v1_usm_inline',
    'MP-13': 'snmp_v3_user snmp_v3_user_group snmp_v3_user_acl snmp_v3_auth_cipher snmp_v3_privacy_cipher v1_usm_inline',
    'MP-14': 'snmp_v3_group',
    'MP-17': 'ntp_key v1_ntp_key_extra',
    'MP-20': 'syslog_host v1_loghost_tls v1_loghost_udp v1_loghost_options',
    'CP-06': 'v1_dcn v1_dcn_off v1_dcn_auth',
    'DP-14': 'ipv6',
}

SPECIAL = {
    'MP-02', 'MP-04', 'MP-05', 'MP-06', 'MP-07', 'MP-10', 'MP-12', 'MP-13', 'MP-14',
    'MP-17', 'MP-18', 'MP-19', 'MP-20', 'MP-30', 'MP-32', 'MP-33', 'MP-35', 'MP-38',
    'CP-03', 'CP-06', 'CP-16',
    'DP-01', 'DP-03', 'DP-06', 'DP-08', 'DP-09', 'DP-10', 'DP-11', 'DP-14',
    'DP-16', 'DP-17', 'DP-18', 'DP-19', 'DP-23',
}
IMPLEMENTED = set(ROOT) | set(EXPLICIT) | set(LISTENERS) | set(ACL_CONTROL) | set(HEADER) | SPECIAL


class Excluded(ValueError):
    pass


def require(condition, reason='APPLICABILITY_UNRESOLVED'):
    if not condition:
        raise Unresolved(reason)


def collector_target(args):
    return {'instance_publique': 'public', 'ipv4_collecteur': args['address'],
            'port_si_précisé': args.get('port'), 'canal_si_précisé': args.get('channel')}


def policy_inventory(index, control, device):
    """Inventories for controls whose scope includes every observed object."""
    if control == 'MP-38':
        for port, family, fact in index.netconf_paths():
            yield {'device_id': device, 'port': port, 'famille_ou_non_précisée': family}, fact
    elif control == 'MP-30':
        for fact in index.find('ntp_server ntp_server_plain', ()):
            yield {'device_id': device, 'instance_publique': 'public',
                   'ipv4_serveur': fact.value['address']}, fact


def core_targets(index, control, device):
    key = INVENTORY.get(control)
    if not key:
        return [{'device_id': device}]
    facts = index.find(key)
    if control == 'MP-05' and not facts:
        require(not index.find('vty_max'), 'VTY_INVENTORY_UNRESOLVED')
    targets = []
    for fact in facts:
        args = fact.value
        if control == 'MP-05':
            targets.extend({'type_ligne': 'vty', 'index_ligne': number}
                           for number in range(args['first'], args['last'] + 1))
            continue
        if control in ('MP-12', 'MP-13'):
            target = {'moteur_local': 'local', 'nom_usm': args['name']}
        elif control == 'MP-14':
            target = {'nom_groupe_v3': args['name']}
        elif control == 'MP-17':
            target = {'id_clé': args['id']}
        elif control == 'MP-20':
            if 'vpn_instance' in args:
                continue
            target = collector_target(args)
        else:
            line = fact.scope[-1]
            interface = index.by_line.get(line)
            require(interface is not None)
            target = {'interface': interface_identity(interface.value['name'])}
            if control == 'DP-14':
                target['adresse_ipv6'] = args['address']
        targets.append(target)
    unique = {tuple(target.items()): {'device_id': device, **target} for target in targets}
    return list(unique.values())


def line_scope(index, control, target):
    kind = target['type_ligne']
    require(kind == 'con' if control == 'MP-04' else kind == 'vty' or control == 'MP-07')
    return index.line(kind, target['index_ligne'])


def scope_for_control(index, control, target):
    if control == 'MP-26':
        return line_scope(index, control, target), {}
    if control in ('CP-03', 'CP-04', 'CP-05'):
        require(target['ipv4_multicast'] == 'multicast')
        bgp = index.scope('bgp', asn=target['asn'])
        address = target['pair_ipv4']
        index.get('bgp_peer', bgp, address=address)
        family = index.scope('v1_bgp_multicast', bgp)
        index.get('bgp_peer_enable', family, address=address)
        index.note(index.find('bgp_peer_policy', family, address=address))
        return family, {'address': address}
    if control in ('CP-09', 'CP-11', 'CP-17', 'CP-20'):
        scope = index.interface(target['interface'])
        require(not index.find('vpn_binding', scope), 'NON_PUBLIC_INTERFACE')
        enabled = {'CP-09': 'pim_sm', 'CP-11': 'pim_sm', 'CP-17': 'igmp_enable', 'CP-20': 'v1_mld_on'}
        index.get(enabled[control], scope)
        if control == 'CP-20':
            require(index.get('ipv6_enable', scope) is True)
        return scope, {}
    if control == 'CP-12':
        require(target['instance_pim_publique'] == 'public')
        return index.scope('v1_pim_view'), {}
    if control in ('CP-14', 'CP-15', 'CP-16'):
        require(target['instance_publique'] == 'public')
        scope = index.scope('v1_msdp_view')
        address = target['pair_ipv4']
        name = index.get('v1_msdp_peer', scope, 'name', address=address)
        peer_interface = index.interface(interface_identity(name))
        require(not index.find('vpn_binding', peer_interface), 'NON_PUBLIC_INTERFACE')
        return scope, {'address': address}
    if control == 'CP-23':
        return index.scope('ospf', id=target['processus_ospf']), {}
    if control == 'CP-24':
        require(target['ipv4_unicast'] == 'unicast')
        bgp = index.scope('bgp', asn=target['asn'])
        return index.scope('bgp_family', bgp, family='unicast'), {}
    if control in ('CP-25', 'CP-26', 'CP-27'):
        scope = index.scope('v1_cpu_policy', name=target['id_politique_cpu'])
        return scope, {'flow': target['numéro_flux']} if control == 'CP-27' else {}
    return (), {}


def observe(index, control, target, param):
    if control in ROOT:
        key, field = ROOT[control]
        return index.get(key, (), field)
    if control in EXPLICIT:
        yes, no = EXPLICIT[control]
        scope = index.interface(target['interface']) if control == 'DP-12' else ()
        if control == 'DP-12':
            require(index.get('ipv6_enable', scope) is True)
        return index.one(index.find(f'{yes} {no}', scope)).key == yes
    if control in ACL_CONTROL:
        key, family = ACL_CONTROL[control]
        scope, fields = scope_for_control(index, control, target)
        value = index.get(key, scope, 'id', **fields)
        return index.acl(value, family)
    if control in LISTENERS:
        named, all_ = LISTENERS[control]
        index.interface(param['expected_interface'])
        if control == 'MP-27':
            # The base normalizer merges positive/negative ALL in one scalar.
            facts = index.find(named + ' ' + all_, ())
            index.note(facts)
            facts = [f for f in facts if f.key == named or f.value is True]
        else:
            facts = index.find(named + ' ' + all_, ())
        observed = index.one(facts)
        if observed.key == all_:
            return 'ALL'
        value = interface_identity(observed.value['name'])
        index.interface(value)
        return value
    if control in HEADER:
        return header(index, control, target)
    if control.startswith('MP-'):
        return management(index, control, target, param)
    if control.startswith('CP-'):
        if control == 'CP-06':
            scope = index.interface(target['interface'])
            state = index.one(index.find('v1_dcn v1_dcn_off', scope))
            if state.key == 'v1_dcn_off':
                raise Excluded('DCN_EXPLICITLY_DISABLED')
            return index.get('v1_dcn_auth', scope, 'mode')
        scope, fields = scope_for_control(index, control, target)
        key = 'v1_mbgp_limit' if control == 'CP-03' else 'v1_msdp_limit'
        return index.get(key, scope, 'count', **fields)
    return forwarding(index, control, target, param)


def management(index, control, target, param):
    if control == 'MP-02':
        return index.get('telnet_disable', ())
    if control in ('MP-04', 'MP-05', 'MP-06', 'MP-07'):
        scope = line_scope(index, control, target)
        key, field = {
            'MP-04': ('v1_console_auth', 'mode'), 'MP-05': ('protocol', None),
            'MP-06': ('authentication', None), 'MP-07': ('vty_timeout console_timeout', 'timeout_seconds'),
        }[control]
        return index.get(key, scope, field)
    if control == 'MP-10':
        return index.get('user_service', index.scope('aaa'), 'service', name=target['nom_utilisateur'])
    if control in ('MP-12', 'MP-13'):
        name = target['nom_usm']
        separate = 'snmp_v3_auth_cipher' if control == 'MP-12' else 'snmp_v3_privacy_cipher'
        fact = index.one(index.find(f'{separate} v1_usm_inline', (), name=name))
        group = (fact.value['group'] if fact.key == 'v1_usm_inline'
                 else index.get('snmp_v3_user_group', (), 'group', name=name))
        index.get('snmp_v3_group', (), name=group)
        field = ('auth' if control == 'MP-12' else 'privacy') if fact.key == 'v1_usm_inline' else 'algorithm'
        return index.field(fact, field)
    if control == 'MP-14':
        return index.get('snmp_v3_group', (), 'security', name=target['nom_groupe_v3'])
    if control == 'MP-17':
        return index.get(INVENTORY[control], (), 'algorithm', id=target['id_clé'])
    if control in ('MP-18', 'MP-30'):
        require(target['instance_publique'] == 'public')
        address = target['ipv4_serveur']
        server = index.one(index.find('ntp_server ntp_server_plain', (), address=address))
        if control == 'MP-30':
            return address
        require(index.get('ntp_auth', ()) is True)
        key = index.field(server, 'id')
        for identity in {key, param['expected_key_id']}:
            index.get(INVENTORY['MP-17'], (), 'algorithm', id=identity)
            index.get('ntp_trusted', (), id=identity)
        return key
    if control == 'MP-19':
        facts = [f for f in index.find(INVENTORY['MP-20'], ()) if 'vpn_instance' not in f.value]
        index.note(facts)
        try:
            return sorted({ipv4(f.value['address']) for f in facts})
        except ValueError:
            raise Unresolved('COLLECTOR_ADDRESS_UNQUALIFIED') from None
    if control == 'MP-20':
        fact = index.one([f for f in index.find(INVENTORY[control], (), address=target['ipv4_collecteur'])
                          if 'vpn_instance' not in f.value and f.value.get('port') == target['port_si_précisé']
                          and f.value.get('channel') == target['canal_si_précisé']])
        if fact.key == 'v1_loghost_udp' or fact.value.get('transport') == 'udp':
            return 'udp'
        ssl = fact.value['name'] if fact.key == 'v1_loghost_tls' else fact.value.get('ssl_policy')
        if ssl:
            index.get('v1_ssl_policy', (), name=ssl)
            return 'tcp_ssl_bound'
        raise Unresolved('SYSLOG_TRANSPORT_NOT_EXPLICIT')
    if control in ('MP-32', 'MP-33'):
        require(index.one(index.find('v1_usm_block_on v1_usm_block_off', ())).key == 'v1_usm_block_on')
        if control == 'MP-32':
            value = index.get('v1_usm_failures', ())
            require(value['window'] == param['window_minutes'], 'POLICY_WINDOW_DIFFERS')
            return value['count']
        return index.get('v1_usm_lock', (), 'count')
    if control == 'MP-35':
        return index.get('ssh_user_auth', (), 'mode', name=target['nom_utilisateur'])
    if control == 'MP-38':
        return netconf(index, target)
    raise AssertionError(control)


def netconf(index, target):
    port, family = target['port'], target['famille_ou_non_précisée']
    index.one([fact for p, f, fact in index.netconf_paths() if p == port and f == family])
    return port


def header(index, control, target):
    scope = index.interface(target['interface'])
    require(index.get('ipv6_enable', scope) is True)
    return index.ipv6_header_action(HEADER[control], scope, target['code'])


def forwarding(index, control, target, param):
    scope = index.interface(target['interface']) if 'interface' in target else ()
    if control == 'DP-01':
        require(index.get('shutdown_undo', scope) in (True, False))
        return index.get('shutdown_undo', scope)
    if control == 'DP-03':
        return index.traffic_path(scope)
    if control == 'DP-06':
        require(not index.find('v1_stp_off', scope), 'STP_EXPLICITLY_DISABLED')
        return index.get('v1_stp_guard', scope, 'guard')
    if control == 'DP-08':
        return index.get('v1_vsi_limit', index.scope('v1_vsi_static', name=target['vsi']), 'count')
    if control == 'DP-09':
        proved = False
        for name in param['slaac_interfaces']:
            try:
                link = index.interface(name)
                if index.get('ipv6_enable', link) is True:
                    state = index.one(index.find('v1_ra_on v1_ra_off', link))
                    proved = proved or state.key == 'v1_ra_on'
            except Unresolved:
                continue
        require(proved)
        hops = index.get('v1_ra_hops', (), 'count')
        require(1 <= hops <= 255, 'OBSERVED_VALUE_OUTSIDE_DOMAIN')
        return hops
    if control == 'DP-10':
        name = index.get('vpn_binding', scope)
        vpn = index.scope('vpn_instance', name=name)
        families = index.find('vpn_family', vpn)
        index.note(families)
        require(bool(families), 'VRF_FAMILY_UNRESOLVED')
        return name
    if control == 'DP-11':
        require(target['famille_ipv4'] == 'ipv4')
        vpn = index.scope('vpn_instance', name=target['vrf'])
        family = index.scope('vpn_family', vpn, family='ipv4-family')
        value = index.get('vpn_rd', family, 'rd')
        try:
            return rd(value)
        except ValueError:
            raise Unresolved('RD_FORMAT_OUTSIDE_CONTROL') from None
    if control == 'DP-14':
        address = target['adresse_ipv6']
        facts = index.find('ipv6', scope, address=address)
        index.note(facts)
        require(len({f.value['prefix_length'] for f in facts}) == 1)
        return str(IPv6Address(address))
    if control == 'DP-16':
        minimum = index.get('v1_tcp_min', (), 'count')
        maximum = index.find('v1_tcp_max', ())
        if maximum:
            require(index.one(maximum).value['count'] >= minimum, 'TCP_MSS_CONFLICT')
        return minimum
    if control == 'DP-19':
        return index.get('v1_dad_rate', (), 'count')
    require(index.get('ipv6_enable', scope) is True)
    if control == 'DP-17':
        mode = index.find('portswitch', scope)
        if mode:
            require(index.one(mode).value is False, 'INTERFACE_LAYER3_UNPROVEN')
        else:
            addressing = index.find('ipv4 ipv6 vpn_binding', scope)
            index.note(addressing)
            require(bool(addressing), 'INTERFACE_LAYER3_UNPROVEN')
        return index.get('v1_nd_neighbors', scope, 'count')
    if control == 'DP-18':
        return index.get('v1_nd_rate', scope, 'count', kind=target['type_nd'])
    if control == 'DP-23':
        value = index.get('v1_send_key', scope)
        minimum = value.get('minimum')
        require(minimum is not None and value.get('maximum', minimum) >= minimum, 'SEND_KEY_LENGTH_UNRESOLVED')
        return minimum
    raise AssertionError(control)
