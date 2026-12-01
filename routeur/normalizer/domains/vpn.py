"""Tunnel endpoints and explicit interface references within the same VRF."""
from ipaddress import ip_address, ip_network
from normalizer.common.collections import collection, owned_entries, publish_entries
from schemas.router_contract_v1 import Crypto, CryptoProposal, IKEv1Policy, IKEv1PreSharedKey, IPsecProfile, VPNTunnel


def ensure_tunnel(state, interface, line):
    obj = next((t for t in (state.c.vpn.tunnels or []) if t.identifier == interface.name), None)
    if obj is None:
        obj = VPNTunnel(technology='unknown', identifier=interface.name, tunnel_interface=interface.name, network_instance=interface.vrf)
        collection(state.c.vpn, 'tunnels').append(obj)
        path = f'vpn/tunnels/{len((state.c.vpn.tunnels or [])) - 1}'
        state.bind(path + '/identifier', state.nodes[line].root)
        state.bind(path + '/tunnel_interface', state.nodes[line].root)
        state.bind(path + '/technology', state.nodes[line].root)
        if interface.vrf is not None:
            state.bind(path + '/network_instance', line)
    return obj


def handle(state, record):
    if record['rule'].startswith('crypto_'):
        return crypto(state, record)
    if len(record['context_lines']) != 1:
        return
    entry = state.entity(record['source_line'])
    if not entry or entry[0].kind != 'tunnel':
        return
    interface = entry[0]
    rule = record['rule']
    if rule == 'if_tunnel_source':
        state.defer(record)
        return
    obj = ensure_tunnel(state, interface, record['source_line'])
    path = f'vpn/tunnels/{(state.c.vpn.tunnels or []).index(obj)}'
    if rule == 'if_tunnel_destination':
        state.assign(obj, 'remote_endpoint', str(ip_address(record['values']['destination'])), path, record['source_line'])
        return
    elif rule == 'if_tunnel_transport_vrf':
        state.assign(obj, 'transport_network_instance', record['values']['vrf'], path, record['source_line'])
        return
    elif rule == 'if_tunnel_transport_vrf_remove':
        replace_crypto_field(state, obj, 'transport_network_instance', None, path, record['source_line'])
        return
    elif rule == 'if_tunnel_mode':
        state.assign(obj, 'mode', record['values']['mode'], path, record['source_line'])
    elif rule == 'if_tunnel_mode_off':
        obj.mode = None
        state.unbind(path + '/mode')
        if state.os_family == 'iosxe':
            state.consumed[record['source_line']].update(record['values'])
    elif rule in ('if_tunnel_protection', 'if_tunnel_protection_shared'):
        state.assign(obj, 'ipsec_profile_reference', record['values']['profile'], path, record['source_line'])

    elif rule in ('if_tunnel_protection_off', 'if_tunnel_protection_named_off'):
        if record['values'].get('profile', obj.ipsec_profile_reference) != obj.ipsec_profile_reference:
            return
        obj.ipsec_profile_reference = None
        state.unbind(path + '/ipsec_profile_reference')
        if state.os_family == 'iosxe':
            state.consumed[record['source_line']].update(record['values'])
    else:
        return
    technology = 'unknown'
    source = state.nodes[record['source_line']].root
    for field, candidate in [('mode', (obj.mode or '').split(' ')[0]),
                             ('ipsec_profile_reference', 'ipsec' if obj.ipsec_profile_reference else '')]:
        if candidate in ('ipsec', 'gre'):
            technology = candidate
            source = next(b.record for b in state.bindings if b.path == '/' + path + '/' + field)
    state.assign(obj, 'technology', technology, path, source)


def replace_crypto_field(state, item, field, value, path, line):
    state.unbind(path + '/' + field)
    if value is None:
        setattr(item, field, None)
    else:
        state.assign(item, field, value, path, line)
        # Repeated/shortened algorithm lists retain ownership even when an
        # individual element is unchanged at its index.
        if isinstance(value, list):
            for index in range(len(value)):
                state.bind(f'{path}/{field}/{index}', line)


def transform_algorithms(native):
    """Return the two native algorithm lists only for fully understood suites."""
    encryption, integrity = [], []
    words = native.split()
    while words:
        token = words.pop(0)
        if token in ('esp-aes', 'esp-gcm'):
            if words and words[0] in ('128', '192', '256'):
                token += ' ' + words.pop(0)
            encryption.append(token)
        elif token in ('esp-des','esp-3des','esp-null'):
            encryption.append(token)
        elif token in ('esp-md5-hmac','esp-sha-hmac','esp-sha256-hmac','esp-sha384-hmac',
                       'esp-sha512-hmac','ah-md5-hmac','ah-sha-hmac'):
            integrity.append(token)
        else:
            return None
    return encryption, integrity


def crypto(state, record):
    rules = {'crypto_ike_proposal': ('proposals', 'ikev2_proposal'),
             'crypto_transform': ('proposals', 'ipsec_transform_set'),
             'crypto_ipsec_profile': ('ipsec_profiles', None)}
    line, values = record['source_line'], record['values']
    root = state.records.get(record['root_line'], {})
    if record['rule'] in ('crypto_isakmp_key', 'crypto_isakmp_key_remove'):
        return isakmp_key(state, record)
    if record['rule'] in ('crypto_global_lifetime', 'crypto_global_lifetime_remove') and not record['context_lines']:
        if state.c.vpn.crypto is None:
            state.c.vpn.crypto = Crypto()
        key = 'global_lifetime_' + values['unit']
        if record['rule'].endswith('_remove'):
            setattr(state.c.vpn.crypto, key, None)
            state.unbind('vpn/crypto/' + key)
            state.consumed[line].update(values)
        elif values['lifetime'] > 0:
            state.assign(state.c.vpn.crypto, key, values['lifetime'], 'vpn/crypto', line)
        return
    if root.get('rule') in ('crypto_isakmp_policy', 'crypto_isakmp_policy_remove'):
        return isakmp_policy(state, record, root)

    root_rule = root.get('rule', '')
    if root_rule.endswith('_remove') and root_rule.removesuffix('_remove') in rules:
        if record['context_lines']:
            return
        if state.os_family == 'iosxe':
            state.consumed[line].update(values)
        if state.c.vpn.crypto is None:
            return
        field, kind = rules[root_rule.removesuffix('_remove')]
        path = 'vpn/crypto/' + field
        owner = state.c.vpn.crypto
        entries = owned_entries(state, owner, field, path)
        publish_entries(state, owner, field, path, [(item, sources) for item, sources in entries
                        if (item.name, getattr(item, 'kind', None)) != (values['name'], kind)])
        return
    if root_rule not in rules or len(record['context_lines']) > 1:
        return
    field, kind = rules[root['rule']]
    if state.c.vpn.crypto is None:
        state.c.vpn.crypto = Crypto()
    items = collection(state.c.vpn.crypto, field)
    name = root['values']['name']
    item = next((i for i in items if i.name == name and getattr(i, 'kind', None) == kind), None)
    if item is None:
        item = CryptoProposal(name=name, kind=kind) if kind else IPsecProfile(name=name)
        items.append(item)
    path = f'vpn/crypto/{field}/{items.index(item)}'
    if line == root['source_line']:
        state.bind(path + '/name', line, ['name'])
        if kind:
            state.bind(path + '/kind', line, ['name'])
        if kind == 'ipsec_transform_set':
            suites = transform_algorithms(values['transforms'])
            for field, algorithms in zip(('encryption_algorithms','integrity_algorithms'), suites or (None,None)):
                replace_crypto_field(state, item, field, algorithms or None, path, line)
            if suites is None:
                state.uncertain.add(line)
        return
    rule = record['rule']
    if kind == 'ikev2_proposal':
        fields = {'crypto_encryption': 'encryption_algorithms', 'crypto_integrity': 'integrity_algorithms',
                  'crypto_groups': 'dh_groups'}
        if rule in fields:
            tokens = values['operands'].split()
            if rule == 'crypto_groups':
                if not all(t.isdecimal() and 0 < int(t) <= 65535 for t in tokens):
                    return
                tokens = list(map(int, tokens))
            replace_crypto_field(state, item, fields[rule], tokens, path, line)
    elif kind == 'ipsec_transform_set' and rule == 'crypto_transform_mode':
        state.assign(item, 'mode', values['mode'], path, line)
    elif field == 'ipsec_profiles':
        if rule.startswith('crypto_profile_pfs'):
            replace_crypto_field(state, item, 'pfs_enabled', values.get('enabled'), path, line)
            replace_crypto_field(state, item, 'pfs_dh_group', values.get('dh_group'), path, line)
            return
        if rule in ('crypto_profile_lifetime', 'crypto_profile_lifetime_remove'):
            key = 'lifetime_' + values['unit']
            if rule.endswith('_remove'):
                setattr(item, key, None)
                state.unbind(path + '/' + key)
                state.consumed[line].update(values)
            elif values['lifetime'] > 0:
                state.assign(item, key, values['lifetime'], path, line)
            return
        if rule == 'crypto_profile_transforms':
            replace_crypto_field(state, item, 'proposal_references', values['names'].split(), path, line)
        elif rule in ('crypto_profile_ike','crypto_profile_isakmp'):
            state.assign(item, 'ike_profile_reference', values['name'], path, line)
            if state.os_family == 'iosxe':
                state.assign(item, 'ike_profile_version', 2 if rule == 'crypto_profile_ike' else 1, path, line)
        elif rule in ('crypto_profile_transforms_remove','crypto_profile_ike_remove','crypto_profile_isakmp_remove'):
            key = 'proposal_references' if rule == 'crypto_profile_transforms_remove' else 'ike_profile_reference'
            if key == 'ike_profile_reference' and state.os_family == 'iosxe':
                if item.ike_profile_version != (2 if rule == 'crypto_profile_ike_remove' else 1):
                    state.consumed[line].update(values)
                    return
                item.ike_profile_version = None
                state.unbind(path + '/ike_profile_version')
            setattr(item, key, None)
            state.unbind(path + '/' + key)
            if state.os_family == 'iosxe':
                state.consumed[line].update(values)


def isakmp_policy(state, record, root):
    line, values = record['source_line'], record['values']
    priority = root['values']['priority']
    if not 1 <= priority <= 10000 or len(record['context_lines']) > 1:
        return
    if state.c.vpn.crypto is None:
        state.c.vpn.crypto = Crypto()
    owner = state.c.vpn.crypto
    path = 'vpn/crypto/ikev1_policies'
    entries = owned_entries(state, owner, 'ikev1_policies', path)
    if root['rule'].endswith('_remove'):
        publish_entries(state, owner, 'ikev1_policies', path,
                        [(p, b) for p, b in entries if p.priority != priority])
        return
    items = collection(owner, 'ikev1_policies')
    item = next((p for p in items if p.priority == priority), None)
    if item is None:
        item = IKEv1Policy(priority=priority)
        items.append(item)
    path += '/' + str(items.index(item))
    if line == root['source_line']:
        state.bind(path + '/priority', line)
        return
    if record['rule'] in ('crypto_isakmp_encryption', 'crypto_isakmp_encryption_full'):
        replace_crypto_field(state, item, 'encryption', values.get('algorithm'), path, line)
        replace_crypto_field(state, item, 'encryption_key_bits', values.get('key_bits'), path, line)
        return
    mapping = {
        'crypto_isakmp_hash': ('hash_algorithm', 'algorithm'),
        'crypto_isakmp_auth': ('authentication', 'method'),
        'crypto_isakmp_group': ('dh_group', 'group'),
        'crypto_isakmp_lifetime': ('lifetime_seconds', 'seconds'),
    }
    if record['rule'] in mapping:
        field, key = mapping[record['rule']]
        if key in ('group', 'seconds') and values[key] < 1:
            return
        state.assign(item, field, values[key], path, line)


def key_selector(key):
    if key.peer_type == 'hostname':
        return key.peer
    return ip_network((key.peer, str(key.peer_mask)), strict=False) if key.peer_mask else ip_network(key.peer, strict=False)


def isakmp_key(state, record):
    line, values = record['source_line'], record['values']
    if values.get('supported') is False:
        state.uncertain.add(line)
        return
    if state.c.vpn.crypto is None:
        state.c.vpn.crypto = Crypto()
    owner = state.c.vpn.crypto
    field = 'ikev1_pre_shared_keys'
    path = 'vpn/crypto/' + field
    key = IKEv1PreSharedKey(credential_configured=True, **values)
    selector = key_selector(key)
    entries = owned_entries(state, owner, field, path)
    publish_entries(state, owner, field, path,
                    [(item, sources) for item, sources in entries if key_selector(item) != selector])
    if record['rule'].endswith('_remove'):
        state.consumed[line].update(values)
    else:
        items = collection(owner, field)
        items.append(key)
        state.bind(f'{path}/{len(items) - 1}', line)


def link_ikev1_peers(state):
    """Record a static address match only when the configured selector is unique."""
    vpn = state.c.vpn
    if not (vpn.crypto and vpn.crypto.ikev1_pre_shared_keys and vpn.tunnels):
        return
    if any(state.records.get(line, {}).get('rule', '').startswith('crypto_isakmp_key')
           for line in state.uncertain):
        return
    profiles = {item.name: item for item in (vpn.crypto.ipsec_profiles or [])}
    interface_vrfs = {interface.name: interface.vrf for interface in (state.c.interfaces or [])}
    selectors = [key_selector(key) for key in vpn.crypto.ikev1_pre_shared_keys if key.peer_type != 'hostname']
    sources = {binding.path: binding.record for binding in state.bindings}
    for index, tunnel in enumerate(vpn.tunnels):
        peer = tunnel.remote_endpoint
        profile = profiles.get(tunnel.ipsec_profile_reference)
        if (peer is None or tunnel.mode != f'ipsec ipv{peer.version}' or not profile
                or profile.ike_profile_reference or interface_vrfs.get(tunnel.identifier)
                or tunnel.transport_network_instance):
            continue
        matches = [selector for selector in selectors if peer in selector]
        if len(matches) == 1 and matches[0].prefixlen == peer.max_prefixlen:
            path = f'vpn/tunnels/{index}'
            line = sources.get('/' + path + '/remote_endpoint')
            if line is not None and state.eligible(line):
                state.assign(tunnel, 'ikev1_pre_shared_key_peer', peer, path, line, fields=[])


def resolve(state, record):
    interface = state.entity(record['source_line'])[0]
    value = record['values']['source']
    obj = ensure_tunnel(state, interface, record['source_line'])
    path = f'vpn/tunnels/{(state.c.vpn.tunnels or []).index(obj)}'
    try:
        value = str(ip_address(value))
    except ValueError:
        state.assign(obj, 'local_source_interface', value, path, record['source_line'])
        source = next((i for i in (state.c.interfaces or []) if i.name == value and i.vrf == interface.vrf), None)
        if source is None or len((source.ipv4.addresses or []) or []) != 1:
            return
        value = str((source.ipv4.addresses or [])[0].address)
    state.assign(obj, 'local_endpoint', value, path, record['source_line'])
