"""BGP TCP-MD5 local/peer-group configuration, without session claims."""
from collections import Counter
from ipaddress import ip_address

from .effective_configuration import documented_default
from .routing_common import Scope, Relation, Property, Authentication, prop, guarded


def peer_identity(value):
    try:
        return str(ip_address(value))
    except ValueError:
        return value


def _ipv4_unicast(family):
    return (family.get('afi') == 'ipv4' and family.get('safi') in (None, 'unicast')
            and family.get('network_instance') is None and family.get('native_safi') in (None, 'unicast'))


def _setting(field, candidates, rule):
    for entry, origin in candidates:
        if entry is not None:
            obj, path = entry
            if obj.get(field) is not None:
                return prop(obj[field], path + '/' + field, origin=origin, rule=rule)
    return Property()


def _participation(peer, process, process_path, *, ipv4_unicast, local, base, local_group,
                   global_group, qualified):
    """Resolve configured exchange in this family separately from shutdown."""
    enabled = _setting('enabled', [(local, 'configured'), (base, 'configured'),
                                   (local_group, 'inherited'), (global_group, 'inherited')],
                       'BGP_ADMINISTRATIVE_NEIGHBOR_SETTING')
    if enabled.value is False:
        return enabled
    candidates = [(local, 'configured'), (local_group, 'inherited')]
    if ipv4_unicast:
        candidates.extend([(base, 'configured'), (global_group, 'inherited')])
    active = _setting('active', candidates, 'BGP_ADDRESS_FAMILY_ACTIVATION')
    if active.status == 'RESOLVED' or not qualified:
        return active
    if ipv4_unicast:
        try:
            is_ipv4 = ip_address(peer).version == 4
        except ValueError:
            return Property(rule='BGP_TRANSPORT_ADDRESS_UNRESOLVED')
        if is_ipv4 and process.get('default_ipv4_unicast') is not None:
            return prop(process['default_ipv4_unicast'], process_path + '/default_ipv4_unicast',
                        origin='derived', rule='BGP_CONFIGURED_IPV4_ACTIVATION_DEFAULT')
        if is_ipv4:
            return documented_default(True, 'bgp_activation', 'BGP_IPV4_UNICAST_ACTIVATION_DEFAULT')
    return documented_default(False, 'bgp_activation', 'BGP_OTHER_ADDRESS_FAMILY_ACTIVATION_DEFAULT')


def resolve(c, *, input_completeness='unknown', platform_family='unknown'):
    qualified = input_completeness == 'complete' and platform_family in ('ios', 'iosxe')
    scopes = []
    for p, process in enumerate(c['routing'].get('bgp') or []):
        pp = f'/routing/bgp/{p}'
        group_counts = Counter(g['name'] for g in process.get('peer_groups') or [])
        template_counts = Counter(t['name'] for t in process.get('peer_session_templates') or [])
        groups = {g['name']: (g, f'{pp}/peer_groups/{i}') for i, g in enumerate(process.get('peer_groups') or []) if group_counts[g['name']] == 1}
        templates = {t['name']: (t, f'{pp}/peer_session_templates/{i}') for i, t in enumerate(process.get('peer_session_templates') or []) if template_counts[t['name']] == 1}
        def template_auth(name, visited=()):
            if template_counts[name] > 1:
                return None, None, 'AMBIGUOUS', []
            if name in visited or len(visited) >= 8:
                return None, None, 'AMBIGUOUS', []
            if name not in templates:
                return None, None, 'UNRESOLVED_REFERENCE', []
            template, tp = templates[name]
            local = template.get('authentication')
            if local:
                if local.get('local_setting') == 'removed' and template.get('parent_template'):
                    return None, None, 'PLATFORM_DEPENDENT', [tp]
                return local, tp + '/authentication', 'RESOLVED', [tp]
            if template.get('parent_template'):
                inherited, source, state, pointers = template_auth(template['parent_template'], (*visited, name))
                return inherited, source, state, [tp, *pointers]
            return None, None, 'UNKNOWN', [tp]
        global_entries = [(n, f'{pp}/neighbors/{i}') for i, n in enumerate(process.get('neighbors') or [])]
        global_counts = Counter(peer_identity(n['peer']) for n, _ in global_entries)
        global_neighbors = {peer_identity(n['peer']): (n, np) for n, np in global_entries if global_counts[peer_identity(n['peer'])] == 1}
        families = process.get('address_families') or []
        # An explicit global IPv4-unicast family owns that family. Retain the
        # process scope but do not evaluate its transport declarations twice.
        instances = [(process, pp, [] if any(_ipv4_unicast(af) for af in families) else global_entries)]
        for i, af in enumerate(families):
            path = f'{pp}/address_families/{i}'
            instances.append((af, path, [(n, f'{path}/peers/{j}') for j, n in enumerate(af.get('peers') or []) if n['kind'] == 'neighbor']))
        for instance, path, neighbors in instances:
            vrf = instance.get('network_instance')
            local_counts = Counter(g['peer'] for g in instance.get('peers') or [] if g['kind'] == 'group')
            local_groups = {g['peer']: (g, f'{path}/peers/{i}') for i, g in enumerate(instance.get('peers') or []) if g['kind'] == 'group' and local_counts[g['peer']] == 1}
            neighbor_counts = Counter(peer_identity(n['peer']) for n, _ in neighbors)
            ipv4_unicast = path == pp or _ipv4_unicast(instance)
            if path != pp and vrf is None:
                # A group activation can be the only AF record. Expand it
                # through the global memberships even without AF peer rows.
                neighbors = neighbors + [
                    (n, np) for n, np in global_entries if peer_identity(n['peer']) not in neighbor_counts
                    and (ipv4_unicast or n.get('inherited_group') in local_counts)
                ]
            relations = []
            for neighbor, np in neighbors:
                in_family = path != pp and np.startswith(path + '/')
                local_entry = (neighbor, np) if in_family else None
                base_entry = (neighbor, np) if not in_family else None
                # Global transport parameters apply to non-VRF AF references.
                # Identical addresses in a VRF never fall back to global peers.
                identity = peer_identity(neighbor['peer'])
                if in_family and vrf is None:
                    base_entry = global_neighbors.get(identity)
                base, base_path = base_entry or ({}, np)
                auth, ap = neighbor.get('authentication'), np + '/authentication'
                if auth is None:
                    auth, ap = base.get('authentication'), base_path + '/authentication'
                group_name = neighbor.get('inherited_group') or base.get('inherited_group')
                global_group = groups.get(group_name) if vrf is None else None
                local_group = local_groups.get(group_name)
                target = local_group or global_group
                duplicate_group = group_name is not None and (local_counts[group_name] > 1 or vrf is None and group_counts[group_name] > 1)
                group_prop = prop(group_name, (np if neighbor.get('inherited_group') else base_path) + '/inherited_group') if group_name else Property()
                status, pointers = 'RESOLVED', [np]
                session_name = neighbor.get('session_template') or base.get('session_template')
                template, template_path, template_status, template_pointers = template_auth(session_name) if session_name else (None, None, 'UNKNOWN', [])
                if session_name:
                    group_prop = prop(session_name, (np if neighbor.get('session_template') else base_path) + '/session_template')
                    group_prop = group_prop.model_copy(update={'status': template_status, 'pointers': group_prop.pointers + template_pointers, 'rule': 'BGP_PEER_SESSION_TEMPLATE_CHAIN'})
                    pointers += template_pointers
                    if template_status not in ('RESOLVED', 'UNKNOWN'):
                        status = template_status
                    if group_name:
                        status = 'AMBIGUOUS'
                if group_name and target is None:
                    status = 'AMBIGUOUS' if duplicate_group else 'UNRESOLVED_REFERENCE'
                    group_prop = group_prop.model_copy(update={'status': status, 'rule': 'BGP_GROUP_TARGET_MISSING_IN_SCOPE'})
                group_as = _setting('remote_as', [(local_group, 'inherited'), (global_group, 'inherited')],
                                    'BGP_PEER_GROUP_REMOTE_AS_INHERITANCE')
                member_as = _setting('remote_as', [(local_entry, 'configured'), (base_entry, 'configured')],
                                     'BGP_NEIGHBOR_REMOTE_AS')
                remote_as = group_as if group_as.status == 'RESOLVED' else member_as
                if group_as.value is not None and member_as.value not in (None, group_as.value):
                    # Cisco permits member-specific ASNs when the group does
                    # not declare one. A conflicting imported value is unresolved.
                    status = 'AMBIGUOUS'
                    pointers += member_as.pointers
                participation = _participation(neighbor['peer'], process, pp, ipv4_unicast=ipv4_unicast,
                                               local=local_entry, base=base_entry, local_group=local_group,
                                               global_group=global_group, qualified=qualified)
                pointers += remote_as.pointers + participation.pointers + group_prop.pointers
                if remote_as.status != 'RESOLVED' and status == 'RESOLVED':
                    status = 'UNKNOWN'
                secret, mode = Property(), Property()
                if auth and auth.get('local_setting') == 'configured':
                    secret = prop(auth.get('secret_configured'), ap + '/secret_configured')
                    mode = prop(auth['method'], ap + '/method') if auth.get('method') else Property()
                elif auth and auth.get('local_setting') == 'removed':
                    if target:
                        # IOS command references establish peer-group inheritance
                        # and local removal separately, but do not establish the
                        # interaction for every target release. Do not guess it.
                        secret = Property(status='PLATFORM_DEPENDENT', pointers=[ap + '/local_setting', target[1]], rule='BGP_LOCAL_REMOVAL_WITH_GROUP_REQUIRES_RELEASE_RULE')
                        mode = Property(status='PLATFORM_DEPENDENT', rule=secret.rule)
                    else:
                        secret = prop(False, ap + '/secret_configured', origin='removed')
                        mode = Property(status='RESOLVED', origin='removed', pointers=[ap + '/local_setting'], rule='BGP_LOCAL_PASSWORD_REMOVED')
                elif target:
                    group, gp = target
                    if not group.get('authentication') and global_group:
                        group, gp = global_group
                    ga = group.get('authentication') or {}
                    pointers += [gp]
                    if ga.get('local_setting') == 'configured':
                        secret = prop(ga.get('secret_configured'), gp + '/authentication/secret_configured', origin='inherited', rule='BGP_PEER_GROUP_PASSWORD_INHERITANCE')
                        mode = prop(ga['method'], gp + '/authentication/method', origin='inherited', rule='BGP_PEER_GROUP_PASSWORD_INHERITANCE')
                    elif ga.get('local_setting') == 'removed':
                        removal = gp + '/authentication/local_setting'
                        global_auth = (global_group[0].get('authentication') or {}) if global_group else {}
                        if local_group and global_auth.get('local_setting') == 'configured':
                            secret = Property(status='PLATFORM_DEPENDENT', pointers=[removal, global_group[1] + '/authentication'],
                                              rule='BGP_FAMILY_GROUP_REMOVAL_REQUIRES_RELEASE_RULE')
                            mode = Property(status='PLATFORM_DEPENDENT', rule=secret.rule)
                        elif qualified:
                            secret = prop(False, removal, origin='removed', rule='BGP_PEER_GROUP_PASSWORD_REMOVED')
                            mode = Property(status='RESOLVED', origin='removed', pointers=[removal], rule=secret.rule)
                        else:
                            secret = Property(pointers=[removal], rule='BGP_MEMBER_PASSWORD_INVENTORY_UNQUALIFIED')
                elif template:
                    if template.get('local_setting') == 'configured':
                        secret = prop(template.get('secret_configured'), template_path + '/secret_configured', origin='inherited', rule='BGP_PEER_SESSION_PASSWORD_INHERITANCE')
                        mode = prop(template['method'], template_path + '/method', origin='inherited', rule='BGP_PEER_SESSION_PASSWORD_INHERITANCE')
                        if neighbor.get('remote_as') is None and base.get('remote_as') is None:
                            secret = Property(rule='BGP_TEMPLATE_REMOTE_AS_PREREQUISITE_NOT_DEMONSTRATED', pointers=group_prop.pointers)
                            mode = Property(rule=secret.rule)
                            status = 'UNKNOWN'
                if session_name and auth and auth.get('local_setting') == 'removed' and template:
                    secret = Property(status='PLATFORM_DEPENDENT', pointers=[ap + '/local_setting', template_path], rule='BGP_LOCAL_REMOVAL_WITH_TEMPLATE_REQUIRES_RELEASE_RULE')
                    mode = Property(status='PLATFORM_DEPENDENT', rule=secret.rule)
                if duplicate_group or neighbor_counts[identity] > 1 or (path != pp and vrf is None and global_counts[identity] > 1):
                    status = 'AMBIGUOUS'
                    secret = Property(status='AMBIGUOUS', rule='BGP_IDENTITY_NOT_UNIQUE')
                    mode = Property(status='AMBIGUOUS', rule=secret.rule)
                    if duplicate_group:
                        group_prop = group_prop.model_copy(update={'status':'AMBIGUOUS', 'rule':'BGP_GROUP_IDENTITY_NOT_UNIQUE'})
                    participation = Property(status='AMBIGUOUS', rule='BGP_IDENTITY_NOT_UNIQUE')
                relations.append(guarded(c, Relation(protocol='bgp', subject=neighbor['peer'], subject_kind='neighbor',
                    status=status, derivation='derived' if path != pp and not in_family else 'explicit',
                    rule='BGP_LOCAL_OR_DECLARED_PEER_GROUP', pointers=list(dict.fromkeys(pointers)),
                    enabled=participation,
                    authentication=Authentication(mode=mode, secret=secret, inherited_from=group_prop))))
            scopes.append(Scope(protocol='bgp', identifier=str(process['local_as']), pointer=path, process_pointer=pp,
                autonomous_system=process['local_as'], afi=instance.get('afi'), safi=instance.get('safi'), network_instance=vrf,
                relations=relations))
    return scopes, []
