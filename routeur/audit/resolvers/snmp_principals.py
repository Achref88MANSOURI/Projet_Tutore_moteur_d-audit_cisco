"""Resolve local v3 identities only when the observation scopes agree."""
from .snmp import resolve_snmp
from .terminal_lines import resolve_platform
from show_parsers.snmp import pseudonym


def principals(doc, bundle, coverage, proofs, sources):
    inv = resolve_snmp(doc, bundle, 'ios', resolve_platform(doc, bundle.captures, 'ios'))
    cfg = inv.configuration
    groups, users = cfg.get('groups') or [], cfg.get('users') or []
    sources.extend(inv.sources('show snmp user', 'show snmp engineid', 'show snmp group', 'show version'))
    if len(users) + len(groups) > 128:
        return [], 'LIMIT'
    if (cfg.get('enabled') is False or {'snmp_users', 'snmp_groups'} & coverage.flags
            or not inv.complete('show snmp user') or not inv.complete('show snmp engineid')):
        return [], 'PRINCIPALS'
    local = inv.capture('show snmp engineid').result.value('local_engine')
    observed = inv.rows('show snmp user','users')
    if not local or not observed or len(observed) > 128 or any(u.engine_id != local for u in observed):
        return [], 'PRINCIPALS'
    if (cfg.get('engine_id') and cfg['engine_id'].upper() != local or inv.user_conflicts()
            or inv.group_conflicts() or inv.agent_conflict() or inv.agent() is False):
        return [], 'CONFLICT'
    if len({u.user_id for u in observed}) != len(observed):
        return [], 'PRINCIPALS'
    known = {}
    for i, row in enumerate(users):
        uid = pseudonym(row['username'])
        if row.get('remote_ip') or row.get('version') != '3' or uid in known:
            return [], 'PRINCIPALS'
        known[uid] = row
        proofs.append(f'/system/snmp/users/{i}/group_reference')
    if set(known) - {u.user_id for u in observed}:
        return [], 'CONFLICT'
    by_group = {}
    for i,g in enumerate(groups):
        gid = pseudonym(g['name'])
        if g.get('version') != 'v3' or gid in by_group:
            return [], 'PRINCIPALS'
        by_group[gid] = g
        proofs.append(f'/system/snmp/groups/{i}/access_list')
    if inv.sources('show snmp group'):
        if not inv.complete('show snmp group'):
            return [], 'PRINCIPALS'
        rows = [g for g in inv.rows('show snmp group','groups') if g.security_model=='v3']
        if len(rows) != len(by_group) or {g.group_id for g in rows} != set(by_group):
            return [], 'CONFLICT'
        for g in rows:
            if g.state != 'active' or g.context_id or not g.context_known:
                return [], 'PRINCIPALS'
            if g.acl.state != 'unknown' and by_group[g.group_id].get('access_list') != g.acl.name:
                return [], 'CONFLICT'
    refs = []
    for user in observed:
        g = by_group.get(user.group_id)
        if not g or user.state != 'active' or user.acl.state == 'unknown':
            return [], 'PRINCIPALS'
        auth = user.auth_protocol not in ('NONE','UNKNOWN')
        priv = user.privacy_protocol not in ('NONE','UNKNOWN')
        if (user.auth_protocol == 'UNKNOWN' or user.privacy_protocol == 'UNKNOWN' or priv and not auth or
                g.get('security_level') != ('priv' if priv else 'auth' if auth else 'noauth')):
            return [], 'PRINCIPALS'
        if user.user_id in known and known[user.user_id].get('access_list') != user.acl.name:
            return [], 'CONFLICT'
        # A shared ACL is invariant under priority, union and intersection.
        restrictions = {name for name in (g.get('access_list'),user.acl.name) if name}
        if len(restrictions) != 1:
            return [], 'PRINCIPALS'
        refs.extend(restrictions)
    return refs, None
