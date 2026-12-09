"""Compare the independent semantic oracle to facts, without resolving inheritance.

All adapters read produced facts/declarations only. XML container traversal is a
comparison of equivalent representations, never a write to a normalized model.
Consumer-path compatibility is checked separately and cannot be hidden here.
"""
from collections import Counter
import hashlib
import re


def refs(facts):
    return [{'path': list(f.path), 'active': f.active,
             'source': f.source.model_dump(mode='json')} for f in facts]


def compare_oracle(oracle, parsed, document, stage):
    facts = list(parsed.facts if stage == 'parse' else document.facts)
    declarations = list(parsed.facts if stage == 'parse' else document.declarations)
    complete = document.source_kind == 'committed' and document.input_completeness == 'complete'
    pending_groups = stage == 'parse' and any(f.active and f.path[:1] == ('apply-groups',) for f in facts)
    result = []

    def under(prefix, active=True, source=None):
        return [f for f in (facts if source is None else source)
                if f.path[:len(prefix)] == prefix and (active is None or f.active is active)]

    def values(prefix, source=None):
        fs = under(prefix, source=source)
        return list(dict.fromkeys(f.path[len(prefix)] for f in fs if len(f.path) > len(prefix))), fs

    def covered(prefix):
        return complete and (stage == 'parse' or document.covered(*prefix))

    def emit(key, expected, observed, evidence=(), reason='', ordered=True, unresolved=False, nc=False):
        if nc:
            status = 'NOT_COMPARABLE'
        elif unresolved:
            status = 'UNRESOLVED'
        else:
            left, right = expected, observed
            if not ordered and isinstance(left, list) and isinstance(right, list):
                left, right = sorted(left), sorted(right)
            if type(left) is type(right) and left == right:
                status = 'CORRECT'
            elif isinstance(left, list) and isinstance(right, list) and set(right) - set(left):
                status = 'EXTRACTION_FALSE_POSITIVE'
            elif observed is None and expected is not None or isinstance(observed, list) and not observed and expected:
                status = 'MISSING'
            else:
                status = 'INCORRECT'
        result.append({'oracle_key': key, 'expected': expected, 'observed': observed,
                       'status': status, 'rationale': reason or 'Compared explicit native facts and object identity',
                       'fact_refs': refs(evidence),
                       'provenance_available': bool(evidence) and all(f.source.source_lines for f in evidence),
                       'absence_basis': {'complete_committed': complete} if not evidence else None})

    def scalar(key, expected, prefix):
        vals, fs = values(prefix)
        if len(vals) > 1:
            emit(key, expected, vals, fs, 'Conflicting scalar facts retained', unresolved=True)
        else:
            emit(key, expected, vals[0] if vals else None, fs,
                 'A missing inherited value remains unresolved before the resolver' if pending_groups and not fs else '',
                 unresolved=(pending_groups and not fs) or not covered(prefix))

    for key, expected in oracle.items():
        if key in ('hostname', 'timezone', 'ntp_boot_server'):
            prefix = {'hostname': ('system', 'host-name'), 'timezone': ('system', 'time-zone'),
                      'ntp_boot_server': ('system', 'ntp', 'boot-server')}[key]
            scalar(key, expected, prefix)
        elif key == 'ssh':
            for field, value in expected.items():
                if field == 'enabled':
                    fs = under(('system', 'services', 'ssh'))
                    emit('ssh.enabled', value, bool(fs), fs, 'Configured activity, not observed listener state',
                         unresolved=pending_groups and not fs)
                elif field in ('version', 'root_login'):
                    scalar('ssh.' + field, value, ('system', 'services', 'ssh',
                           'protocol-version' if field == 'version' else 'root-login'))
                elif field in ('version_source', 'root_login_source'):
                    fs = under(('system', 'services', 'ssh', 'protocol-version' if field == 'version_source' else 'root-login'))
                    src = fs[0].source if len(fs) == 1 else None
                    actual = src.inherited_from if src and src.source_kind == 'inherited' else 'local' if src else None
                    emit('ssh.' + field, value, actual, fs, 'Source marker produced by the resolver',
                         unresolved=len(fs) != 1)
        elif key in ('telnet_active', 'ftp_active', 'telnet_declared_inactive'):
            service = 'ftp' if key == 'ftp_active' else 'telnet'
            prefix = ('system', 'services', service)
            fs = under(prefix, active=None)
            if key.endswith('declared_inactive'):
                fs = under(prefix, active=False, source=declarations)
                actual = bool(fs)
            else:
                actual = any(f.active for f in fs)
            emit(key, expected, actual, fs, 'Configured active/inactive declaration; no operational inference',
                 unresolved=(not fs and pending_groups) or not covered(prefix))
        elif key in ('ntp_servers', 'inactive_ntp_servers'):
            fs = under(('system', 'ntp', 'server'), active=key == 'ntp_servers')
            actual = sorted({f.path[3] for f in fs if len(f.path) > 3})
            emit(key, expected, actual, fs, 'Address identities and activity preserved', ordered=False,
                 unresolved=not covered(('system', 'ntp')))
        elif key in ('applied_groups', 'unapplied_groups'):
            gs = under(('groups',), source=declarations)
            apps = under(('apply-groups',), source=declarations)
            names = {f.path[1] for f in gs if len(f.path) > 1}
            applied = {f.path[1] for f in apps if len(f.path) > 1}
            actual = sorted(names & applied if key == 'applied_groups' else names - applied)
            emit(key, expected, actual, gs + apps, 'Group metadata retained in declarations; no new expansion', ordered=False)
        elif key in ('syslog_any_info_hosts', 'syslog_hosts'):
            fs = under(('system', 'syslog', 'host'))
            actual = {}
            wrapped = False
            for fact in fs:
                tail = fact.path[4:]
                if tail[:1] == ('contents',):
                    wrapped = True
                    tail = tail[1:]
                if len(tail) == 2 and tail[0] == 'any':
                    actual[fact.path[3]] = tail[1]
            obs = sorted(k for k, severity in actual.items() if severity == 'info') if key == 'syslog_any_info_hosts' else actual
            emit(key, expected, obs, fs,
                 'XML contents container read as native structure; unchanged paths separately checked against audit consumers'
                 if wrapped else 'Explicit facility/severity paths', ordered=False,
                 unresolved=pending_groups or not covered(('system', 'syslog')))
        elif key == 'loopback':
            for identity, fields in expected.items():
                physical, unit = identity.rsplit('.', 1)
                base = ('interfaces', physical, 'unit', unit)
                for field, value in fields.items():
                    name = f'loopback.{identity}.{field}'
                    if field in ('inet', 'inet6'):
                        prefix = base + ('family', field, 'address')
                        vals, fs = values(prefix)
                        emit(name, value, vals, fs, 'Physical interface/unit/family/address identities', ordered=False,
                             unresolved=not covered(prefix))
                    elif field in ('input_filter', 'input_filters'):
                        wanted = {'inet': value} if field == 'input_filter' else value
                        for family, target in wanted.items():
                            prefix = base + ('family', family, 'filter', 'input')
                            vals, fs = values(prefix)
                            emit(name if field == 'input_filter' else name + '.' + family, target,
                                 vals[0] if len(vals) == 1 else None if not vals else vals, fs,
                                 'Only an actual attachment path establishes a binding', unresolved=not covered(prefix))
                    elif field == 'scope':
                        fs = [f for f in facts if f.active and len(f.path) == 4 and
                              f.path[:1] == ('routing-instances',) and f.path[2:] == ('interface', identity)]
                        scopes = sorted({f.path[1] for f in fs})
                        emit(name, value, scopes[0] if len(scopes) == 1 else 'default' if not scopes else scopes,
                             fs, 'Explicit interface-to-instance membership; default requires complete inventory',
                             unresolved=not covered(('routing-instances',)) or len(scopes) > 1)
        elif key == 'routing_instances':
            for name, fields in expected.items():
                for field, value in fields.items():
                    prefix = ('routing-instances', name, 'instance-type' if field == 'type' else 'interface')
                    vals, fs = values(prefix)
                    actual = vals[0] if field == 'type' and len(vals) == 1 else vals
                    emit(f'{key}.{name}.{field}', value, actual, fs, ordered=False, unresolved=not covered(prefix))
        elif key == 'firewall_filters':
            for family, filters in expected.items():
                for name, terms in filters.items():
                    fs = under(('firewall', 'family', family, 'filter', name))
                    order = list(dict.fromkeys(f.path[6] for f in fs if len(f.path) > 6 and f.path[5] == 'term'))
                    emit(f'{key}.{family}.{name}', terms, order, fs, 'Term order retained; definition is distinct from attachment')
        elif key == 'bgp_neighbors':
            for peer in expected:
                group, address = peer['group'], peer['address']
                base = ('protocols', 'bgp', 'group', group, 'neighbor', address)
                fs = under(base)
                for field, value in peer.items():
                    name = f'{key}[{group}/{address}].{field}'
                    if field in ('address', 'group'):
                        emit(name, value, (address if field == 'address' else group) if fs else None, fs)
                    elif field == 'type':
                        vals, local = values(base + ('type',))
                        emit(name, value, vals[0] if len(vals) == 1 else None, local,
                             'Group-to-peer inheritance is not materialized at this stage; adapter does not resolve it',
                             unresolved=len(vals) != 1)
                    else:
                        local = under(base + ('authentication-key',))
                        if local:
                            actual = True if field == 'authentication_key_present' else 'neighbor'
                            emit(name, value, actual, local, 'Direct neighbor key declaration only')
                        else:
                            emit(name, value, None, fs, 'Effective group/protocol key resolution belongs to audit; not synthesized here',
                                 unresolved=True)
        elif key == 'snmp_communities':
            communities = {}
            for fact in under(('snmp', 'community')):
                if len(fact.path) >= 3:
                    communities.setdefault(fact.path[2], []).append(fact)
            for index, community in enumerate(expected):
                label = community['label'].lower()
                candidates = []
                for identity, fs in communities.items():
                    common = any(f.annotations.get('common_name_match') is True for f in fs)
                    common = common or identity.lower() in {'public', 'private', 'admin', 'monitor', 'security'}
                    if ('public' in label and common) or ('public' not in label and not common):
                        candidates.append((identity, fs))
                # Labels aren't actual object identifiers. Attribute checks are allowed
                # only when the documented common/other class identifies one object.
                emit(f'{key}[{index}].label', community['label'], None, reason='Descriptive oracle label is not an exact object name', nc=True)
                for field, value in community.items():
                    if field == 'label':
                        continue
                    if len(candidates) != 1:
                        emit(f'{key}[{index}].{field}', value, None, reason='Community identity is ambiguous', nc=True)
                        continue
                    identity, fs = candidates[0]
                    native = 'authorization' if field == 'authorization' else 'client-list-name'
                    vals, selected = values(('snmp', 'community', identity, native))
                    emit(f'{key}[{index}].{field}', value, vals[0] if len(vals) == 1 else None if not vals else vals,
                         selected or fs, 'Unique common/other object class; no positional or value-based matching',
                         unresolved=not covered(('snmp', 'community')))
        elif key == 'snmp_client_lists':
            for name, fields in expected.items():
                fs = under(('snmp', 'client-list', name))
                for field, value in fields.items():
                    tails = [f.path[3:] for f in fs]
                    # XML list-node keys are read as structural data, not rewritten.
                    tails = [p[1:] if p[:1] == ('client-address-list',) else p for p in tails]
                    if field == 'default':
                        candidates = [p[1] for p in tails if len(p) == 2 and p[0] == 'default']
                        actual = candidates[0] if len(candidates) == 1 else None
                    else:
                        actual = sorted({p[0] for p in tails if len(p) == 1 and p[0] != 'default'})
                    emit(f'{key}.{name}.{field}', value, actual, fs,
                         'Native list-node values preserved; canonical audit compatibility checked separately', ordered=False)
        else:
            raise ValueError('Unmapped semantic oracle field: ' + key)
    return result


def consumer_compatibility(document):
    """Detect representational contract gaps without repairing the facts."""
    gaps = []
    for index, fact in enumerate(document.facts):
        p = fact.path
        if p[:2] == ('system', 'syslog') and 'contents' in p or p[:2] == ('snmp', 'client-list') and 'client-address-list' in p:
            gaps.append({'json_pointer': f'/facts/{index}/path', 'path': list(p),
                         'source': fact.source.model_dump(mode='json'),
                         'status': 'NONCANONICAL_FOR_AUDIT_CONSUMER',
                         'note': 'Native XML wrapper retained; consumer queries use a different path. No conversion performed.'})
    return gaps
