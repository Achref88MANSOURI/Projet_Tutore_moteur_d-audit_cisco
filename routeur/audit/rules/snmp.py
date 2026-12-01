"""CIS SNMP predicates over resolved configuration and typed observations."""
from dataclasses import dataclass

from ..models import AuditStatus as S
from ..resolvers.acl_references import ACLReference, matching_definitions
from ..resolvers.snmp import privacy, pseudonym


@dataclass(frozen=True)
class SNMPAssessment:
    result: tuple
    sources: tuple[str, ...] = ()


def users(raw, context):
    inv = context.snmp
    sources = inv.sources('show snmp user', 'show snmp engineid', 'show snmp')
    base = ['system', 'snmp', 'users']
    def result(status, detail, paths=None):
        return SNMPAssessment((status, paths or base, detail), sources)
    if not inv.platform_ok:
        return result(S.NEEDS_REVIEW, 'SNMP operational evidence is not qualified for the IOS 15 benchmark scope')
    observed = inv.rows('show snmp user', 'users')
    configured = [(i, u) for i, u in enumerate(inv.configuration.get('users') or ()) if u.get('version') == '3']
    conflicts = inv.user_conflicts()
    complete = inv.complete('show snmp user')
    missing = {pseudonym(u['username']) for _, u in configured} - {u.user_id for u in observed}
    engine_capture = inv.capture('show snmp engineid')
    engine_conflict = bool(engine_capture and engine_capture.diagnostics)
    if engine_capture and not engine_capture.diagnostics:
        local = engine_capture.result.value('local_engine')
        declared = inv.configuration.get('engine_id')
        engine_conflict |= bool(local and declared and local != str(declared).upper())
    weak = [u for u in observed if u.engine_id and u.privacy_protocol in ('DES', '3DES', 'NONE')
            and (u.user_id, u.engine_id) not in conflicts]
    weak_config = [base + [str(i), 'privacy_algorithm'] for i, u in configured
                   if privacy(u.get('privacy_algorithm') or 'NONE') in ('DES', '3DES', 'NONE')
                   and not any(uid == pseudonym(u['username']) for uid, _ in conflicts)
                   and not (complete and pseudonym(u['username']) in missing)]
    if weak or weak_config:
        return result(S.FAIL, 'An independently established SNMPv3 user lacks AES128-or-stronger privacy; credentials withheld', weak_config)
    if conflicts or engine_conflict or inv.agent_conflict() or complete and missing:
        return result(S.NEEDS_REVIEW, 'SNMP user identity, engine, privacy, or inventory contradicts the configured declarations')
    if (complete and observed and context.qualifies(family='snmp_users') and
            all(u.engine_id and u.group_id and u.state != 'unknown' and
                u.privacy_protocol in ('AES128', 'AES192', 'AES256') for u in observed)):
        return result(S.PASS, 'Every user in the qualified complete SNMP user inventory uses AES128 or stronger; local and remote engines are retained')
    if (inv.agent() is False and not configured and not any(g.get('version') == 'v3'
            for g in inv.configuration.get('groups') or ()) and context.qualifies(family='snmp_activity')):
        return result(S.NOT_APPLICABLE, 'The agent is observed disabled and no configured SNMPv3 target contradicts that inapplicability; persistent user deletion is not asserted')
    return result(S.NEEDS_REVIEW, 'A qualified complete user inventory with explicit privacy algorithms and consistent identities is required; a priv group alone does not prove AES')


def evaluate(raw, cid, context, configured):
    inv = context.snmp
    if cid == '1.5.10':
        # Reuse the public evaluator entry point, which delegates to users().
        return configured()
    if cid == '1.5.8':
        # Agent state may determine applicability; trap types remain configured facts.
        return SNMPAssessment(configured(), inv.sources('show snmp'))
    command = {'1.5.1': 'show snmp', '1.5.2': 'show snmp community', '1.5.3': 'show snmp community',
               '1.5.5': 'show snmp community', '1.5.6': 'show snmp group',
               '1.5.7': 'show snmp host', '1.5.9': 'show snmp group'}.get(cid)
    if not command:
        return configured()  # RW permissions and trap declarations remain configuration predicates.
    extra_sources = ['show snmp'] if cid in ('1.5.2', '1.5.3', '1.5.6', '1.5.7') else []
    if cid == '1.5.6':
        extra_sources.append('show snmp community')
    sources = inv.sources(command, *extra_sources)
    def result(status, detail, paths=None):
        return SNMPAssessment((status, paths or [], detail), sources)
    if not inv.platform_ok:
        return result(S.NEEDS_REVIEW, 'Operational SNMP scope is not qualified for Cisco IOS 15')
    if cid == '1.5.1':
        required = inv.context.snmp_required
        if required is True:
            return result(S.NOT_APPLICABLE, 'SNMP is declared required; the conditional disable-unused-SNMP requirement has no target')
        if required is None:
            return result(S.NEEDS_REVIEW, 'Business need for SNMP is unknown, including when the agent is disabled; counters cannot establish business usage')
        if inv.agent_conflict():
            return result(S.NEEDS_REVIEW, 'Configured and observed SNMP agent states contradict one another')
        if inv.agent() is None:
            return result(S.NEEDS_REVIEW, 'SNMP is declared unnecessary, but the operational agent state is unknown')
        return result(S.FAIL if inv.agent() else S.PASS, 'SNMP is declared unnecessary; the qualified agent observation is ' + ('enabled' if inv.agent() else 'disabled'))
    if cid == '1.5.7':
        required = inv.context.snmp_notifications_required
        if required is False:
            return result(S.NOT_APPLICABLE, 'SNMP notifications are declared unnecessary, independently of polling requirements')
        if required is None:
            return result(S.NEEDS_REVIEW, 'The need for SNMP notifications and the authorized destination policy must be declared separately from SNMP polling')
    existing = configured()
    status, paths, detail = existing
    c = inv.capture(command)
    repeated = c is None and any(item.target.command == command for item in inv.captures)
    if repeated or c and (c.diagnostics or c.result.status in ('INVALID', 'UNSUPPORTED')):
        return result(S.NEEDS_REVIEW if status == S.PASS else status,
                      'The supplied operational capture is unusable. ' + detail, paths)
    if cid in ('1.5.2', '1.5.3'):
        category = 'private' if cid == '1.5.2' else 'public'
        rows = inv.rows(command, 'communities')
        witness = any(r.category == category and r.state == 'active' for r in rows)
        if status == S.FAIL and inv.complete(command) and not any(r.category == category for r in rows):
            return result(S.NEEDS_REVIEW, 'Configured forbidden-community presence contradicts the complete operational inventory; values withheld', paths)
        if witness or status == S.FAIL:
            return result(S.FAIL, 'A forbidden community category is explicitly present; community values withheld', paths)
        if inv.complete(command) and rows and not any(r.category == category for r in rows):
            return result(S.PASS, 'The forbidden category is absent from the qualified complete operational inventory; values withheld')
        if c:
            return result(S.NEEDS_REVIEW, 'The operational community inventory does not qualify forbidden-category absence', paths)
        if inv.agent() is False and not inv.agent_conflict() and context.qualifies(family='snmp_activity'):
            return result(S.PASS, 'The SNMP agent is explicitly observed disabled; no active forbidden community access is established')
        return result(S.NEEDS_REVIEW, 'Operational community inventory is required to cover implicit communities not necessarily visible in running-config', paths)
    elif cid == '1.5.5':
        rows = inv.rows(command, 'communities')
        if any(r.state == 'active' and r.acl.state == 'absent' for r in rows):
            return result(S.FAIL, 'An observed community explicitly has no source ACL restriction')
        if status == S.FAIL:
            return result(status, detail, paths)  # Uncorrelated show rows cannot erase a configured violation.
        if rows:
            resolved = [_definition(raw, r.acl) for r in rows]
            if all(resolved) and inv.complete(command) and context.qualifies(family='acl_definitions'):
                return result(S.PASS, 'Every operational community ACL resolves to a unique populated configured definition; authorized source policy is not certified', [p for hit in resolved for p in hit])
            if status == S.PASS:
                return result(S.NEEDS_REVIEW, 'Operational community-to-ACL coverage or definitions remain unresolved', paths)
    elif cid == '1.5.6':
        rows = (*inv.rows('show snmp group', 'groups'), *inv.rows('show snmp community', 'communities'))
        resolved = [hit for row in rows if row.state == 'active' for hit in [_definition(raw, row.acl)] if hit]
        if resolved and context.qualifies(family='acl_definitions'):
            return result(S.PASS, 'A populated configured ACL is explicitly associated with operational SNMP; suitability of the authorized management policy requires review', [p for hit in resolved for p in hit])
    elif cid == '1.5.7':
        from .cis_relations import literal_remote
        rows = inv.rows(command, 'hosts')
        configured_hosts = inv.configuration.get('hosts') or ()
        if inv.complete(command) and any(not any(h.destination == item.get('destination') and
                h.version == item.get('version') for h in rows) for item in configured_hosts):
            return result(S.NEEDS_REVIEW, 'Configured notification destinations contradict the operational inventory', paths)
        if any(literal_remote(raw, h.destination) and h.identity_present and h.version != 'unknown'
               and (h.version != '3' or h.security_level != 'unknown') for h in rows):
            return result(S.PASS, 'A traps/informs destination and version are operationally observed; authorization, reachability and delivery are not certified')
        if c:
            return result(S.NEEDS_REVIEW, 'No qualified operational notification destination is established', paths)
    elif cid == '1.5.9':
        rows = [g for g in inv.rows(command, 'groups') if g.security_model == 'v3']
        conflicts = inv.group_conflicts()
        if inv.complete(command):
            conflicts.update(pseudonym(g['name']) for g in inv.configuration.get('groups') or ()
                             if g.get('version') == 'v3' and pseudonym(g['name']) not in {r.group_id for r in rows})
        if any(g.security_level in ('auth', 'noauth') and g.group_id not in conflicts for g in rows):
            return result(S.FAIL, 'An operational SNMPv3 group explicitly omits privacy')
        config_weak = [g for g in inv.configuration.get('groups') or () if g.get('version') == 'v3'
                       and g.get('security_level') in ('auth', 'noauth') and pseudonym(g['name']) not in conflicts]
        if config_weak:
            return result(S.FAIL, 'An independently configured SNMPv3 group explicitly omits privacy', paths)
        if conflicts:
            return result(S.NEEDS_REVIEW, 'Configured and observed SNMPv3 group security levels contradict one another', paths)
        if c:
            configured_v3 = {pseudonym(g['name']) for g in inv.configuration.get('groups') or () if g.get('version') == 'v3'}
            if inv.complete(command) and configured_v3 - {g.group_id for g in rows}:
                return result(S.NEEDS_REVIEW, 'Configured SNMPv3 groups are missing from the complete operational inventory', paths)
            if rows and inv.complete(command) and all(g.security_level == 'priv' for g in rows):
                return result(S.PASS, 'Every group in the complete SNMPv3 operational inventory uses priv; user AES is evaluated separately')
            if not rows and inv.complete(command) and not configured_v3 and context.qualifies(family='snmp_groups'):
                return result(S.NOT_APPLICABLE, 'The complete operational group inventory contains no SNMPv3 target')
            return result(S.NEEDS_REVIEW, 'A qualified complete SNMPv3 group security inventory is required', paths)
    return SNMPAssessment(existing, sources)


def _definition(raw, acl):
    if acl.state != 'present':
        return []
    matches = matching_definitions((raw.get('security') or {}).get('acls') or [],
                                   ACLReference('SNMP', acl.name, None, ()))
    if len(matches) == 1 and any(e.get('action') in ('permit', 'deny') for e in matches[0][1].get('entries') or ()):
        return [['security', 'acls', str(matches[0][0]), 'name']]
    return []
