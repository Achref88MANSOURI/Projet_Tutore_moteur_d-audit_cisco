"""CIS SNMP predicates over resolved configuration and typed observations."""
from schemas.operational_evidence_v1 import CommandTarget, EvidenceNeed
from .ios_services import ServiceAssessment as SNMPAssessment

from ..models import AuditStatus as S
from ..resolvers.acl_references import ACLReference, matching_definitions
from ..resolvers.snmp import privacy, pseudonym


def users(raw, context):
    inv = context.snmp
    sources = inv.sources('show snmp user', 'show snmp engineid')
    base = ['system', 'snmp', 'users']
    def result(status, detail, paths=None):
        used = sources
        if (status == S.NEEDS_REVIEW and inv.agent_conflict()) or status == S.NOT_APPLICABLE:
            used += inv.agent_sources()
        return SNMPAssessment((status, paths or base, detail), used,
                              _need('1.5.10', 'SOURCE_CONFLICT') if status == S.NEEDS_REVIEW and
                              (conflicts or engine_conflict or inv.agent_conflict() or complete and missing) else None)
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
    if (inv.agent() is False and not observed and not configured and not any(g.get('version') == 'v3'
            for g in inv.configuration.get('groups') or ()) and context.qualifies(family='snmp_activity')):
        return result(S.NOT_APPLICABLE, 'The agent is observed disabled and no configured SNMPv3 target contradicts that inapplicability; persistent user deletion is not asserted')
    return result(S.NEEDS_REVIEW, 'A qualified complete user inventory with explicit privacy algorithms and consistent identities is required; a priv group alone does not prove AES')


def _need(cid, reason, *fields, command=None):
    return EvidenceNeed(controls=(cid,), reason_code=reason, required_fields=fields,
                        target=CommandTarget(command=command) if command else None)


def evaluate(raw, cid, context, configured):
    inv = context.snmp
    declared = inv.context
    agent = inv.agent_sources()
    sources = ()
    def result(status, detail, paths=None, need=None, identified=False):
        return SNMPAssessment((status, paths or [], detail), tuple(dict.fromkeys(sources)), need, identified)

    def blocked(detail, code='SOURCE_CONFLICT', paths=None, identified=False):
        return result(S.NEEDS_REVIEW, detail, paths, _need(cid, code), identified)

    def request(command, field, detail, paths=None):
        return result(S.NEEDS_REVIEW, detail, paths,
                      _need(cid, 'CAPTURE_REQUIRED', field, command=command))

    if cid in ('1.5.1', '1.5.7'):
        required = declared.snmp_required
        notify = declared.snmp_notifications_required
        if required is False and notify is True:
            return result(S.NEEDS_REVIEW, 'Conflicting declarations: SNMP includes notifications. Clarify both answers.',
                          need=_need(cid, 'CONTEXT_REQUIRED', 'snmp_required', 'snmp_notifications_required'))
        if cid == '1.5.1':
            if required is True or notify is True:
                detail = ('SNMP is declared required' if required else
                          'Required notifications imply a global SNMP need (not explicitly declared)')
                return result(S.NOT_APPLICABLE, detail + '; the conditional disable-unused-SNMP requirement has no target')
            if required is None:
                return result(S.NEEDS_REVIEW, 'Business need for SNMP is unknown, including when the agent is disabled; counters cannot establish business usage',
                              need=_need(cid, 'CONTEXT_REQUIRED', 'snmp_required'))
        elif notify is False:
            return result(S.NOT_APPLICABLE, 'SNMP notifications are declared unnecessary, independently of polling requirements')
        elif notify is None:
            return result(S.NEEDS_REVIEW, 'Declare whether SNMP notifications are needed. Recipient authorization requires a separate policy.',
                          need=_need(cid, 'CONTEXT_REQUIRED', 'snmp_notifications_required'))

    if not inv.platform_ok:
        sources = inv.sources('show version')
        return blocked('Operational SNMP scope is not qualified for Cisco IOS 15',
                       'SOURCE_CONFLICT' if sources else 'EVIDENCE_INSUFFICIENT')
    if cid == '1.5.10':
        return configured()
    if cid in ('1.5.1', '1.5.6', '1.5.7', '1.5.8') and inv.agent_conflict():
        sources = agent
        return blocked('SNMP agent observations or configured activation contradict one another.',
                       paths=['system', 'snmp'] if inv.configuration else [])
    if cid == '1.5.1':
        sources = agent
        if inv.agent() is None:
            if any('CONFLICTING_OUTPUTS' in c.diagnostics and c.target.command == 'show snmp'
                   for c in inv.captures):
                sources = inv.sources('show snmp')
                return blocked('Conflicting agent captures. Retain one consistent observation.')
            return request('show snmp', 'snmp_agent_enabled',
                           'SNMP is declared unnecessary, but the operational agent state is unknown')
        return result(S.FAIL if inv.agent() else S.PASS, 'SNMP is declared unnecessary; the qualified agent observation is ' + ('enabled' if inv.agent() else 'disabled'))
    if cid == '1.5.7' and (inv.agent() is False or inv.configuration.get('enabled') is False):
        sources = agent
        return blocked('Notifications are required but SNMP is disabled. Reconcile the service state before assessing the destination.',
                       'EVIDENCE_INSUFFICIENT', ['system', 'snmp', 'enabled'] if not agent else [])
    if cid in ('1.5.4', '1.5.8'):
        existing = configured()
        sources = agent if cid == '1.5.8' else ()
        if existing[0] == S.NEEDS_REVIEW:
            return blocked(existing[2], 'EVIDENCE_INSUFFICIENT', existing[1])
        if cid == '1.5.8' and inv.agent() is False:
            return result(S.NOT_APPLICABLE, 'SNMP is observed disabled. Trap definitions may persist.')
        return SNMPAssessment(existing, sources)

    status, paths, detail = existing = configured()
    if cid in ('1.5.2', '1.5.3'):
        command = 'show snmp community'
        rows = inv.rows(command, 'communities')
        category = 'private' if cid == '1.5.2' else 'public'
        witness = any(r.category == category for r in rows)
        if rows:
            sources = inv.sources(command)
        if status == S.FAIL and inv.complete(command) and not witness:
            return blocked('Configured forbidden category contradicts the qualified inventory. Values withheld.', paths=paths)
        if witness or status == S.FAIL:
            if not witness:
                sources = ()
            return result(S.FAIL, 'A forbidden community category is explicitly present; community values withheld', paths)
        if rows and inv.complete(command):
            return result(S.PASS, 'The forbidden category is absent from the qualified complete operational inventory; values withheld')
        if inv.agent() is False and not inv.agent_conflict():
            sources = tuple(dict.fromkeys(sources + agent))
            return blocked('Agent disabled. Persistent community absence cannot be established from this reply.',
                           'INVENTORY_INCOMPLETE', paths)
        return request(command, 'communities', 'Supply a complete community inventory. Configuration alone may omit implicit entries.', paths)

    command = {'1.5.5': 'show snmp community', '1.5.6': 'show snmp group',
               '1.5.7': 'show snmp host', '1.5.9': 'show snmp group'}[cid]
    c = inv.capture(command)
    sources = inv.sources(command)
    if cid == '1.5.6':
        sources += agent
        if inv.rows('show snmp community', 'communities'):
            sources += inv.sources('show snmp community')
        if inv.agent() is False:
            sources = agent
            return result(S.NOT_APPLICABLE, 'SNMP is observed disabled. Persistent ACLs may remain.')
    if cid == '1.5.5' and inv.agent() is False and not inv.rows(command, 'communities'):
        if status == S.NEEDS_REVIEW:
            sources = agent
            return blocked('Persistent community ACL coverage remains incomplete while the agent is disabled.',
                           'INVENTORY_INCOMPLETE', paths)
        return SNMPAssessment(existing)
    repeated = c is None and bool(inv.sources(command))
    if repeated or c and (c.diagnostics or c.result.status in ('INVALID', 'UNSUPPORTED')):
        if status == S.FAIL and cid == '1.5.5':
            return SNMPAssessment(existing)
        field = {'1.5.5': 'communities', '1.5.6': 'groups', '1.5.7': 'hosts', '1.5.9': 'groups'}[cid]
        return request(command, field, 'Replace the unusable or repeated operational capture.', paths)
    if cid == '1.5.5':
        rows = inv.rows(command, 'communities')
        if any(r.state == 'active' and r.acl.state == 'absent' for r in rows):
            return result(S.FAIL, 'An observed community explicitly has no source ACL restriction')
        if status == S.FAIL:
            return SNMPAssessment(existing)  # Uncorrelated rows cannot erase a configured violation.
        if rows:
            resolved = [_definition(raw, r.acl) for r in rows]
            if all(resolved) and inv.complete(command) and context.qualifies(family='acl_definitions'):
                return result(S.PASS, 'Every operational community ACL resolves to a unique populated configured definition; authorized source policy is not certified', [p for hit in resolved for p in hit])
            return blocked('Operational community-to-ACL coverage or definitions remain unresolved',
                           'INVENTORY_INCOMPLETE', paths, identified=True)
    elif cid == '1.5.6':
        rows = (*inv.rows('show snmp group', 'groups'), *inv.rows('show snmp community', 'communities'))
        resolved = [hit for row in rows if row.state == 'active' for hit in [_definition(raw, row.acl)] if hit]
        if resolved and context.qualifies(family='acl_definitions'):
            return result(S.PASS, 'A populated configured ACL is explicitly associated with operational SNMP; suitability of the authorized management policy requires review', [p for hit in resolved for p in hit])
    elif cid == '1.5.7':
        from .cis_relations import literal_remote
        rows = inv.rows(command, 'hosts')
        if inv.host_conflict():
            return blocked('Configured notification endpoint properties contradict the operational inventory.', paths=paths)
        if any(literal_remote(raw, h.destination) and h.identity_present and h.version != 'unknown'
               and (h.version != '3' or h.security_level != 'unknown') for h in rows):
            return result(S.PASS, 'A traps/informs destination and version are operationally observed; authorization, reachability and delivery are not certified')
        if inv.complete(command):
            return blocked('The complete notification inventory does not establish a qualifying destination.',
                           'EVIDENCE_INSUFFICIENT', paths)
        if c or status != S.PASS:
            return request(command, 'hosts', 'No qualified operational notification destination is established', paths)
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
            return blocked('Configured and observed SNMPv3 group security levels contradict one another', paths=paths)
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
