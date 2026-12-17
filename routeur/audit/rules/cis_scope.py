"""Configuration proof boundaries shared by Level 1 evaluators.

Only normalized values are inspected. A partial inventory may prove a negative
witness, but cannot prove a universal positive or the absence of a target.
"""
from ..models import AuditStatus as S
import re

UNIVERSAL = frozenset({
    '1.1.4', '1.1.5', '1.1.6', '1.2.1', '1.2.2', '1.2.5',
    '1.2.8', '1.2.9', '1.2.10', '1.4.3', '1.5.2', '1.5.3',
    '1.5.4', '1.5.5',
})

LINE_TARGETS = {
    '1.1.4': 'con', '1.1.5': 'tty', '1.1.6': 'vty', '1.2.2': 'vty',
    '1.2.3': 'aux', '1.2.5': 'vty', '1.2.6': 'aux', '1.2.7': 'con',
    '1.2.8': 'tty', '1.2.9': 'vty', '1.2.10': 'vty', '1.2.11': 'aux',
}


def target_lines(raw,kind):
    """Validate normalized native identities; never infer a device inventory."""
    system=dict.get(raw,'system') or {}
    management=dict.get(system,'management') or {}
    result=[]
    for i,line in enumerate(dict.get(management,'lines') or []):
        name=line.get('name') or ''
        match=re.fullmatch(r'(con|console|aux|tty|vty) ([0-9]+)(?: ([0-9]+))?',name)
        if not match or match[1] not in ({'con','console'} if kind=='con' else {kind}):continue
        if kind in ('con','aux'):
            if match[2]!='0' or match[3] is not None:continue
        else:
            first=match[2].lstrip('0') or '0';last=(match[3] or match[2]).lstrip('0') or '0'
            if (len(first),first)>(len(last),last):continue
        result.append((i,line))
    return result


def applicability(control_id, raw, context, status):
    """Classify Level-1 scope independently from compliance.

    A known IOS/IOS-XE global benchmark scope is applicable even when its
    predicate is indeterminate. Hardware-backed line targets remain unknown
    when they are not observed. SNMP community controls can be not applicable
    only after a qualified negative community inventory.
    """
    if status == S.NOT_APPLICABLE:
        return 'NOT_APPLICABLE'
    if control_id in ('1.1.5', '1.2.8') and getattr(context, 'tty', None) is not None:
        if context.tty.conflict:
            return 'APPLICABILITY_UNKNOWN'
        if context.tty.terminals:
            return 'APPLICABLE'
    if control_id in LINE_TARGETS:
        return ('APPLICABLE' if target_lines(raw, LINE_TARGETS[control_id])
                else 'APPLICABILITY_UNKNOWN')
    if control_id == '1.5.1':
        if getattr(context, 'snmp', None) is not None and context.snmp.context.snmp_required is False and (
                context.snmp.context.snmp_notifications_required is not True):
            return 'APPLICABLE'
        return 'APPLICABILITY_UNKNOWN'
    if control_id == '1.5.7' and getattr(context, 'snmp', None) is not None:
        declared = context.snmp.context
        if declared.snmp_notifications_required is True and declared.snmp_required is not False:
            return 'APPLICABLE'
        return 'APPLICABILITY_UNKNOWN'
    if control_id == '1.5.10':
        if getattr(context, 'snmp', None) is not None and context.snmp.rows('show snmp user', 'users'):
            return 'APPLICABLE'
        users=((raw.get('system') or {}).get('snmp') or {}).get('users') or []
        return ('APPLICABLE' if any(user.get('version') == '3' for user in users)
                else 'APPLICABILITY_UNKNOWN')
    if control_id == '3.1.4' and status == S.NEEDS_REVIEW:
        # The configuration exposes per-interface uRPF mode, not the business
        # classification "external or high risk" used by this control.
        return 'APPLICABILITY_UNKNOWN'
    if control_id in ('1.5.2','1.5.3','1.5.4') and status in (S.PASS, S.FAIL):
        # These prohibitions can be satisfied by a qualified empty inventory.
        return 'APPLICABLE'
    if control_id in ('1.5.6', '1.5.7', '1.5.8'):
        from .cis_relations import snmp_usage
        return 'APPLICABLE' if snmp_usage(raw, context) == 'in_use' else 'APPLICABILITY_UNKNOWN'
    if control_id.startswith('1.5.'):
        snmp=((raw.get('system') or {}).get('snmp') or {})
        observed=any(snmp.get(field) for field in
                     ('communities','groups','users','hosts','views','trap_config'))
        if observed or snmp.get('enabled') is True:
            return 'APPLICABLE'
        effective=context if hasattr(context,'qualifies') else None
        if control_id == '1.5.5' and effective and effective.qualifies(family='snmp_communities'):
            return 'NOT_APPLICABLE'
        return 'APPLICABILITY_UNKNOWN'
    return ('APPLICABLE' if getattr(context,'platform_family',None) in ('ios','iosxe')
            else 'APPLICABILITY_UNKNOWN')


def line_gap(raw, evidence, kind, prop, name):
    """A rejected last rewrite for this segment cannot prove its property."""
    from ..configuration_facts import relevant_coverage_gap
    from ..resolvers.effective_configuration import configuration_evidence
    family = f'line_{kind}_{prop}_subject:{name}'
    return relevant_coverage_gap(raw, configuration_evidence(evidence), family)


def before(control_id, raw, evidence=None):
    system = raw.get('system') or {}
    parts = ['system', 'management', 'lines']
    if control_id in LINE_TARGETS:
        target = LINE_TARGETS[control_id]
        observed = target_lines(raw,target)
        if not observed:
            if target == 'tty':
                lines = (system.get('management') or {}).get('lines') or []
                absolute = [(i, item) for i, item in enumerate(lines) if re.fullmatch(r'[0-9]+(?: [0-9]+)?', item['name'])]
                if absolute:
                    prop = 'idle_timeout_seconds' if control_id == '1.2.8' else 'authentication'
                    paths = [parts + [str(i), key] for i, item in absolute for key in ('name', prop)
                             if item.get(key) is not None]
                    return S.NEEDS_REVIEW,paths,'Absolute line numbers are configured; show line or hardware inventory is needed to identify TTY targets'
            return S.NEEDS_REVIEW, parts, 'No observed target line; absence and inapplicability are not established'
        violations = []
        for index, line in observed:
            # Keep collective VTY evidence contextual; no unique responsibility
            # is inferred from a collection's JSON Pointer.
            if control_id in ('1.1.4', '1.1.5', '1.1.6'):
                method = (line.get('authentication') or {}).get('method')
                if method is not None and method != 'aaa':
                    if not line_gap(raw, evidence, target, 'auth', line['name']):
                        violations.append(parts + [str(index), 'authentication', 'method'])
            if control_id in ('1.2.6', '1.2.7', '1.2.8', '1.2.9', '1.2.10'):
                timeout = line.get('idle_timeout_seconds')
                if timeout is not None and (timeout == 0 or timeout > 600):
                    if not line_gap(raw, evidence, target, 'timeout', line['name']):
                        violations.append(parts + [str(index), 'idle_timeout_seconds'])
        if violations:
            detail = ('Observed management lines explicitly use non-AAA authentication' if control_id.startswith('1.1.')
                      else 'Observed management lines explicitly disable the idle timeout or exceed 600 seconds')
            return S.FAIL, violations, detail
    if control_id in ('1.2.1', '1.4.3'):
        users = (system.get('aaa') or {}).get('local_users') or []
        violations = []
        for index, user in enumerate(users):
            path = ['system', 'aaa', 'local_users', str(index)]
            if control_id == '1.2.1':
                privilege = user.get('privilege_level')
                if privilege is not None and privilege != 1:
                    violations.append(path + ['privilege_level'])
            else:
                category = (user.get('credential_type') or '').partition(':')[0]
                if category == 'password' or user.get('nopassword') is True or user.get('credential_configured') is False:
                    key = 'credential_type' if category == 'password' else 'nopassword' if user.get('nopassword') is True else 'credential_configured'
                    violations.append(path + [key])
        if violations:
            detail = ('Observed local users have explicit privilege different from 1' if control_id == '1.2.1'
                      else 'Observed local users explicitly lack a secret credential')
            return S.FAIL, violations, detail
    if control_id == '1.5.4':
        paths = [['system', 'snmp', 'communities', str(index), 'access']
                 for index, community in enumerate((system.get('snmp') or {}).get('communities') or [])
                 if community.get('access') == 'rw']
        if paths:
            return S.FAIL, paths, 'RW communities found (community strings redacted)'
    return None


def after(control_id, result, *, raw=None, evidence=None):
    status, parts, detail = result
    scalar_family = {
        '1.1.1': 'aaa_enabled', '1.4.2': 'password_encryption',
        '2.1.1.1.4': 'ssh_timeout', '2.1.1.1.5': 'ssh_authentication_retries',
        '2.1.1.2': 'ssh_version', '2.1.2': 'cdp_global',
        '2.1.4': 'dhcp_service', '2.1.5': 'identd',
        '2.1.6': 'tcp_keepalives_in', '2.1.7': 'tcp_keepalives_out',
        '2.1.8': 'classic_pad', '2.2.1': 'logging_enabled',
        '2.2.3': 'logging_console', '2.2.5': 'logging_trap',
        '2.3.1.1': 'ntp_authenticate',
    }.get(control_id)
    if status in (S.PASS, S.FAIL) and scalar_family and raw is not None:
        from ..configuration_facts import relevant_coverage_gap
        from ..resolvers.effective_configuration import configuration_evidence
        if relevant_coverage_gap(raw, configuration_evidence(evidence), scalar_family + '_effective'):
            return S.NEEDS_REVIEW, parts, (
                'The last relevant configuration command is unresolved; the previous value cannot establish this verdict. ' + detail)
    family={'1.1.2':'aaa_login','1.1.3':'aaa_enable','1.2.1':'local_users','1.4.3':'local_users',
            '1.5.4':'snmp_communities','1.5.7':'snmp_hosts','1.5.8':'snmp_notifications','2.2.4':'logging_destinations','2.2.7':'logging_source',
            '2.3.2':'ntp_servers'}.get(control_id)
    if status == S.PASS and control_id in ('1.1.2','1.1.3','1.1.4','1.1.6','1.1.7','1.1.8','1.1.9','1.1.10','1.1.11') and raw is not None:
        from ..configuration_facts import relevant_coverage_gap
        from ..resolvers.effective_configuration import configuration_evidence
        if any(relevant_coverage_gap(raw, configuration_evidence(evidence), item) for item in ('aaa_members', 'aaa_servers')):
            return S.NEEDS_REVIEW, parts, 'AAA server or group membership coverage is incomplete; the declared dependency chain is not fully established. ' + detail
    if control_id in LINE_TARGETS:
        # Coverage is property-specific: unrelated ACL syntax must not revoke
        # an explicit AUX no-exec/input-none fact. EXEC has no coverage family.
        prop=('auth' if control_id.startswith('1.1.') else
              'timeout' if control_id in ('1.2.6','1.2.7','1.2.8','1.2.9','1.2.10') else
              'transport' if control_id in ('1.2.2','1.2.11') else
              'acl' if control_id=='1.2.5' else None)
        family=f'line_{LINE_TARGETS[control_id]}_{prop}_effective' if prop and prop != 'acl' else f'line_{LINE_TARGETS[control_id]}_{prop}' if prop else None
    if status == S.PASS and family is not None and raw is not None:
        from ..configuration_facts import relevant_coverage_gap
        from ..resolvers.effective_configuration import configuration_evidence
        if relevant_coverage_gap(raw,configuration_evidence(evidence),family):
            return S.NEEDS_REVIEW,parts,'Relevant configuration command coverage is incomplete; an unrecognized or semantically unresolved command prevents a positive claim. '+detail
    if control_id in ('1.1.5', '1.2.8') and status == S.PASS:
        return S.NEEDS_REVIEW, parts, (
            'Observed TTY ranges satisfy the configured predicate, but a complete running-config does not establish the physical TTY inventory; '
            'hardware inventory or show line evidence is required for a universal positive result. ' + detail)
    if control_id in UNIVERSAL and status == S.PASS:
        from ..resolvers.effective_configuration import effective_context
        context=effective_context(evidence)
        if context is not None and context.qualifies(family=family):
            return result
        return S.NEEDS_REVIEW, parts, ('Observed values satisfy the configured predicate, but the complete target inventory is unknown; '
                                      'a universal PASS is not established. ' + detail)
    return result
