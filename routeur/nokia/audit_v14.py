"""SR OS 25.7 static predicates added to the configuration-only profile."""
from dataclasses import replace
import re

from .core import pointer
from .resolution import (UNOBSERVED, absence, address, check, effective, identity_index, read_effective,
                         not_applicable, read, reference_to, rows)

SSH_EMPTY = 'NOK-HARD-SSH-EMPTY'
AAA_ACCOUNTING = 'NOK-HARD-AAA-ACCOUNTING'
AAA_AUTHORIZATION = 'NOK-HARD-AAA-AUTHORIZATION'
BGP_REJECT = 'NOK-HARD-BGP-DEFAULT-REJECT'
SSH_PATH = ('system', 'security', 'ssh')
USERS = ('system', 'security', 'user-params', 'local-user', 'user')
AUTH_ORDER = ('system', 'security', 'user-params', 'authentication-order', 'order')
REMOTE = ('system', 'security', 'aaa', 'remote-servers')
METHODS = ('radius', 'tacplus', 'ldap', 'local')
FILE_ACCESS = ('console', 'console-port-cli', 'ssh-cli', 'telnet-cli', 'ftp', 'scp-sftp')
ADMIN_ACCESS = FILE_ACCESS + ('bluetooth', 'grpc', 'netconf')
PROFILES = ('system', 'security', 'aaa', 'local-profiles', 'profile')
VPRNS = ('service', 'vprn')
MPLS = ('bgp-ipvpn', 'mpls')
RD_REFERENCE = ('https://documentation.nokia.com/sr/25-7/7750-sr/cli-books/'
                'classic-cli-command-reference/classic-r-commands-retr-3.html')

STIG_RULES = {
    761: ('management', 'Local administrative profile assignment', 'Resolve local administrative profiles',
          'system-security-user-parameters; system-security-aaa'),
    766: ('management', 'Local file access restricted to home', 'Restrict configured local file-access accounts to home',
          'system-security-user-parameters'),
    799: ('management', 'Remote interactive authentication', 'Enable interactive authentication for each configured selected remote method',
          'system-security-aaa'),
    901: ('control', 'MPLS VPRN route distinguisher', 'Configure a valid RD for each active MPLS IP-VPN VPRN',
          'svc-vprn; types-services'),
}
LOCAL_RULES = {
    SSH_EMPTY: ('management', 'SSH empty passwords', 'Disallow empty passwords on the enabled SSH server',
                'system-security-ssh'),
    AAA_ACCOUNTING: ('management', 'Remote AAA accounting', 'Enable accounting for selected configured RADIUS/TACACS+',
                     'system-security-aaa'),
    AAA_AUTHORIZATION: ('management', 'Remote AAA authorization', 'Enable authorization for selected configured RADIUS/TACACS+',
                        'system-security-aaa'),
    BGP_REJECT: ('control', 'Default rejection for eBGP', 'Enable default rejection for import and export on active eBGP peers',
                 'router-bgp; svc-vprn'),
}
LOCAL_REMEDIATION = {
    SSH_EMPTY: 'Set SSH permit-empty-passwords to false.',
    AAA_ACCOUNTING: 'Enable RADIUS accounting and configure the TACACS+ accounting context for methods in use.',
    AAA_AUTHORIZATION: 'Enable RADIUS authorization and configure the TACACS+ authorization context for methods in use.',
    BGP_REJECT: 'Enable eBGP default reject policy for import and export at the effective configuration level.',
}
DEPENDENCIES = {
    761: ('/'.join(USERS), '/'.join(PROFILES)),
    766: ('/'.join(USERS),),
    799: ('/'.join(AUTH_ORDER[:-1]), '/'.join(REMOTE), 'system/security/radius', 'system/security/tacplus',
          'service/vprn/aaa'),
    901: ('service/vprn/admin-state', 'service/vprn/bgp-ipvpn', 'service/vprn/route-distinguisher',
          'service/system/bgp-auto-rd-range'),
    SSH_EMPTY: ('/'.join(SSH_PATH),),
    BGP_REJECT: ('router/bgp', 'router/autonomous-system', 'router/confederation', 'service/vprn/bgp',
                 'service/vprn/autonomous-system', 'service/vprn/confederation', 'service/vprn/admin-state'),
}
DEPENDENCIES[AAA_ACCOUNTING] = DEPENDENCIES[AAA_AUTHORIZATION] = DEPENDENCIES[799]
CONDITIONAL = {
    761: 'No observed local user with a configured administrative method',
    766: 'No observed local user with a configured file-access method',
    AAA_ACCOUNTING: 'No selected and configured RADIUS/TACACS+ method',
    AAA_AUTHORIZATION: 'No selected and configured RADIUS/TACACS+ method',
    901: 'No applicable MPLS IP-VPN VPRN',
    BGP_REJECT: 'No applicable configured eBGP neighbor in the qualified inventory',
}


def resolved(obj, path, parts, valid):
    return read_effective(obj, path, parts, valid=valid)


def boolean(value):
    return type(value) is bool


def admin_state(value):
    return value in ('enable', 'disable')


def with_context(item, *observations):
    item['evidence'] = list(dict.fromkeys(
        item['evidence'] + [pointer(path) for observation in observations for path in observation.paths]
    ))
    item['applicability_evidence'] = [observation.public() for observation in observations]
    return item


def ssh_empty(root, path):
    state = resolved(root, path, SSH_PATH + ('server-admin-state',), admin_state)
    if state.status != 'RESOLVED':
        return check(state, 'Qualified SSH server administrative state')
    if state.value == 'disable':
        return not_applicable(path, 'SSH server is administratively disabled', paths=state.paths)
    permit = resolved(root, path, SSH_PATH + ('permit-empty-passwords',), boolean)
    return with_context(check(permit, False, lambda value: value is False, observed=True), state)


def restricted_files(root, path):
    for user, target in rows(root, path, USERS):
        access = [resolved(user, target, ('access', method), boolean) for method in FILE_ACCESS]
        if any(method.value is True for method in access):
            restriction = resolved(user, target, ('restricted-to-home',), boolean)
            yield with_context(check(restriction, True, bool, observed=True), *access)
        else:
            for method in access:
                if method.status != 'RESOLVED':
                    yield check(method, 'Qualified local file-access methods')


def profile_assignments(root, path):
    index = identity_index(rows(root, path, PROFILES), 'user-profile-name')
    for user, target in rows(root, path, USERS):
        access = [resolved(user, target, ('access', method), boolean) for method in ADMIN_ACCESS]
        if not any(method.value is True for method in access):
            for method in access:
                if method.status != 'RESOLVED':
                    yield check(method, 'Qualified local administrative access methods')
            continue
        membership = read(user, target, ('console', 'member'), valid=valid_membership)
        if membership.status in ('INVALID', 'AMBIGUOUS'):
            yield with_context(check(membership, 'Qualified profile membership'), *access)
        elif not membership.value:
            if membership.status == 'UNKNOWN' and read(user, target, ('user-name',)).value == 'admin':
                implicit = replace(membership, status='UNKNOWN', reason='Built-in admin profile assignment requires confirmation')
                yield with_context(check(implicit, 'Qualified effective admin profile'), *access)
            else:
                yield with_context(absence(target, 'console/member', 'At least one local profile',
                                           paths=membership.paths), *access)
        else:
            for index_in_list, name in enumerate(membership.value):
                ref = replace(membership, value=name, paths=(membership.paths[0] + (index_in_list,),))
                profile = reference_to(ref, index)
                if profile.reason == 'Reference target not observed':
                    result = absence(target, 'console/member', 'Configured local profile exists', paths=profile.paths)
                else:
                    result = check(profile, 'Configured local profile exists', lambda _: True)
                yield with_context(result, *access)


def valid_membership(value):
    return (isinstance(value, list) and len(value) <= 8
            and all(isinstance(name, str) and 1 <= len(name) <= 32 for name in value)
            and len(set(value)) == len(value))


def valid_order(value):
    return (isinstance(value, list) and 1 <= len(value) <= 4
            and all(method in METHODS for method in value) and len(set(value)) == len(value))


def aaa_activation(root, path, method):
    branch = REMOTE + (method,)
    state = resolved(root, path, branch + ('admin-state',), admin_state)
    servers = read(root, path, branch + ('server',), valid=lambda value: isinstance(value, list))
    if state.status != 'RESOLVED':
        return None, state
    if state.value == 'disable':
        return False, state
    if servers.status == 'UNKNOWN' and servers.reason == UNOBSERVED:
        legacy = read(root, path, ('system', 'security', method))
        if legacy.status != 'UNKNOWN':
            return None, replace(legacy, status='UNKNOWN', value=None, reason='Unqualified AAA configuration path')
        return False, servers
    if servers.status != 'RESOLVED':
        return None, servers
    if not servers.value:
        return False, servers
    addresses = [read(server, target, ('address',), valid=lambda value: address(value) is not None)
                 for server, target in rows(root, path, branch + ('server',))]
    if any(item.status != 'RESOLVED' for item in addresses) or len(addresses) != len(servers.value):
        return None, replace(servers, status='INVALID', value=None, reason='AAA server address or list shape invalid')
    return True, replace(state, paths=state.paths + tuple(p for item in addresses for p in item.paths))


def tacplus_service(root, path, feature):
    branch = REMOTE + ('tacplus', feature)
    presence = effective(read(root, path, branch, valid=lambda value: isinstance(value, dict)), required=True)
    if presence.status != 'RESOLVED':
        return check(presence, 'TACACS+ ' + feature + ' configured')
    if feature == 'accounting':
        option = read_effective(root, path, branch + ('record-type',), presence=branch,
                                valid=lambda value: value in ('start-stop', 'stop-only'))
    else:
        option = read_effective(root, path, branch + ('use-priv-lvl',), presence=branch, valid=boolean)
    return with_context(check(option, 'Valid TACACS+ ' + feature + ' mode', lambda _: True, observed=True), presence)


def evaluate_aaa(root, path, findings):
    order = resolved(root, path, AUTH_ORDER, valid_order)
    keys = (799, AAA_ACCOUNTING, AAA_AUTHORIZATION)
    if order.status != 'RESOLVED':
        for key in keys:
            findings[key].append(check(order, 'Qualified AAA authentication order'))
        return
    overrides = read(root, path, REMOTE + ('vprn-server',))
    alternatives = [read(service, target, ('aaa',)) for service, target in rows(root, path, VPRNS)]
    for alternative in (overrides, *alternatives):
        if alternative.status != 'UNKNOWN':
            review = replace(alternative, status='UNKNOWN', value=None,
                             reason='VPRN AAA selection and settings require qualification')
            for key in keys:
                findings[key].append(with_context(check(review, 'Qualified VPRN remote AAA scope'), order))
    if overrides.status != 'UNKNOWN':
        return
    for method in order.value:
        if method == 'local':
            continue
        active, evidence = aaa_activation(root, path, method)
        if active is False:
            continue
        if method == 'ldap':
            ldap = replace(evidence, status='UNKNOWN', value=None,
                           reason='Interactive authentication for selected LDAP is unqualified')
            findings[799].append(with_context(check(ldap, 'Qualified remote interactive method'), order))
            continue
        if active is None:
            for key in keys:
                findings[key].append(with_context(check(evidence, 'Qualified configured AAA method'), order))
            continue
        for key, feature in zip(keys, ('interactive-authentication', 'accounting', 'authorization'), strict=True):
            if method == 'tacplus' and key != 799:
                result = tacplus_service(root, path, feature)
            else:
                value = resolved(root, path, REMOTE + (method, feature), boolean)
                result = check(value, True, bool, observed=True)
            findings[key].append(with_context(result, order, evidence))
    if not findings[799]:
        findings[799].append(with_context(absence(path, '/'.join(REMOTE),
                                                 'At least one selected remote interactive method'), order))


def valid_rd(value):
    if not isinstance(value, str) or len(value) > 24:
        return False
    if value == 'auto-rd':
        return True
    left, separator, right = value.partition(':')
    if not separator or not re.fullmatch(r'[0-9]{1,10}', right):
        return False
    assigned = int(right)
    host = address(left)
    if host is not None:
        return host.version == 4 and assigned <= 65535
    if not re.fullmatch(r'[0-9]{1,10}', left):
        return False
    asn = int(left)
    return 1 <= asn <= 4294967295 and assigned <= (4294967295 if asn <= 65535 else 65535)


def automatic_rd(root, path, rd):
    pool = ('service', 'system', 'bgp-auto-rd-range')
    def number(value):
        return type(value) is int and 1 <= value <= 65535

    host = read(root, path, pool + ('ip-address',), valid=lambda value: getattr(address(value), 'version', None) == 4)
    start = read(root, path, pool + ('community-value', 'start'), valid=number)
    end = read(root, path, pool + ('community-value', 'end'), valid=number)
    paths = rd.paths + host.paths + start.paths + end.paths
    invalid = next((item for item in (host, start, end) if item.status in ('INVALID', 'AMBIGUOUS')), None)
    if invalid is not None:
        return replace(rd, status=invalid.status, value=None, paths=paths,
                       reason='Automatic RD pool contains an invalid or ambiguous value')
    if start.status == end.status == 'RESOLVED' and start.value > end.value:
        return replace(rd, status='INVALID', value=None, paths=paths, reason='Automatic RD pool bounds are reversed')
    reason = ('Configured automatic RD pool is valid; the allocated RD is unobserved'
              if all(item.status == 'RESOLVED' for item in (host, start, end))
              else 'Automatic RD pool configuration or its effective defaults are incomplete')
    return replace(rd, status='UNKNOWN', value=None, paths=paths, reason=reason)


def route_distinguishers(root, path):
    for service, target in rows(root, path, VPRNS):
        mpls = resolved(service, target, MPLS + ('admin-state',), admin_state)
        if mpls.value == 'disable':
            yield not_applicable(target, 'MPLS IP-VPN is administratively disabled', paths=mpls.paths)
            continue
        admin = resolved(service, target, ('admin-state',), admin_state)
        if admin.value == 'disable':
            yield not_applicable(target, 'VPRN is administratively disabled', paths=admin.paths)
            continue
        unresolved = next((state for state in (mpls, admin) if state.status != 'RESOLVED'), None)
        if unresolved is not None:
            yield check(unresolved, 'Qualified MPLS IP-VPN and VPRN administrative state')
            continue
        rd = effective(read(service, target, MPLS + ('route-distinguisher',), valid=valid_rd), required=True)
        if rd.value == 'auto-rd':
            rd = automatic_rd(root, path, rd)
        yield with_context(check(replace(rd, reference=rd.reference or RD_REFERENCE), 'Valid configured MPLS IP-VPN RD',
                                 lambda _: True, observed=True), mpls, admin)


def evaluate(root, path, findings):
    findings[SSH_EMPTY].append(ssh_empty(root, path))
    findings[761].extend(profile_assignments(root, path))
    findings[766].extend(restricted_files(root, path))
    evaluate_aaa(root, path, findings)
    findings[901].extend(route_distinguishers(root, path))
