"""Project validated Cisco IOS XE captures onto the shared contract."""
from schemas.router_contract_v1 import WebAuthParameterMap, HTTPAuthorizationBinding
from normalizer.common.collections import collection, owned_entries, publish_entries


def _clear(state, obj, field, path):
    setattr(obj, field, None)
    state.unbind(path + '/' + field)


def _replace_list(state, obj, field, path, entries):
    publish_entries(state, obj, field, path + '/' + field, entries)


def _webauth(state, record, http, path):
    rule, values, line = record['rule'], record['values'], record['source_line']
    field = 'webauth_parameter_maps'
    if rule.startswith('xe17_webauth_legacy_'):
        _clear(state, http, 'webauth_banner_text_present', path)
        state.assign(http, 'webauth_banner_kind', values['kind'], path, line)
        if values['kind'] == 'text':
            state.assign(http, 'webauth_banner_text_present', state.nodes[line].text_present, path, line)
        return
    maps = http.webauth_parameter_maps or []
    if rule == 'xe17_webauth_map_remove':
        entries = owned_entries(state, http, field, path + '/' + field)
        _replace_list(state, http, field, path, [(m, owners) for m, owners in entries if m.name != values['name']])
        state.consumed[line].update(values)
    elif rule == 'xe17_webauth_map':
        if not any(m.name == values['name'] for m in maps):
            index = len(maps)
            collection(http, field).append(WebAuthParameterMap(name=values['name']))
            state.bind(f'{path}/{field}/{index}/name', line)
        else:
            state.consumed[line].update(values)
    else:
        parent = state.records.get(record['context_lines'][0])
        if parent is None or parent['rule'] != 'xe17_webauth_map':
            return
        for index, item in enumerate(maps):
            if item.name != parent['values']['name']:
                continue
            item_path = f'{path}/{field}/{index}'
            _clear(state, item, 'banner_text_present', item_path)
            state.assign(item, 'banner_kind', values['kind'], item_path, line)
            if values['kind'] == 'text':
                state.assign(item, 'banner_text_present', state.nodes[line].text_present, item_path, line)
            break


def _ssh(state, record):
    rule, values, line = record['rule'], record['values'], record['source_line']
    ssh = state.c.system.management.ssh
    path = 'system/management/ssh'
    identity = values['role'] + '_' + values['category']
    field = identity + '_algorithms'
    reset_field = 'algorithm_list_resets'
    resets = owned_entries(state, ssh, reset_field, path + '/' + reset_field)
    remaining = [(item, owners) for item, owners in resets if item != identity]
    if rule.endswith('_default'):
        _clear(state, ssh, field, path)
        _replace_list(state, ssh, reset_field, path, remaining + [(identity, {'': line})])
    elif rule.endswith('_remove'):
        current = getattr(ssh, field)
        if current is None:
            _replace_list(state, ssh, reset_field, path, remaining)
            state.uncertain.add(line)
            return
        algorithm = values['algorithms']
        if len(current) == 1 and algorithm == current[0]:
            # IOS rejects removal of the last configured algorithm in a list.
            state.uncertain.add(line)
            return
        entries = owned_entries(state, ssh, field, path + '/' + field)
        _replace_list(state, ssh, field, path, [(item, owners) for item, owners in entries if item != algorithm])
        state.consumed[line].update(values)
    else:
        _replace_list(state, ssh, reset_field, path, remaining)
        _replace_list(state, ssh, field, path, [(name, {'': line}) for name in values['algorithms'].split()])


def handle(state, record):
    rule, values, line = record['rule'], record['values'], record['source_line']
    system = state.c.system
    http = system.management.http
    http_path = 'system/management/http'
    if rule.startswith('xe17_aaa_'):
        from .aaa_administration import scoped_source
        return scoped_source(state, record)
    if rule.startswith('xe17_ikev2_'):
        from .ikev2 import apply
        return apply(state, record)
    if rule.startswith(('xe17_http_acl_', 'xe17_dhcp_')):
        from .xe17_services import handle_service
        return handle_service(state, record)
    if rule.startswith('xe17_webauth_'):
        return _webauth(state, record, http, http_path)
    if rule.startswith('xe17_ssh_algorithms'):
        return _ssh(state, record)
    if rule.startswith('xe17_archive_'):
        owner, path = system.config_archive.config_logging, 'system/config_archive/config_logging'
        if rule.endswith('_reset'):
            _clear(state, owner, 'enabled', path)
            state.assign(owner, 'enabled_setting', 'reset', path, line)
        else:
            state.assign(owner, 'enabled', values['enabled'], path, line)
            state.assign(owner, 'enabled_setting', 'configured', path, line)
        return
    if rule.startswith('xe17_login_') or rule == 'services_login_logging':
        outcome = 'failure' if 'failure' in rule else 'success'
        field = f'login_{outcome}_logging'
        owner, path = system.logging, 'system/logging'
        _clear(state, owner, field + '_every', path)
        if rule.endswith('_reset'):
            _clear(state, owner, field, path)
            state.assign(owner, field + '_setting', 'reset', path, line)
        else:
            state.assign(owner, field, not rule.endswith('_off'), path, line)
            state.assign(owner, field + '_setting', 'configured', path, line)
            if 'frequency' in values:
                state.assign(owner, field + '_every', values['frequency'], path, line)
        return
    if rule.startswith('xe17_http_aaa_exec_authz'):
        field = 'authorization_exec_method_list'
        if rule.endswith('_no'):
            if getattr(http, field) == values['list_name']:
                _clear(state, http, field, http_path)
        else:
            state.assign(http, field, values['list_name'], http_path, line)
        state.consumed[line].update(values)
        return
    if rule.startswith('xe17_http_aaa_command_authz'):
        field = 'authorization_command_method_lists'
        path = http_path + '/' + field
        entries = owned_entries(state, http, field, path)
        if rule.endswith('_no'):
            entries = [(item, owners) for item, owners in entries if not (
                item.privilege_level == values['level'] and item.method_list == values['list_name'])]
        else:
            entries = [(item, owners) for item, owners in entries if item.privilege_level != values['level']]
            entries.append((HTTPAuthorizationBinding(privilege_level=values['level'], method_list=values['list_name']),
                            {'privilege_level':line,'method_list':line}))
        publish_entries(state, http, field, path, entries)
        state.consumed[line].update(values)
        return
    if rule.startswith(('xe17_http_aaa', 'xe17_http_auth')) or rule == 'services_http_auth':
        if rule == 'services_http_auth' and values.get('method') not in ('aaa', 'enable', 'local'):
            return
        if rule in ('xe17_http_aaa_login_no', 'xe17_http_auth_no'):
            if rule == 'xe17_http_aaa_login_no' and (
                    http.authentication not in (None, 'aaa') or
                    http.authentication_method_list not in (None, values['list_name'])):
                state.consumed[line].update(values)
                return
            if rule == 'xe17_http_auth_no' and http.authentication not in (None, values['method']):
                state.consumed[line].update(values)
                return
        _clear(state, http, 'authentication_method_list', http_path)
        if rule.endswith(('_no', '_default')):
            _clear(state, http, 'authentication', http_path)
            state.assign(http, 'authentication_setting', 'reset', http_path, line)
        else:
            state.assign(http, 'authentication', values.get('method', 'aaa'), http_path, line)
            state.assign(http, 'authentication_setting', 'configured', http_path, line)
            if 'list_name' in values:
                state.assign(http, 'authentication_method_list', values['list_name'], http_path, line)
        return
    if rule.startswith('xe17_http_max'):
        mappings = {'max_connections': 'count'}
        setting = 'max_connections_setting'
    else:
        mappings = {'timeout_idle_seconds': 'idle_seconds', 'timeout_life_seconds': 'life_seconds',
                    'timeout_request_limit': 'request_limit'}
        setting = 'timeout_policy_setting'
    reset = rule.endswith(('_reset', '_default'))
    for attribute, operand in mappings.items():
        if reset:
            _clear(state, http, attribute, http_path)
        else:
            state.assign(http, attribute, values[operand], http_path, line)
    state.assign(http, setting, 'reset' if reset else 'configured', http_path, line)


def snmp_user(state, record, *, remove=False):
    from parser.admin_secrets import MARKER
    from schemas.router_contract_v1 import SNMPUser
    from .services import replace_owned

    values, line = record['values'], record['source_line']
    owner, path = state.c.system.snmp, 'system/snmp/users'
    remote = values.get('remote_ip')
    from ipaddress import ip_address
    remote = str(ip_address(remote)) if remote is not None else None
    key = (values['username'], values['group'], remote, values.get('remote_port'))

    def matches(user):
        ip = str(user.remote_ip) if user.remote_ip is not None else None
        return (user.username, user.group_reference, ip, user.remote_port) == key and (
            not remove or values.get('version') is None or values['version'].removeprefix('v') == user.version)

    if remove or values.get('params') == MARKER:
        replace_owned(state, owner, 'users', path, matches, None, line)
        if values.get('params') == MARKER:
            state.uncertain.add(line)
        else:
            state.consumed[line].update(values)
        return
    user = SNMPUser(username=key[0], group_reference=key[1], version='3', remote_ip=remote)
    for name in ('remote_port', 'encrypted', 'access_list', 'authentication_algorithm', 'privacy_algorithm'):
        if name in values:
            setattr(user, name, values[name])
    if user.authentication_algorithm is not None:
        user.authentication_secret_configured = True
    if user.privacy_algorithm is not None:
        user.privacy_secret_configured = True
    replace_owned(state, owner, 'users', path, matches, user, line)
