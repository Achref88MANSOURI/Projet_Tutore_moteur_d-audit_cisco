"""Apply validated TTP captures. No CLI parsing or default inference here."""
from parser.xe17_rules import validate


def handle(state, record):
    rule, v, line = record['rule'], record['values'], record['source_line']
    if rule.startswith('xe17_http_') and rule.endswith('_reset_default'):
        rule = rule.removesuffix('_default')
    validate(rule, v)
    sys = state.c.system
    http = sys.management.http  # Common server settings; HTTPS has its own activation flag.
    http_path = 'system/management/http'
    logging_path = 'system/logging'

    def put(obj, field, value, path):
        state.assign(obj, field, value, path, line)

    def clear(obj, field, path):
        setattr(obj, field, None)
        state.unbind(path + '/' + field)

    if rule in ('services_http_auth', 'xe17_http_aaa_login', 'xe17_http_auth_reset'):
        if record['context_lines']:
            return
        clear(http, 'authentication_method_list', http_path)
        if rule == 'xe17_http_auth_reset':
            clear(http, 'authentication', http_path)
            put(http, 'authentication_setting', 'reset', http_path)
        elif rule == 'xe17_http_aaa_login':
            put(http, 'authentication', 'aaa', http_path)
            put(http, 'authentication_method_list', v['list_name'], http_path)
            put(http, 'authentication_setting', 'configured', http_path)
        else:
            # Preserve the historical projection of simple HTTP authentication.
            put(http, 'authentication', v['method'], http_path)
            clear(http, 'authentication_setting', http_path)
        return
    if rule == 'xe17_http_max':
        put(http, 'max_connections', v['count'], http_path)
        put(http, 'max_connections_setting', 'configured', http_path)
    elif rule == 'xe17_http_max_reset':
        clear(http, 'max_connections', http_path)
        put(http, 'max_connections_setting', 'reset', http_path)
    elif rule == 'xe17_http_timeout':
        for f in ('idle_seconds','life_seconds','request_limit'):
            put(http, 'timeout_' + f, v[f], http_path)
        put(http, 'timeout_policy_setting', 'configured', http_path)
    elif rule == 'xe17_http_timeout_reset':
        for f in ('idle_seconds','life_seconds','request_limit'):
            clear(http, 'timeout_' + f, http_path)
        put(http, 'timeout_policy_setting', 'reset', http_path)
    elif rule.startswith('xe17_login_') or rule == 'services_login_logging':
        if record['context_lines']:
            return
        outcome = 'failure' if 'failure' in rule else 'success'
        field = 'login_' + outcome + '_logging'
        if rule.endswith('_reset'):
            clear(sys.logging, field, logging_path)
            clear(sys.logging, field + '_every', logging_path)
            put(sys.logging, field + '_setting', 'reset', logging_path)
        else:
            put(sys.logging, field, not rule.endswith('_off'), logging_path)
            if rule.endswith('_every'):
                put(sys.logging, field + '_every', v['frequency'], logging_path)
            else:
                clear(sys.logging, field + '_every', logging_path)
            # Absence of an explicit frequency is not an observed numeric value.
            if rule != 'services_login_logging':
                put(sys.logging, field + '_setting', 'configured', logging_path)
            else:
                clear(sys.logging, field + '_setting', logging_path)
    elif rule.startswith('xe17_archive_'):
        contexts = [state.nodes[n].text for n in record['context_lines']]
        if contexts != ['archive', 'log config']:
            return
        owner = sys.config_archive.config_logging
        path = 'system/config_archive/config_logging'
        if rule.endswith('_reset'):
            clear(owner, 'enabled', path)
            put(owner, 'enabled_setting', 'reset', path)
        else:
            put(owner, 'enabled', v['enabled'], path)
            put(owner, 'enabled_setting', 'configured', path)
    elif rule.startswith('xe17_webauth_'):
        if rule.endswith('_remove'):
            clear(http, 'webauth_banner_text_present', http_path)
            put(http, 'webauth_banner_kind', 'removed', http_path)
        elif rule.endswith('_file'):
            clear(http, 'webauth_banner_text_present', http_path)
            put(http, 'webauth_banner_kind', 'file', http_path)
        else:
            node = state.nodes[line]
            if node.text_present is None:
                return
            put(http, 'webauth_banner_kind', 'text', http_path)
            put(http, 'webauth_banner_text_present', node.text_present, http_path)
    elif rule.startswith('xe17_ssh_algorithms'):
        ssh, path = sys.management.ssh, 'system/management/ssh'
        field = v['role'] + '_' + v['category'] + '_algorithms'
        # These are configured ordered lists, not negotiated or default algorithms.
        if rule.endswith('_default'):
            clear(ssh, field, path)
            put(ssh, field + '_setting', 'reset', path)
        elif rule.endswith('_remove'):
            old = getattr(ssh, field)
            names = v['algorithms'].split()
            if old is None or names[0] not in old or len(old) == 1:
                # Cannot establish the resulting list; never invent it.
                clear(ssh, field, path)
                clear(ssh, field + '_setting', path)
                state.uncertain.add(line)
                return
            # Keep provenance conservative: removal changes the list, not the
            # original ownership of the surviving algorithms. Don't claim a
            # fully known list after a differential command in this release.
            clear(ssh, field, path)
            clear(ssh, field + '_setting', path)
            state.uncertain.add(line)
            return
        else:
            # Rebind every element of a replacement ordered list.
            clear(ssh, field, path)
            prefix = '/' + path + '/' + field
            state._before = {k: x for k, x in state._before.items() if k != prefix and not k.startswith(prefix + '/')}
            put(ssh, field, v['algorithms'].split(), path)
            put(ssh, field + '_setting', 'configured', path)
    else:
        raise ValueError('Unknown XE17 rule')
