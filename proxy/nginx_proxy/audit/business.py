"""Compare approved requirements to normalized facts without changing CIS verdicts."""
from fractions import Fraction
from ipaddress import collapse_addresses, ip_network
import re

from ..registry import DEFAULTS
from .tls import target_scheme


def validate_context(view, context, controls):
    for scope_id, policy in context.scopes.items():
        scope = view.scopes.get(scope_id)
        if scope is None or scope not in view.request:
            raise ValueError('Unknown or unsupported business policy scope')
        if policy.frontend_tls is not None and scope not in view.servers:
            raise ValueError('Frontend TLS policy requires a server scope')
    for exception in context.exceptions:
        if exception.scope_id not in view.scopes or exception.control_id not in controls:
            raise ValueError('Unknown business exception scope or control')


def network_set(values):
    nets = [ip_network(value, strict=True) for value in values]
    return {(n.version, str(n)) for version in (4,6)
            for n in collapse_addresses(n for n in nets if n.version==version)}


def acl_networks(view, scope):
    acl = view.effective(scope,'access_rules')
    satisfy = view.effective(scope,'satisfy')
    if acl is None or satisfy is None or (satisfy and satisfy[0].args!=['all']):
        return None
    if not acl:
        return 'unrestricted'
    allowed = []
    for fact in acl:
        if len(fact.args)!=1:
            return None
        token = fact.args[0]
        if token == 'all':
            if fact.directive=='allow':
                return 'unrestricted'
            return network_set(allowed)
        if fact.directive!='allow' or token=='unix:':
            return None
        try:
            ip_network(token, strict=True)
        except ValueError:
            return None
        allowed.append(token)
    return 'unrestricted'


def method_subset(view, scope):
    blocks = [view.scopes[x] for x in scope.children]
    if any(block.kind=='if' for block in blocks) or view.local(scope,'rewrite') or view.local(scope,'return'):
        return None
    limits = [b for b in blocks if b.kind=='limit_except']
    if len(limits)!=1 or view.local(scope,'try_files'):
        return None
    block = limits[0]
    facts = [view.facts[x] for x in block.fact_ids]
    if len(facts)!=1 or facts[0].directive!='deny' or facts[0].args!=['all']:
        return None
    satisfy = view.effective(scope,'satisfy')
    if satisfy is None or (satisfy and satisfy[0].args!=['all']):
        return None
    return set(block.args) | ({'HEAD'} if 'GET' in block.args else set())


def limiting(view, scope, name):
    limits = view.effective(scope,name)
    dry = view.effective(scope,name+'_dry_run')
    if limits is None or dry is None:
        return None
    if not limits or (dry and dry[0].boolean is True):
        return 'inactive'
    if len(limits)!=1:
        return None
    args = limits[0].args
    if not args:
        return None
    zone = args[0] if name=='limit_conn' else next((arg[5:] for arg in args if arg.startswith('zone=')),None)
    declarations = [f for http in view.http for f in view.local(http,name+'_zone')
                    if any(arg.startswith(f'zone={zone}:') for arg in f.args)]
    if len(declarations)!=1 or declarations[0].args[0] not in {'$remote_addr','$binary_remote_addr'}:
        return None
    if name=='limit_conn':
        return int(args[1]) if len(args)==2 and re.fullmatch(r'[1-9]\d{0,9}',args[1]) else None
    rates = [m for arg in declarations[0].args if (m:=re.fullmatch(r'rate=([1-9]\d{0,9})r/([sm])',arg))]
    bursts = [arg[6:] for arg in args if arg.startswith('burst=')]
    if len(rates)!=1 or len(bursts)>1 or (bursts and not re.fullmatch(r'[1-9]\d{0,9}',bursts[0])):
        return None
    rate = rates[0]
    return Fraction(int(rate[1]),1 if rate[2]=='s' else 60), int(bursts[0]) if bursts else 0


def evaluate_context(view, context):
    checks = []

    def emit(control, field, value, scope=None):
        uncertain = (not view.complete or not view.version_ok or
                     view.control_uncertain(scope.id if scope else None, control))
        checks.append({
            'control_id':control, 'scope_id':scope.id if scope else None, 'requirement':field,
            'status':'NEEDS_REVIEW' if value is None or uncertain else 'PASS' if value else 'FAIL',
        })

    if context.approved_listeners is not None:
        groups = view.c.listener_groups
        known = view.explicit_listeners and all(g.state=='resolved' for g in groups)
        approved = {(x.address,x.port,x.transport) for x in context.approved_listeners}
        emit('2.4.1','approved_listeners',all((g.address,g.port,g.transport) in approved for g in groups) if known else None)
    if context.approved_necessary_modules is not None:
        facts = view.local(view.main,'load_module')
        modules = {f.args[0] for f in facts if f.state=='observed' and len(f.args)==1}
        value = modules==set(context.approved_necessary_modules) if len(modules)==len(facts) else None
        # Comparing file references does not qualify a dynamic module's behavior.
        qualified = view.complete and view.version_ok and not any(
            (scope is None or scope==view.main.id) and (groups is None or 'load_module' in groups)
            for scope, groups in view.uncertainty.gaps
        )
        checks.append({'control_id':'2.1.1','scope_id':view.main.id,'requirement':'approved_necessary_modules',
                       'status':'NEEDS_REVIEW' if value is None or not qualified else 'PASS' if value else 'FAIL'})
    for scope_id, policy in sorted(context.scopes.items()):
        scope = view.scopes[scope_id]
        if policy.frontend_tls is not None:
            groups = [g for g in view.c.listener_groups if scope_id in g.server_scope_ids]
            value = None
            if groups and all(g.state=='resolved' for g in groups):
                value = any(g.tls for g in groups) if policy.frontend_tls=='nginx' else not any(g.tls for g in groups)
            emit('4.1.1','frontend_tls',value,scope)
        if policy.upstream_transport is not None:
            facts = view.route_facts(scope)
            scheme = target_scheme(facts[0] if len(facts)==1 else None)
            value = None
            if scheme:
                tls = scheme in {'https','grpcs'}
                value = tls if policy.upstream_transport!='clear' else not tls
                if value and policy.upstream_transport=='mtls':
                    prefix = facts[0].directive.removesuffix('_pass')+'_ssl_'
                    pair = [view.effective(scope,prefix+name) for name in ('certificate','certificate_key')]
                    value = None if any(fs is None for fs in pair) else all(pair)
                    # Existence of a pair does not establish peer enforcement.
                    if value:
                        value = None
            emit('4.1.9','upstream_transport',value,scope)
        if policy.trusted_proxy_networks is not None:
            facts = view.effective(scope,'set_real_ip_from')
            try:
                value = (network_set([f.args[0] for f in facts])==network_set(policy.trusted_proxy_networks)
                         if facts is not None and all(len(f.args)==1 for f in facts) else None)
            except ValueError:
                value = None
            emit('3.4','trusted_proxy_networks',value,scope)
        if policy.client_ip_chain is not None:
            prefix = next((module for s,module in view.module_routes if s==scope),None)
            headers = view.effective(scope,prefix+'_set_header') if prefix else None
            expected = '$remote_addr' if policy.client_ip_chain=='first_hop' else '$proxy_add_x_forwarded_for'
            real_ip = view.effective(scope,'real_ip_header')
            trusted = view.effective(scope,'set_real_ip_from')
            recursive = view.effective(scope,'real_ip_recursive')
            value = None
            if headers is not None:
                forwarded = [f.header_value for f in headers if f.header_name=='x-forwarded-for']
                real = [f.header_value for f in headers if f.header_name=='x-real-ip']
                value = forwarded==[expected] and real==['$remote_addr']
                if value and (trusted is None or real_ip is None or recursive is None or trusted or expected!='$remote_addr'):
                    value = None
            emit('3.4','client_ip_chain',value,scope)
        if policy.critical_logging is not None:
            logs = view.effective(scope,'access_log')
            value = None
            if logs is not None:
                if not policy.critical_logging:
                    value = True
                elif not logs:
                    value = True  # NGINX has an enabled default access log.
                elif any(f.args and f.args[0] not in {'off','/dev/null'} and not any(a.startswith('if=') for a in f.args) for f in logs):
                    value = True
                elif all(f.args and f.args[0] in {'off','/dev/null'} for f in logs):
                    value = False
            emit('3.2','critical_logging',value,scope)
        if policy.error_log_levels is not None:
            logs = view.effective(scope,'error_log')
            levels = [f.args[1] if len(f.args)>1 else 'error' for f in logs] if logs else ['error']
            emit('3.3','error_log_levels',all(level in policy.error_log_levels for level in levels) if logs is not None else None,scope)
        if policy.allowed_networks is not None:
            actual = acl_networks(view,scope)
            emit('5.1.1','allowed_networks',actual==network_set(policy.allowed_networks) if actual is not None else None,scope)
        if policy.allowed_methods is not None:
            actual = method_subset(view,scope)
            block_gap = any(view.uncertainty.affects(child.id,{'allow','deny','satisfy'})
                            for child in view.descendants(scope))
            emit('5.1.2','allowed_methods',actual==set(policy.allowed_methods) if actual is not None and not block_gap else None,scope)
        for name in ('client_header_timeout','client_body_timeout','send_timeout'):
            allowed = getattr(policy,name)
            if allowed is not None:
                effective_scope = view.server(scope) if name=='client_header_timeout' else scope
                facts = view.effective(effective_scope,name)
                ms = facts[0].milliseconds if facts else int(DEFAULTS[name][0][0][:-1])*1000 if facts==[] else None
                gap = view.control_uncertain(effective_scope.id,'5.2.1')
                emit('5.2.1',name,allowed.min_ms<=ms<=allowed.max_ms if ms is not None and not gap else None,scope)
        if policy.max_body_bytes is not None:
            facts = view.effective(scope,'client_max_body_size')
            count = facts[0].bytes if facts else 1048576 if facts==[] else None
            emit('5.2.2','max_body_bytes',0<count<=policy.max_body_bytes if count is not None else None,scope)
        if policy.max_connections_per_ip is not None:
            observed = limiting(view,scope,'limit_conn')
            emit('5.2.4','max_connections_per_ip',isinstance(observed,int) and observed<=policy.max_connections_per_ip if observed is not None else None,scope)
        if policy.rate_limit is not None:
            observed = limiting(view,scope,'limit_req')
            approved = Fraction(policy.rate_limit.requests,1 if policy.rate_limit.period=='second' else 60)
            result = isinstance(observed,tuple) and observed[0]<=approved and observed[1]<=policy.rate_limit.max_burst
            emit('5.2.5','rate_limit',result if observed is not None else None,scope)
    return {
        'schema_version': context.schema_version,
        'as_of': context.as_of.isoformat() if context.as_of else None,
        'checks':checks,
        'exceptions':[
            {'control_id':item.control_id,'scope_id':item.scope_id,
             'valid_from':item.valid_from.isoformat(),'valid_until':item.valid_until.isoformat(),
             'state':'active' if item.valid_from<=context.as_of<=item.valid_until else 'out_of_period'}
            for item in context.exceptions
        ],
    }
