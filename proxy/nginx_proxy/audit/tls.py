"""Bounded TLS audit over normalized listener groups and directive facts."""
import re


FRONTEND_ONLY = {'4.1.2','4.1.5','4.1.7','4.1.8','4.1.11'}
TRANSPORT = {
    'proxy_pass': ('http', 'https'),
    'grpc_pass': ('grpc', 'grpcs'),
}
TLS_PROTOCOLS = {'SSLv2','SSLv3','TLSv1','TLSv1.1','TLSv1.2','TLSv1.3'}


def redirect(fact):
    if fact.state != 'observed':
        return False
    args = fact.args
    if fact.directive == 'rewrite':
        return args in ([r'^', 'https://$host$request_uri', 'permanent'],
                        [r'^', 'https://$host$request_uri', 'redirect'])
    if len(args) != 2 or args[0] not in {'301','302','303','307','308'}:
        return False
    url = args[1]
    return bool(re.fullmatch(r'https://(?:\$host|[a-zA-Z0-9.-]+)(?::[0-9]+)?(?:/[^\s$]*|\$request_uri)?', url))


def protocol_result(protocols, commands):
    if commands:
        return 'NEEDS_REVIEW', 'Commandes OpenSSL effectives à qualifier pour ce contexte.'
    if protocols:
        values = {arg for fact in protocols for arg in fact.args}
        if not values or not values <= TLS_PROTOCOLS:
            return 'NEEDS_REVIEW', 'Liste de protocoles non qualifiée.'
        if values == {'TLSv1.3'}:
            return 'PASS', 'La configuration restreint les protocoles à TLS 1.3.'
    return 'FAIL', 'TLS 1.3 exclusif non configuré dans ce contexte.'


def target_scheme(fact):
    if not fact or fact.state != 'observed' or not fact.target or fact.target.dynamic:
        return None
    schemes = TRANSPORT.get(fact.directive)
    if schemes and fact.target.scheme in schemes:
        return fact.target.scheme
    if fact.directive == 'grpc_pass' and fact.target.scheme is None:
        # ngx_http_grpc_pass accepts an address without a scheme (cleartext).
        return 'grpc'
    return None
