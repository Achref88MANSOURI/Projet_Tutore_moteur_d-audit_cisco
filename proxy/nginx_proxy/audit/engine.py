"""Deterministic offline checks on ProxyContractV1, never on raw configuration.

PASS means the *static* requirement was satisfied, not live CIS certification.
Manual evidence cannot be replaced by a successful string match.
"""
from collections import Counter
from pathlib import Path
import json
import re
from ..models import ProxyContractV1
from ..registry import COUPLED_LISTS, DEFAULTS, GRPC_HEADERS, GRPC_TLS, SSL_COMMANDS, SCALARS
from ..uncertainty import Uncertainty
from .dependencies import DEPENDENCIES, MODULE_RULES
from .context import ProxyAuditContextV1
from .policy import POLICIES
from .business import evaluate_context, method_subset, validate_context
from .tls import FRONTEND_ONLY, TRANSPORT, protocol_result, redirect, target_scheme

CATALOG = json.loads(Path(__file__).with_name('catalog.json').read_text(encoding='utf-8'))
PASS, FAIL, REVIEW, NA = 'PASS', 'FAIL', 'NEEDS_REVIEW', 'NOT_APPLICABLE'

class View:
    def __init__(self, c, context=None):
        self.c=c
        self.context=context
        self.scopes={s.id:s for s in c.scopes}; self.facts={f.id:f for f in c.facts}
        if len(self.scopes)!=len(c.scopes) or len(self.facts)!=len(c.facts):
            raise ValueError('Duplicate normalized IDs')
        if len([s for s in c.scopes if s.parent_id is None])!=1: raise ValueError('Invalid root')
        for s in c.scopes:
            if s.parent_id and s.parent_id not in self.scopes: raise ValueError('Invalid parent')
            if any(x not in self.scopes or self.scopes[x].parent_id!=s.id for x in s.children): raise ValueError('Invalid child')
            if s.parent_id and s.id not in self.scopes[s.parent_id].children: raise ValueError('Missing child reference')
            if len(set(s.children))!=len(s.children) or len(set(s.fact_ids))!=len(s.fact_ids): raise ValueError('Duplicate references')
            if any(x not in self.facts or self.facts[x].scope_id!=s.id for x in s.fact_ids): raise ValueError('Invalid fact reference')
            seen={s.id}; p=s
            while p.parent_id:
                if p.parent_id in seen: raise ValueError('Scope cycle')
                seen.add(p.parent_id); p=self.scopes[p.parent_id]
            for name,e in s.effective.items():
                if any(x not in self.facts or self.facts[x].scope_id not in seen for x in e.fact_ids): raise ValueError('Invalid effective reference')
                if e.default_args is not None or e.default_source is not None:
                    if (name not in DEFAULTS or (e.default_args,e.default_source)!=DEFAULTS[name]
                        or e.state!='unknown' or e.fact_ids
                        or not re.fullmatch(r'1\.28\.\d+',c.target_version or '')
                        or c.declared_completeness!='complete'):
                        raise ValueError('Invalid default metadata')
        if any(f.scope_id not in self.scopes or f.id not in self.scopes[f.scope_id].fact_ids for f in c.facts): raise ValueError('Orphan fact')
        for fact in c.facts:
            if fact.target and fact.target.upstream_scope_id is not None:
                upstream = self.scopes.get(fact.target.upstream_scope_id)
                if upstream is None or upstream.kind != 'upstream':
                    raise ValueError('Invalid upstream scope reference')
        if any(u.scope_id not in self.scopes for u in c.unknown): raise ValueError('Invalid unknown scope')
        if any(i.scope_id is not None and i.scope_id not in self.scopes for i in c.diagnostics): raise ValueError('Invalid diagnostic scope')
        if any(not inc.matches for inc in c.includes) and c.include_resolution!='unresolved':
            raise ValueError('Inconsistent include resolution')
        self.main=next(s for s in c.scopes if s.parent_id is None)
        self.http=[s for s in c.scopes if s.kind=='http' and s.parent_id==self.main.id]
        self.servers=[s for s in c.scopes if s.kind=='server' and s.parent_id in {h.id for h in self.http}]
        self.locations=[s for s in c.scopes if s.kind=='location' and self.server(s) is not None]
        self.request=self.servers+self.locations
        self.proxy=[s for s in self.locations if self.local(s,'proxy_pass')]
        self.routes=[s for s in self.locations if any(self.local(s,n) for n in ('proxy_pass','grpc_pass','fastcgi_pass','uwsgi_pass','scgi_pass'))]
        self.other_routes=[s for s in self.routes if any(self.local(s,n) for n in ('grpc_pass','fastcgi_pass','uwsgi_pass','scgi_pass'))]
        self.module_routes = [
            (scope, module) for scope in self.routes for module in ('proxy', 'grpc')
            if self.local(scope, module + '_pass')
        ]
        self.maps = {}
        for scope in c.scopes:
            if scope.kind=='map' and len(scope.args)==2 and re.fullmatch(r'\$[A-Za-z_]\w*',scope.args[1]):
                self.maps.setdefault(scope.args[1][1:], []).append(scope)
        self.uncertainty=Uncertainty(c.scopes,c.facts,c.unknown,c.diagnostics,c.declared_completeness)
        # Legacy unresolved includes without a precise diagnostic remain global.
        if c.include_resolution=='unresolved' and not any(i.code=='UNRESOLVED_INCLUDE' for i in c.diagnostics):
            self.uncertainty.global_gap=True
        self.complete=(c.declared_completeness=='complete' and len(self.http)==1 and bool(self.servers)
                       and self.main.kind=='main' and not any(i.code in {'INVALID_DIRECTIVE_CONTEXT','INVALID_BLOCK_CONTEXT'} for i in c.diagnostics))
        self.version_ok=bool(re.fullmatch(r'1\.28\.\d+',c.target_version or ''))
        self.validate_listener_groups()
        tls_ids={sid for g in c.listener_groups if g.tls for sid in g.server_scope_ids}
        self.tls=[s for s in self.servers if s.id in tls_ids or any(f.listener and f.listener.tls for f in self.local(s,'listen'))]
        self.tls_request=[s for s in self.request if self.server(s) in self.tls]
        self.explicit_listeners = (bool(c.listener_groups) and
            all(self.local(s,'listen') and all(f.listener and f.state=='observed' for f in self.local(s,'listen'))
                for s in self.servers))
        self.plain_frontend = self.explicit_listeners and all(
            g.state=='resolved' and not g.tls for g in c.listener_groups
        )

    def external_frontend(self):
        return self.plain_frontend and self.context is not None and all(
            self.context.scopes.get(s.id) is not None
            and self.context.scopes[s.id].frontend_tls == 'external'
            for s in self.servers
        )

    def descendants(self, scope):
        return [s for s in self.c.scopes if scope.id in self.uncertainty.ancestors(s.id)]

    def route_facts(self, scope):
        return [self.facts[x] for x in scope.fact_ids
                if self.facts[x].directive in {*TRANSPORT, 'fastcgi_pass','uwsgi_pass','scgi_pass'}]

    def add_map_provenance(self, row):
        if not self.maps:
            return
        mapped = {}
        consumers = {'access_log','proxy_set_header','grpc_set_header','proxy_pass','grpc_pass'}
        for ref in row['evidence']:
            fact = self.facts[ref['fact_id']]
            if fact.directive not in consumers:
                continue
            for arg in fact.args:
                for braced, bare in re.findall(r'\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))', arg):
                    for scope in self.maps.get(braced or bare, ()):
                        mapped[scope.id] = {'scope_id':scope.id,'source':scope.source.model_dump() if scope.source else None}
        if mapped:
            row['related_maps'] = list(mapped.values())

    def validate_listener_groups(self):
        seen=set(); ids=set()
        for g in self.c.listener_groups:
            if g.id in ids or not g.listen_fact_ids or len(set(g.listen_fact_ids))!=len(g.listen_fact_ids):
                raise ValueError('Invalid listener group IDs')
            ids.add(g.id)
            if any(x not in self.facts or x in seen for x in g.listen_fact_ids): raise ValueError('Invalid listener reference')
            seen.update(g.listen_fact_ids)
            fs=[self.facts[x] for x in g.listen_fact_ids]
            members=list(dict.fromkeys(f.scope_id for f in fs))
            if members!=g.server_scope_ids or any(s not in {x.id for x in self.servers} for s in members):
                raise ValueError('Invalid listener members')
            if any(f.directive!='listen' or not f.listener or f.listener.port!=g.port or f.listener.transport!=g.transport for f in fs):
                raise ValueError('Inconsistent listener group')
            if g.tls!=any(f.listener.tls for f in fs): raise ValueError('Inconsistent TLS group')
            defaults=[f.scope_id for f in fs if f.listener.default_server]
            if g.state=='unresolved':
                if g.default_selection!='unresolved' or g.default_server_scope_id is not None: raise ValueError('Invalid unresolved listener')
            elif g.default_selection=='explicit':
                if defaults!=[g.default_server_scope_id]: raise ValueError('Invalid explicit default server')
            elif g.default_selection=='first':
                if defaults or g.default_server_scope_id!=members[0]: raise ValueError('Invalid first default server')
            else: raise ValueError('Invalid listener selection')
        if self.c.listener_groups:
            expected={f.id for s in self.servers for f in self.local(s,'listen') if f.listener}
            if seen!=expected: raise ValueError('Incomplete listener groups')
    def server(self,s):
        while s:
            if s.kind=='server': return s if s.parent_id in {h.id for h in self.http} else None
            s=self.scopes.get(s.parent_id)
        return None
    def local(self,s,n): return [self.facts[x] for x in s.fact_ids if self.facts[x].directive==n]
    def effective(self,s,n):
        names={'allow','deny'} if n=='access_rules' else set(COUPLED_LISTS.get(n,(n,)))
        if self.uncertainty.affects(s.id,names): return None
        e=s.effective.get(n)
        if e:
            fs=[self.facts[x] for x in e.fact_ids]
            names={'allow','deny'} if n=='access_rules' else {n}
            if any(f.directive not in names for f in fs): raise ValueError('Invalid effective directive')
            if e.state=='unresolved' or any(f.state!='observed' for f in fs) or (n in SCALARS and len(fs)>1): return None
            # Reconcile effective references with normalized local declarations, not raw CLI.
            p=s; expected=[]
            while p and (p.kind in {'http','server','location'} or (p.kind=='main' and n=='error_log')):
                expected=[self.facts[x] for x in p.fact_ids if self.facts[x].directive in names]
                if expected or (n in COUPLED_LISTS and any(self.local(p,k) for k in COUPLED_LISTS[n])): break
                p=self.scopes.get(p.parent_id)
            if [f.id for f in expected]!=e.fact_ids: return None
            if e.state in {'explicit','inherited'} and not fs: return None
            if e.state=='unknown' and fs: return None
            if e.state=='explicit' and any(f.scope_id!=s.id for f in fs): return None
            if e.state=='inherited' and any(f.scope_id==s.id for f in fs): return None
            return fs
        # Only known inheritance families not projected by Phase 1.
        if n not in {'resolver','ssl_trusted_certificate','limit_req_dry_run','limit_conn_dry_run',
                     *GRPC_HEADERS,*GRPC_TLS,*SSL_COMMANDS,'ssl_reject_handshake','ssl_dhparam'}: return None
        p=s
        while p and p.kind in {'http','server','location'}:
            fs=self.local(p,n)
            if fs or (n in COUPLED_LISTS and any(self.local(p,k) for k in COUPLED_LISTS[n])):
                return fs if (n not in SCALARS or len(fs)==1) and all(f.state=='observed' for f in fs) else None
            p=self.scopes.get(p.parent_id)
        return []

    def control_uncertain(self, scope_id, rule_id):
        names=set(DEPENDENCIES[rule_id])
        if scope_id is None:
            return any(self.uncertainty.affects(s.id,names) for s in self.scopes.values())
        if self.uncertainty.affects(scope_id,names): return True
        if names.intersection(TRANSPORT):
            for fact in self.route_facts(self.scopes[scope_id]):
                if fact.directive not in names or not fact.target or not fact.target.upstream_scope_id:
                    continue
                if self.uncertainty.affects(fact.target.upstream_scope_id, names):
                    return True
        # Legacy contracts cannot establish cross-vhost TLS negotiation.
        if rule_id in {'4.1.2','4.1.4','4.1.5','4.1.6','4.1.7','4.1.8','4.1.11','5.2.1','5.2.3'}:
            own = self.server(self.scopes[scope_id])
            if not own or (self.scopes[scope_id].kind != 'server' and rule_id != '4.1.8'):
                return False
            if not self.c.listener_groups:
                sockets={(f.listener.transport,f.listener.port) for f in self.local(own,'listen') if f.listener} if own else set()
                if any((f.listener.transport,f.listener.port) in sockets for s in self.servers if s!=own for f in self.local(s,'listen') if f.listener):
                    return True
            for group in self.c.listener_groups:
                if own.id in group.server_scope_ids:
                    if group.state=='unresolved' or names.intersection(group.unresolved_parameters): return True
                    if any(self.uncertainty.affects(member, names) for member in group.server_scope_ids):
                        return True
        return False

def finding(scope,status,message,fs=()):
    return {'scope_id':scope.id if scope else None,'status':status,'message':message,
            'evidence':[{'fact_id':f.id,'directive':f.directive,'source':f.source.model_dump()} for f in fs]}

def check(v, scopes, names, fn):
    out=[]
    for s in scopes:
        values=[v.effective(s,n) for n in names]
        if any(x is None for x in values): out.append(finding(s,REVIEW,'Valeur non résolue.')); continue
        status,msg=fn(*values)
        out.append(finding(s,status,msg,[f for fs in values for f in fs]))
    return out or [finding(None,REVIEW,'Aucun contexte pertinent établi.')]

def one(fs): return fs[0] if len(fs)==1 else None

def scalar(fs,attr,default=None):
    if not fs: return default
    f=one(fs); return getattr(f,attr) if f else None

def exact(fs,args):
    if not fs: return False
    return len(fs)==1 and fs[0].args==args

def timeout(fs,default,threshold):
    x=scalar(fs,'milliseconds',default)
    if x is None: return REVIEW,'Durée indéterminée.'
    return (PASS if 0<x<=threshold else FAIL),f'Durée {x} ms (limite {threshold} ms, non nulle).'+(' Défaut NGINX 1.28.x.' if not fs else '')

def present(fs): return bool(fs) and all(f.args and f.state=='observed' and all('$' not in a for a in f.args) for f in fs)

def result(ok,msg): return (PASS if ok else FAIL),msg


LOG_FIELDS = {'time_iso8601','remote_addr','remote_user','request','status','http_user_agent'}


def audit_log_formats(v):
    formats = {}
    for http in v.http:
        for fact in v.local(http,'log_format'):
            if fact.args:
                formats.setdefault(fact.args[0], []).append(fact)
    findings = []
    for scope in v.request:
        logs = v.effective(scope,'access_log')
        if logs is None:
            findings.append(finding(scope,REVIEW,'Journal actif indéterminé.'))
            continue
        candidates = []
        evidence = list(logs)
        if not logs:
            candidates.append(FAIL)  # NGINX built-in combined lacks time_iso8601.
        for log in logs:
            if not log.args or log.args[0] in {'off','/dev/null'}:
                continue
            options = log.args[1:]
            name = options[0] if options and '=' not in options[0] else 'combined'
            conditional = any(arg.startswith('if=') for arg in options)
            definitions = formats.get(name, [])
            if name == 'combined' and not definitions:
                candidates.append(REVIEW if conditional else FAIL)
                continue
            fmt = one(definitions)
            if not fmt or fmt.state!='observed' or len(fmt.args)<2:
                candidates.append(REVIEW)
                continue
            evidence.append(fmt)
            fields = {a or b for token in fmt.args[1:] for a,b in
                      re.findall(r'(?<!\\)\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))',token)}
            candidates.append(REVIEW if conditional else PASS if LOG_FIELDS<=fields else FAIL)
        if PASS in candidates:
            status, message = PASS, 'Un journal actif sans condition contient les six champs CIS.'
        elif REVIEW in candidates:
            status, message = REVIEW, 'Format détaillé actif non établi.'
        elif not candidates:
            if scope in v.routes and logs and all(
                log.args and log.args[0] in {'off','/dev/null'} for log in logs
            ):
                status, message = FAIL, 'Aucun journal détaillé actif sur la route proxy.'
            else:
                status, message = REVIEW, 'Format détaillé actif non établi pour ce contexte.'
        else:
            status, message = FAIL, 'Les formats actifs connus omettent au moins un champ requis.'
        findings.append(finding(scope,status,message,evidence))
    return findings


def plaintext_servers(v):
    if v.c.listener_groups:
        ids = {sid for group in v.c.listener_groups if not group.tls for sid in group.server_scope_ids}
        return [s for s in v.servers if s.id in ids or not v.local(s,'listen')]
    return [s for s in v.servers if not v.local(s,'listen') or
            any(f.listener and not f.listener.tls for f in v.local(s,'listen'))]


def redirects(v):
    if v.external_frontend():
        return [finding(None,REVIEW,'Redirection publique à vérifier sur le terminateur externe déclaré.')]
    out = []
    for server in plaintext_servers(v):
        branch = v.descendants(server)
        local = v.local(server,'return') + v.local(server,'rewrite')
        preconditions = any(s.kind=='if' and s.parent_id==server.id for s in branch)
        if len(local)==1 and not preconditions and redirect(local[0]):
            out.append(finding(server,PASS,'Redirection HTTPS inconditionnelle au niveau serveur.',local))
            continue
        if local or preconditions or any(v.uncertainty.affects(s.id, set(DEPENDENCIES['4.1.1'])) for s in branch):
            out.append(finding(server,REVIEW,'Ordre ou condition de réécriture indéterminés.',local))
            continue
        locations = [s for s in branch if s.kind=='location']
        if len(locations)==1 and locations[0].parent_id==server.id and locations[0].args==['/']:
            scope = locations[0]
            actions = v.local(scope,'return')+v.local(scope,'rewrite')
            modifiers = any(v.local(s,name) for s in (server,scope)
                            for name in ('error_page','try_files','internal'))
            if not modifiers and len(actions)==1 and redirect(actions[0]):
                out.append(finding(scope,PASS,'La seule location couvre les requêtes et redirige vers HTTPS.',actions))
            elif not modifiers and not actions and len(v.route_facts(scope))==1:
                out.append(finding(scope,FAIL,'Route proxy accessible en HTTP sans redirection NGINX.',v.route_facts(scope)))
            else:
                out.append(finding(scope,REVIEW,'Redirection ou exception à qualifier.',actions))
        else:
            out.append(finding(server,REVIEW,'Couverture des locations ou rejet du catch-all à qualifier.'))
    if not out and v.explicit_listeners and all(group.tls and group.state=='resolved' for group in v.c.listener_groups):
        return [finding(None,NA,'Tous les groupes d’écoute fournis exigent TLS.')]
    return out or [finding(None,REVIEW,'Écoutes HTTP non qualifiées.')]


def certificate_paths(certificates, keys):
    if not certificates or not keys or len(keys) < len(certificates):
        return FAIL, 'Paire certificat et clé incomplète.'
    if not present(certificates) or not present(keys) or any(len(f.args)!=1 for f in certificates+keys):
        return REVIEW, 'Paire certificat et clé dynamique ou non qualifiée.'
    return PASS, 'Paire statique configurée. La validité et la chaîne restent à établir.'


def tls_findings(v, control):
    if control=='4.1.1':
        return redirects(v)
    if control in FRONTEND_ONLY and not v.tls:
        if v.external_frontend():
            return [finding(None,NA,'Terminaison externe déclarée pour toutes les écoutes HTTP de ce composant.')]
        return [finding(None,REVIEW,'Topologie TLS entrante non établie pour les écoutes sans TLS.')]

    if control in {'4.1.4','4.1.5','4.1.6'}:
        out = check(v,v.tls,['ssl_protocols','ssl_conf_command'],protocol_result) if v.tls else []
        if control=='4.1.5':
            # The CIS audit procedure tests ssl_protocols. Preference is guidance.
            for row in out:
                scope = v.scopes[row['scope_id']]
                preference = v.effective(scope,'ssl_prefer_server_ciphers')
                if preference and scalar(preference,'boolean') is True:
                    row['message'] += ' La description recommande de désactiver la préférence serveur.'
                    row['evidence'].extend(finding(scope,PASS,'',preference)['evidence'])
            return out
        for scope in v.routes:
            fs = v.route_facts(scope)
            fact = one(fs)
            scheme = target_scheme(fact)
            if scheme is None:
                out.append(finding(scope,REVIEW,'Transport upstream indéterminé.',fs))
            elif scheme in {'https','grpcs'}:
                prefix = fact.directive.removesuffix('_pass') + '_ssl_'
                out.extend(check(v,[scope],[prefix+'protocols',prefix+'conf_command'],protocol_result))
        if not v.tls and (not v.plain_frontend or (out and not v.external_frontend())):
            out.append(finding(None,REVIEW,'Couverture des écoutes TLS inconnue.'))
        if not out:
            if control=='4.1.4' and v.plain_frontend and not v.external_frontend():
                return [finding(None,FAIL,'Aucune configuration de protocoles TLS sur les liaisons établies.')]
            return [finding(None,REVIEW,'Aucune liaison TLS qualifiée pour cette recommandation.')]
        if control=='4.1.6':
            for row in out:
                row['status'] = NA if row['status']==PASS else REVIEW
                row['message'] = ('TLS 1.3 exclusif sur la liaison qualifiée.' if row['status']==NA
                                  else 'Dépendance aux paramètres DH historiques à vérifier.')
        return out

    if control in {'4.1.9','4.1.10'}:
        out = []
        for scope, module in v.module_routes:
            fs = v.route_facts(scope)
            scheme = target_scheme(one(fs))
            if scheme is None:
                out.append(finding(scope,REVIEW,'Destination ou transport upstream non qualifié.',fs))
                continue
            if scheme in {'http','grpc'}:
                out.append(finding(scope,FAIL,'Liaison upstream en clair. Le mécanisme TLS requis est absent.',fs))
                continue
            prefix = module + '_ssl_'
            if control=='4.1.9':
                rows = check(v,[scope],[prefix+'certificate',prefix+'certificate_key'],certificate_paths)
            else:
                rows = check(v,[scope],[prefix+'verify',prefix+'trusted_certificate',prefix+'name',prefix+'conf_command'],verify_upstream)
            rows[0]['evidence'].extend(finding(scope,PASS,'',fs)['evidence'])
            out.extend(rows)
        return out

    out = []
    scopes = v.tls_request if control=='4.1.8' else v.tls
    for scope in scopes:
        server = v.server(scope)
        rejection = v.effective(server,'ssl_reject_handshake')
        if rejection is None:
            out.append(finding(scope,REVIEW,'Comportement du rejet TLS indéterminé.'))
        elif exact(rejection,['on']):
            out.append(finding(scope,NA,'Le virtual host rejette la négociation TLS.',rejection))
        elif control=='4.1.2':
            certs = v.effective(server,'ssl_certificate')
            keys = v.effective(server,'ssl_certificate_key')
            groups = [g for g in v.c.listener_groups if g.tls and server.id in g.server_scope_ids]
            if (certs==[] and keys==[] and any(g.default_server_scope_id != server.id for g in groups)):
                out.append(finding(scope,REVIEW,'Le certificat peut dépendre du serveur TLS par défaut.'))
            else:
                out.extend(check(v,[scope],['ssl_certificate','ssl_certificate_key'],certificate_paths))
        elif control=='4.1.7':
            out.extend(check(v,[scope],['ssl_stapling','ssl_stapling_verify','ssl_trusted_certificate','resolver'],ocsp))
        elif control=='4.1.8':
            out.extend(check(v,[scope],['add_header'],hsts))
        elif control=='4.1.11':
            out.extend(check(v,[scope],['ssl_session_tickets','ssl_conf_command'],session_tickets))
    return out


def verify_upstream(verify, ca, name, commands):
    if commands:
        return REVIEW,'Effet des commandes OpenSSL sur la vérification non qualifié.'
    if not verify or scalar(verify,'boolean') is False or not ca or not name:
        return FAIL,'Vérification activée, CA et nom explicites requis.'
    if scalar(verify,'boolean') is not True or not present(ca) or not present(name) or any(len(f.args)!=1 for f in ca+name):
        return REVIEW,'CA ou nom dynamique, masqué ou non qualifié.'
    return PASS,'Vérification, CA et nom explicites. Identité et chaîne à confirmer.'


def ocsp(enabled, verify, ca, dns):
    if not enabled or not verify or scalar(enabled,'boolean') is False or scalar(verify,'boolean') is False or not ca or not dns:
        return FAIL,'Paramètres OCSP requis absents ou désactivés.'
    if scalar(enabled,'boolean') is not True or scalar(verify,'boolean') is not True or not present(ca) or not present(dns):
        return REVIEW,'Configuration OCSP non qualifiée.'
    return PASS,'Quatre paramètres OCSP déclarés. Réponse, CA et DNS à vérifier.'


def hsts(headers):
    hs = [f for f in headers if f.header_name=='strict-transport-security']
    if not hs:
        return FAIL,'Directive add_header HSTS absente dans le contexte effectif.'
    if len(hs)!=1 or '$' in (hs[0].header_value or ''):
        return REVIEW,'HSTS multiple ou dynamique.'
    parts = [x.strip().lower() for x in (hs[0].header_value or '').split(';')]
    ages = [m for x in parts if (m:=re.fullmatch(r'max-age\s*=\s*(\d{1,12})',x))]
    return result(len(ages)==1 and int(ages[0][1])>=31536000 and
                  'includesubdomains' in parts and hs[0].always is True,
                  'HSTS requiert max-age >= 31536000, includeSubDomains et always.')


def session_tickets(tickets, commands):
    if scalar(tickets,'boolean') is False:
        return FAIL,'Tickets TLS explicitement désactivés.'
    if commands:
        return REVIEW,'Effet des commandes OpenSSL sur les tickets non qualifié.'
    if tickets and scalar(tickets,'boolean') is not True:
        return REVIEW,'Valeur de tickets non qualifiée.'
    return PASS,'Tickets TLS activés par configuration ou par défaut documenté.'


def inspect(v,i):
    r=v.request
    if i.startswith('4.1.') and i != '4.1.3':
        return tls_findings(v, i)
    if i=='1.1.1':
        return [finding(None,REVIEW,'Version déclarée, non prouvée par nginx -V; vérifier installation et modules.')]
    if i in {'1.2.1','1.2.2','2.2.2','2.2.3','2.3.1','2.3.2','2.3.3','4.1.3'}:
        return [finding(None,REVIEW,'Preuve système indispensable; aucun accès à la machine cible.')]
    if i=='2.1.1':
        fs=v.local(v.main,'load_module'); return [finding(v.main,REVIEW,'Vérifier la nécessité des modules et les options de compilation.',fs)]
    if i=='2.2.1':
        fs=v.local(v.main,'user'); return [finding(v.main,FAIL if len(fs)==1 and fs[0].args and fs[0].args[0]=='root' else REVIEW,'Vérifier identité effective, UID, groupes et sudo.',fs)]
    if i=='2.4.1':
        if v.context is not None and v.context.approved_listeners is not None and v.explicit_listeners:
            approved = {(x.address,x.port,x.transport) for x in v.context.approved_listeners}
            groups = v.c.listener_groups
            evidence = [v.facts[fid] for group in groups for fid in group.listen_fact_ids]
            if all(group.state=='resolved' for group in groups):
                matched = all((g.address,g.port,g.transport) in approved for g in groups)
                return [finding(None,PASS if matched else FAIL,
                                'Écoutes numériques comparées à la liste approuvée.',evidence)]
        return [finding(s,REVIEW,'Comparer les écoutes à la liste approuvée et aux sockets actifs.',v.local(s,'listen')) for s in v.servers]
    if i=='2.4.2':
        return [finding(s,REVIEW,'Résoudre les groupes adresse/port, le serveur par défaut et tester les hôtes inconnus.',v.local(s,'listen')+v.local(s,'return')+v.local(s,'ssl_reject_handshake')) for s in v.servers]
    if i in {'2.4.3','2.4.4'}:
        n='keepalive_timeout' if i=='2.4.3' else 'send_timeout'; d=75000 if i=='2.4.3' else 60000
        return check(v,r,[n],lambda fs:timeout(fs,d,10000))
    if i=='2.5.1': return check(v,r,['server_tokens'],lambda fs:(REVIEW,'Valeur server_tokens non qualifiée.') if fs and not (exact(fs,['on']) or exact(fs,['off']) or exact(fs,['build'])) else result(exact(fs,['off']),'server_tokens doit être off; vérifier aussi les réponses HTTP.'))
    if i=='2.5.2': return [finding(s,REVIEW,'Inspecter le contenu des pages et les réponses réelles.',v.local(s,'error_page')) for s in r]
    if i=='2.5.3': return [finding(s,REVIEW,'Vérifier la sélection des locations, les exceptions ACME et les réponses HTTP.',v.local(s,'deny')+v.local(s,'return')) for s in v.locations] or [finding(None,REVIEW,'Vérification fonctionnelle requise.')]
    if i=='2.5.4':
        def hide(h,p):
            hidden={f.args[0].lower() for f in h if len(f.args)==1}|{'server'} # Server est masqué par défaut
            passed={f.args[0].lower() for f in p if len(f.args)==1}
            return result({'server','x-powered-by'}<=hidden-passed,'Masquage Server et X-Powered-By; confirmer les réponses backend.')
        return [row for scope, module in v.module_routes
                for row in check(v,[scope],[module+'_hide_header',module+'_pass_header'],hide)]
    if i=='3.1':
        return audit_log_formats(v)
    if i=='3.2':
        def logs(fs):
            if not fs: return REVIEW,'Log par défaut; vérifier destination effective et collecte.'
            if all(f.args==['off'] for f in fs): return REVIEW,'Journalisation désactivée; vérifier criticité et exception documentée.'
            if all(f.args and f.args[0] not in {'off','/dev/null'} and not any(a.startswith('if=') for a in f.args) for f in fs): return PASS,'Destination configurée; confirmer fonctionnement et criticité.'
            return REVIEW,'Destination conditionnelle, mixte ou non standard.'
        out=check(v,r,['access_log'],logs)
        for row in out:
            policy = v.context.scopes.get(row['scope_id']) if v.context else None
            protected = policy is not None and policy.critical_logging is True
            if (row['scope_id'] in {s.id for s in v.routes} and row['evidence'] and
                all(v.facts[e['fact_id']].args and v.facts[e['fact_id']].args[0] in {'off','/dev/null'} and
                    (protected or v.scopes[v.facts[e['fact_id']].scope_id].kind in {'http','server'}) for e in row['evidence'])):
                row['status']=FAIL;row['message']='Access log désactivé sur une route proxy; examiner les éventuelles exceptions métier.'
        return out
    if i=='3.3':
        def errors(fs):
            if not fs: return REVIEW,'Destination ou niveau non établi.'
            if all(f.args and (f.args[0]=='/dev/null' or (len(f.args)>1 and f.args[1] in {'crit','alert','emerg'})) for f in fs): return FAIL,'Destinations ou niveaux explicitement insuffisants.'
            if all(len(f.args)>=2 and f.args[0].startswith('/') and f.args[0]!='/dev/null' and '$' not in f.args[0] and f.args[1]=='info' for f in fs): return PASS,'Niveau info et destination locale statique configurés; confirmer politique et écriture.'
            return REVIEW,'Le niveau doit être validé selon la politique; le CIS cite aussi notice.'
        out=[]
        for s in r:
            fs=v.effective(s,'error_log')
            if fs==[]: fs=v.local(v.main,'error_log')
            status,msg=errors(fs) if fs is not None else (REVIEW,'Héritage non résolu.')
            out.append(finding(s,status,msg,fs or []))
        return out
    if i=='3.4':
        def forwarding(fs):
            x=[f.header_value for f in fs if f.header_name=='x-forwarded-for']; y=[f.header_value for f in fs if f.header_name=='x-real-ip']
            if any('$' in (value or '') and value not in {'$proxy_add_x_forwarded_for','$remote_addr'} for value in x+y):
                return REVIEW,'En-tête IP dynamique dont la valeur et la chaîne de confiance ne sont pas établies.'
            return result(x in [['$proxy_add_x_forwarded_for'],['$remote_addr']] and y==['$remote_addr'],'Deux en-têtes IP attendus; vérifier la chaîne de confiance.')
        return [row for scope, module in v.module_routes
                for row in check(v,[scope],[module+'_set_header'],forwarding)]
    if i=='5.1.1':
        def acl(fs,satisfy):
            if satisfy and not exact(satisfy,['all']):
                return REVIEW,'satisfy peut autoriser une autre méthode d’accès; fermeture IP non prouvée.'
            if not fs: return REVIEW,'Aucune ACL; vérifier nécessité selon politique.'
            first=next((f for f in fs if f.args==['all']),None)
            if first and first.directive=='allow': return REVIEW,'allow all autorise les sources non filtrées auparavant; comparer à la politique.'
            if first and first.directive=='deny': return PASS,'Fermeture générale présente; vérifier CIDR approuvés, ordre et satisfy.'
            return REVIEW,'Pas de fermeture générale démontrée.'
        return check(v,v.routes,['access_rules','satisfy'],acl)
    if i=='5.1.2':
        out=[]
        for s in v.routes:
            blocks=[v.scopes[x] for x in s.children if v.scopes[x].kind=='limit_except']
            fs=[f for b in blocks for f in v.local(b,'deny')+v.local(b,'allow')]
            supported = method_subset(v,s) is not None and not any(
                v.uncertainty.affects(b.id,{'allow','deny','satisfy'}) for b in blocks
            )
            out.append(finding(s,PASS if supported else REVIEW,
                               'Restriction limit_except qualifiée statiquement.' if supported else
                               'Restriction non démontrée dans le sous-ensemble analysé.',fs))
        return out or [finding(None,REVIEW,'Politique des méthodes nécessaire.')]
    if i=='5.2.1':
        def delays(a,b,c):
            if not (a and b and c):
                return FAIL,'La procédure CIS demande trois délais explicites dans http ou server.'
            x=[scalar(fs,'milliseconds',60000) for fs in (a,b,c)]
            if any(z is None for z in x): return REVIEW,'Délais indéterminés.'
            if any(z==0 for z in x): return REVIEW,'Délai nul; vérifier comportement et politique.'
            return (PASS if all(0<z<=20000 for z in x) and a and b and c else REVIEW),'Délais comparés à la plage indicative CIS; exceptions applicatives à vérifier.'
        # header timeout is only meaningful at http/server, never assume location inheritance.
        return check(v,v.servers,['client_header_timeout','client_body_timeout','send_timeout'],delays)+check(v,v.locations,['client_body_timeout','send_timeout'],lambda a,b:(PASS if all(fs and 0<(scalar(fs,'milliseconds') or 0)<=20000 for fs in (a,b)) else REVIEW,'Délais locaux à valider selon les besoins.')) if v.locations else check(v,v.servers,['client_header_timeout','client_body_timeout','send_timeout'],delays)
    if i=='5.2.2':
        out=check(v,v.http,['client_max_body_size'],lambda fs:result(bool(fs) and (scalar(fs,'bytes') or 0)>0,'Limite globale explicite et non nulle attendue.'))
        global_size=scalar(v.effective(v.http[0],'client_max_body_size') or [],'bytes') if v.http else None
        out+=check(v,r,['client_max_body_size'],lambda fs:(FAIL if scalar(fs,'bytes',1048576)==0 else PASS if fs and global_size is not None and scalar(fs,'bytes')==global_size else REVIEW,'Vérifier justification des tailles et éventuelles surcharges.'))
        return out
    if i=='5.2.3':
        def buffers(fs):
            return (PASS if not fs or (len(fs)==1 and len(fs[0].args)==2 and fs[0].args[0]=='4' and fs[0].args[1].lower() in {'8k','8192'}) else REVIEW),'4 × 8 Kio ou défaut NGINX accepté; autre valeur à justifier.'
        return check(v,v.servers,['large_client_header_buffers'],buffers)
    if i in {'5.2.4','5.2.5'}:
        n='limit_conn' if i=='5.2.4' else 'limit_req'; zones={}; zone_counts=Counter()
        for h in v.http:
            for f in v.local(h,n+'_zone'):
                for a in f.args:
                    if a.startswith('zone='):
                        name=a[5:].split(':')[0]; zones[name]=f; zone_counts[name]+=1
        def limits(fs,dry):
            if not fs: return REVIEW,'Limite absente; vérifier si cet endpoint doit être limité.'
            if scalar(dry,'boolean',False) is True: return FAIL,'Mode dry-run : limitation non appliquée.'
            names=[f.args[0] if n=='limit_conn' else next((a[5:] for a in f.args if a.startswith('zone=')),None) for f in fs if f.args]
            if len(names)!=len(fs) or any(x not in zones for x in names): return REVIEW,'Zone de limitation non résolue.'
            if any(zone_counts[x]!=1 for x in names): return REVIEW,'Déclarations de zone répétées ou ambiguës.'
            if any(not zones[x].args or zones[x].args[0] not in {'$binary_remote_addr','$remote_addr'} for x in names): return REVIEW,'Clé de limitation à vérifier (IP effective).'
            if n=='limit_conn':
                valid=all(len(f.args)==2 and re.fullmatch(r'[1-9]\d*',f.args[1]) for f in fs)
            else:
                valid=all(any(re.fullmatch(r'rate=[1-9]\d*r/[sm]',a) for a in zones[x].args) for x in names)
            return (PASS if valid else REVIEW),'Zone et application présentes; valider seuil, burst, criticité et clé IP.'
        out=check(v,v.routes,[n,n+'_dry_run'],limits)
        for row in out:
            # Include zone declaration provenance alongside the consuming limit.
            for e in list(row['evidence']):
                f=v.facts[e['fact_id']]
                if f.directive!=n or not f.args: continue
                name=f.args[0] if n=='limit_conn' else next((a[5:] for a in f.args if a.startswith('zone=')),None)
                if name in zones:
                    z=zones[name]; ev={'fact_id':z.id,'directive':z.directive,'source':z.source.model_dump()}
                    if ev not in row['evidence']: row['evidence'].append(ev)
        return out
    raise AssertionError(i)

def audit_normalized(value, *, context=None, level=2):
    """Audit normalized facts with an optional independent business policy."""
    if type(level) is not int or level not in (1,2): raise ValueError('level must be 1 or 2')
    c=value if isinstance(value,ProxyContractV1) else (ProxyContractV1.model_validate_json(value) if isinstance(value,(str,bytes)) else ProxyContractV1.model_validate(value))
    context = ProxyAuditContextV1.from_input(context) if context is not None else None
    v=View(c, context); rows=[]
    business = None
    if context is not None:
        validate_context(v, context, POLICIES)
        business = evaluate_context(v, context)
    supported_scope=bool(v.routes) and all(f.scope_id in {s.id for s in v.routes} for f in c.facts if f.directive in {'proxy_pass','grpc_pass','fastcgi_pass','uwsgi_pass','scgi_pass'})
    for rule in CATALOG:
        if rule['level']>level: continue
        i=rule['id']; findings=inspect(v,i) or [finding(None,REVIEW,'Aucun contexte pertinent établi.')]
        if i in MODULE_RULES:
            for scope in v.other_routes:
                others = [f for f in v.route_facts(scope) if f.directive not in TRANSPORT]
                if others:
                    findings.append(finding(scope,REVIEW,'Module upstream hors périmètre.',others))
        # Unqualified input cannot prove absence, inheritance or compliance.
        for f in findings:
            if (not v.complete or not v.version_ok or not supported_scope or
                v.control_uncertain(f['scope_id'],i)) and f['status']!=REVIEW:
                f['message']+=' Verdict suspendu : dépendances ou intégrité des données non qualifiées.';f['status']=REVIEW
        states={f['status'] for f in findings}
        static=FAIL if FAIL in states else REVIEW if REVIEW in states else PASS if PASS in states else NA
        verified = ()
        violated = ()
        if business is not None:
            approved = [item for item in business['checks'] if item['control_id']==i]
            if i=='5.1.1' and approved and all(item['status']==PASS for item in approved):
                if {item['scope_id'] for item in approved}=={s.id for s in v.routes}:
                    verified = ('approved_networks',)
            elif i=='5.1.1' and any(item['status']==FAIL for item in approved):
                violated = ('approved_networks',)
            elif i=='2.4.1' and approved and all(item['status']==PASS for item in approved):
                verified = ('authorized_listeners',)
        status, criteria = POLICIES[i].decide(static, verified, violated)
        for item in findings:
            item['configuration_criterion'] = POLICIES[i].decide(item['status'])[1]['configuration']
            v.add_map_provenance(item)
        rows.append({**rule,'status':status,'static_status':static,'assessment_scope':'offline_configuration_only','findings':findings,'criteria':criteria,'review_reason':rule['additional_evidence'] if status==REVIEW else None})
    counts=Counter(x['status'] for x in rows); sc=Counter(x['static_status'] for x in rows)
    report = {'schema_version':'1.0','benchmark':{'name':'CIS NGINX Benchmark','version':'3.1.0','edition':'DEU/GER','profile':'Proxy','level':level},'input':{'target_version':c.target_version,'version_verified':False,'backend':c.backend,'completeness':c.declared_completeness,'configuration_qualified_for_static_checks':v.complete and v.version_ok and supported_scope and not v.uncertainty.global_gap and not v.uncertainty.gaps,'qualification_mode':'per_control_dependencies','semantic_validation':c.semantic_validation,'diagnostic_count':len(c.diagnostics),'unknown_count':len(c.unknown)},'disclaimer':'Offline static screening only. PASS is not live CIS certification. All CIS recommendations are Manual. No overall compliance score.','summary':{'total':len(rows),**{k:counts[k] for k in (PASS,FAIL,REVIEW,NA)}},'static_summary':{k:sc[k] for k in (PASS,FAIL,REVIEW,NA)},'controls':rows}
    if business is not None:
        report['business_policy'] = business
    return report
