"""Deterministic offline checks on ProxyContractV1, never on raw configuration.

PASS means the *static* requirement was satisfied, not live CIS certification.
Manual evidence cannot be replaced by a successful string match.
"""
from collections import Counter
from pathlib import Path
import json
import re
from ..models import ProxyContractV1
from ..registry import COUPLED_LISTS, DEFAULTS
from ..uncertainty import Uncertainty
from .dependencies import DEPENDENCIES, HTTP_PROXY_ONLY

CATALOG = json.loads(Path(__file__).with_name('catalog.json').read_text(encoding='utf-8'))
PASS, FAIL, REVIEW, NA = 'PASS', 'FAIL', 'NEEDS_REVIEW', 'NOT_APPLICABLE'
# Only checks with a bounded static criterion may produce a final static PASS.
STATIC = {'2.4.3','2.4.4','4.1.6','5.2.3'}

class View:
    def __init__(self, c):
        self.c=c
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
        self.https_proxy=[s for s in self.proxy if (f:=self.local(s,'proxy_pass')[0]).target and f.target.scheme=='https' and not f.target.dynamic]
        self.dynamic_proxy=any(len(self.local(s,'proxy_pass'))!=1 or not (f:=self.local(s,'proxy_pass')[0]).target or f.target.dynamic or f.state!='observed' for s in self.proxy)
        self.plain_frontend=(bool(c.listener_groups) and all(g.state=='resolved' and not g.tls for g in c.listener_groups)
                             and all(self.local(s,'listen') for s in self.servers))
        self.plain_routes=bool(self.routes)
        for s in self.routes:
            fs=[self.facts[x] for x in s.fact_ids if self.facts[x].target]
            if (len(fs)!=1 or fs[0].target.dynamic or fs[0].state!='observed' or
                (fs[0].directive,fs[0].target.scheme) not in {('proxy_pass','http'),('grpc_pass','grpc')}):
                self.plain_routes=False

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
            if e.state=='unresolved' or any(f.state!='observed' for f in fs): return None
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
        if n not in {'resolver','ssl_trusted_certificate','limit_req_dry_run','limit_conn_dry_run'}: return None
        p=s
        while p and p.kind in {'http','server','location'}:
            fs=self.local(p,n)
            if fs: return fs if len(fs)==1 and fs[0].state=='observed' else None
            p=self.scopes.get(p.parent_id)
        return []

    def control_uncertain(self, scope_id, rule_id):
        names=set(DEPENDENCIES[rule_id])
        if scope_id is None:
            return any(self.uncertainty.affects(s.id,names) for s in self.scopes.values())
        if self.uncertainty.affects(scope_id,names): return True
        # Legacy contracts cannot establish cross-vhost TLS negotiation.
        if rule_id in {'4.1.4','4.1.5','4.1.6','4.1.11'}:
            if not self.c.listener_groups:
                own=self.server(self.scopes[scope_id])
                sockets={(f.listener.transport,f.listener.port) for f in self.local(own,'listen') if f.listener} if own else set()
                if any((f.listener.transport,f.listener.port) in sockets for s in self.servers if s!=own for f in self.local(s,'listen') if f.listener):
                    return True
            for group in self.c.listener_groups:
                if scope_id in group.server_scope_ids and group.tls:
                    if group.state=='unresolved' or names.intersection(group.unresolved_parameters): return True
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

def inspect(v,i):
    r=v.request; tls=v.tls; tr=v.tls_request; hp=v.https_proxy
    if not tls and v.plain_frontend and i in {'4.1.2','4.1.5','4.1.7','4.1.8','4.1.11'}:
        return [finding(None,NA,'Absence de TLS entrant établie sur les groupes d’écoute fournis.')]
    if i=='1.1.1':
        return [finding(None,REVIEW,'Version déclarée, non prouvée par nginx -V; vérifier installation et modules.')]
    if i in {'1.2.1','1.2.2','2.2.2','2.2.3','2.3.1','2.3.2','2.3.3','4.1.3'}:
        return [finding(None,REVIEW,'Preuve système indispensable; aucun accès à la machine cible.')]
    if i=='2.1.1':
        fs=v.local(v.main,'load_module'); return [finding(v.main,REVIEW,'Vérifier la nécessité des modules et les options de compilation.',fs)]
    if i=='2.2.1':
        fs=v.local(v.main,'user'); return [finding(v.main,FAIL if len(fs)==1 and fs[0].args and fs[0].args[0]=='root' else REVIEW,'Vérifier identité effective, UID, groupes et sudo.',fs)]
    if i=='2.4.1':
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
        return check(v,v.proxy,['proxy_hide_header','proxy_pass_header'],hide)
    if i=='3.1':
        out=[]
        formats={f.args[0]:f for h in v.http for f in v.local(h,'log_format') if f.args}
        format_counts=Counter(f.args[0] for h in v.http for f in v.local(h,'log_format') if f.args)
        for s in r:
            logs=v.effective(s,'access_log'); matched=[]; ok=True
            if not logs: ok=False
            for f in logs or []:
                if len(f.args)<2 or f.args[0] in {'off','/dev/null'} or f.args[1] not in formats or format_counts[f.args[1]]!=1:
                    ok=False;continue
                fmt=formats[f.args[1]];matched.append(fmt)
                variables=set(re.findall(r'\$(?:\{([A-Za-z_][A-Za-z_0-9]*)\}|([A-Za-z_][A-Za-z_0-9]*))',' '.join(fmt.args[1:])))
                names={a or b for a,b in variables}
                if not {'remote_addr','remote_user','status','http_user_agent','time_iso8601','request'}<=names:
                    ok=False
            out.append(finding(s,PASS if ok else REVIEW,'Format actif : vérifier champs, collecte, criticité et confidentialité.',(logs or [])+matched))
        return out or [finding(None,REVIEW,'Aucun contexte de journalisation établi.')]
    if i=='3.2':
        def logs(fs):
            if not fs: return REVIEW,'Log par défaut; vérifier destination effective et collecte.'
            if all(f.args==['off'] for f in fs): return REVIEW,'Journalisation désactivée; vérifier criticité et exception documentée.'
            if all(f.args and f.args[0] not in {'off','/dev/null'} and not any(a.startswith('if=') for a in f.args) for f in fs): return PASS,'Destination configurée; confirmer fonctionnement et criticité.'
            return REVIEW,'Destination conditionnelle, mixte ou non standard.'
        out=check(v,r,['access_log'],logs)
        for row in out:
            if (row['scope_id'] in {s.id for s in v.routes} and row['evidence'] and
                all(v.facts[e['fact_id']].args and v.facts[e['fact_id']].args[0] in {'off','/dev/null'} and
                    v.scopes[v.facts[e['fact_id']].scope_id].kind in {'http','server'} for e in row['evidence'])):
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
        return check(v,v.proxy,['proxy_set_header'],forwarding)
    if i=='4.1.1':
        out=[]
        for s in v.servers:
            ls=v.local(s,'listen'); plain=not ls or any(f.listener and not f.listener.tls for f in ls)
            if not plain: continue
            ret=v.local(s,'return'); a=one(ret)
            good=a and len(a.args)==2 and a.args[0] in {'301','302','307','308'} and a.args[1].startswith('https://') and a.state=='observed'
            out.append(finding(s,PASS if good else REVIEW,'Redirection explicite observée; sinon vérifier routage, catch-all et exceptions.',ls+ret))
        return out or [finding(None,REVIEW,'Aucun listener HTTP clair établi; vérifier la politique HTTPS.')]
    if i=='4.1.2': return check(v,tls,['ssl_certificate','ssl_certificate_key'],lambda a,b:(PASS if present(a) and present(b) else REVIEW,'Vérifier validité, chaîne et correspondance des certificats; distinguer catch-all TLS.'))
    if i in {'4.1.4','4.1.5','4.1.6'}:
        def modern(fs):
            return result(exact(fs,['TLSv1.3']),'TLS 1.3 exclusif explicitement requis par cette édition.')
        out=check(v,tls,['ssl_protocols'],modern) if tls else []
        if i in {'4.1.4','4.1.6'}:
            if hp: out+=check(v,hp,['proxy_ssl_protocols'],modern)
            for s in v.routes:
                fs=[f for f in (v.facts[x] for x in s.fact_ids) if f.target]
                if (len(fs)!=1 or fs[0].target.dynamic or fs[0].state!='observed' or
                    fs[0].target.scheme not in {'http','https','grpc'}):
                    out.append(finding(s,REVIEW,'Protocole ou paramètres TLS upstream non qualifiés.',fs))
            if not out and v.plain_frontend and v.plain_routes:
                return [finding(None,NA,'Aucune liaison TLS entrante ou upstream dans le périmètre statique établi.')]
        if i=='4.1.6':
            for row in out:
                if row['status']==PASS: row['status']=NA;row['message']='TLS 1.3 exclusif : paramètres DH personnalisés non applicables.'
                else: row['status']=REVIEW;row['message']='Évaluer les paramètres DH en présence de TLS ancien.'
        if i=='4.1.5':
            # CIS pp.100–102: ssl_ciphers does not select TLS-1.3 suites. Do not
            # require a proxy_ssl_ciphers allowlist on behalf of this check.
            def cipher_policy(protocols,preference):
                status,msg=modern(protocols)
                if status!=PASS: return status,msg
                value=scalar(preference,'boolean',False) # official 1.28 default: off
                if value is None: return REVIEW,'Préférence des suites indéterminée.'
                return result(value is False,'TLS 1.3 exclusif et préférence serveur désactivée; confirmer bibliothèque et négociation.')
            out=check(v,tls,['ssl_protocols','ssl_prefer_server_ciphers'],cipher_policy)
        return out or [finding(None,REVIEW,'Aucun contexte TLS entrant établi.')]
    if i=='4.1.7':
        def ocsp(a,b,c,d): return result(scalar(a,'boolean') is True and scalar(b,'boolean') is True and present(c) and present(d),'Quatre paramètres OCSP attendus; vérifier réponse CA et DNS.')
        # Catch-all qui rejette la négociation ne sert aucun certificat.
        applicable=[s for s in tls if not exact(v.local(s,'ssl_reject_handshake'),['on'])]
        return check(v,applicable,['ssl_stapling','ssl_stapling_verify','ssl_trusted_certificate','resolver'],ocsp)
    if i=='4.1.8':
        def hsts(fs):
            hs=[f for f in fs if f.header_name=='strict-transport-security']
            if len(hs)!=1: return REVIEW,'HSTS absent ou multiple; vérifier également les en-têtes amont.'
            f=hs[0]; parts=[x.strip().lower() for x in (f.header_value or '').split(';')]
            ages=[re.fullmatch(r'max-age\s*=\s*(\d{1,12})',x) for x in parts]; ages=[int(x[1]) for x in ages if x]
            if '$' in (f.header_value or ''): return REVIEW,'HSTS dynamique.'
            return result(len(ages)==1 and ages[0]>=31536000 and 'includesubdomains' in parts and f.always is True,'HSTS : max-age >= 31536000, includeSubDomains et always.')
        return check(v,[s for s in tr if not exact(v.local(v.server(s),'ssl_reject_handshake'),['on'])],['add_header'],hsts)
    if i in {'4.1.9','4.1.10'}:
        out=[]
        for s in v.proxy:
            f=one(v.local(s,'proxy_pass'))
            if not f or not f.target or f.target.dynamic: out.append(finding(s,REVIEW,'Destination dynamique ou non résolue.')); continue
            if f.target.scheme=='http': out.append(finding(s,FAIL,'Upstream HTTP sans TLS; mTLS et validation de certificat impossibles.',[f]));continue
            if f.target.scheme!='https': out.append(finding(s,REVIEW,'Protocole upstream non qualifié.',[f]));continue
            if i=='4.1.9':
                def client_pair(a,b):
                    if not a or not b: return FAIL,'Certificat et clé client explicites requis.'
                    if not present(a) or not present(b) or any(len(f.args)!=1 for f in a+b):
                        return REVIEW,'Certificat ou clé dynamique, masqué ou non qualifié.'
                    return PASS,'Paire client statique référencée; confirmer authentification côté backend.'
                out+=check(v,[s],['proxy_ssl_certificate','proxy_ssl_certificate_key'],client_pair)
            else:
                def verification(a,b,c):
                    if not a or scalar(a,'boolean') is False or not b or not c:
                        return FAIL,'Vérification activée, CA et nom explicites requis par le CIS.'
                    if scalar(a,'boolean') is not True or not present(b) or not present(c) or any(len(f.args)!=1 for f in b+c):
                        return REVIEW,'CA ou nom dynamique, masqué ou non qualifié; identité non établie.'
                    return PASS,'Vérification activée, CA et nom statiques explicites; confirmer identité et chaîne.'
                out+=check(v,[s],['proxy_ssl_verify','proxy_ssl_trusted_certificate','proxy_ssl_name'],verification)
        return out or [finding(None,REVIEW,'Aucune route proxy HTTP qualifiée.')]
    if i=='4.1.11': return check(v,tls,['ssl_session_tickets'],lambda fs:result(scalar(fs,'boolean',True) is True,'Le CIS demande de ne pas désactiver les tickets TLS; vérifier reprise effective.'))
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
            out.append(finding(s,REVIEW,'Restriction limit_except observée; confirmer méthodes et tests.' if blocks else 'Restriction non démontrée; vérifier méthodes approuvées et tests HTTP.',fs))
        return out or [finding(None,REVIEW,'Politique des méthodes nécessaire.')]
    if i=='5.2.1':
        def delays(a,b,c):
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
            if scalar(dry,'boolean',False) is True: return FAIL,'Mode dry-run : limitation non appliquée.'
            if not fs: return REVIEW,'Limite absente; vérifier si cet endpoint doit être limité.'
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

def audit_normalized(value, *, level=2):
    """Accept a validated model, dict, or JSON string/bytes. No I/O except catalog."""
    if type(level) is not int or level not in (1,2): raise ValueError('level must be 1 or 2')
    c=value if isinstance(value,ProxyContractV1) else (ProxyContractV1.model_validate_json(value) if isinstance(value,(str,bytes)) else ProxyContractV1.model_validate(value))
    v=View(c); rows=[]
    supported_scope=bool(v.routes) and all(f.scope_id in {s.id for s in v.routes} for f in c.facts if f.directive in {'proxy_pass','grpc_pass','fastcgi_pass','uwsgi_pass','scgi_pass'})
    for rule in CATALOG:
        if rule['level']>level: continue
        i=rule['id']; findings=inspect(v,i) or [finding(None,REVIEW,'Aucun contexte pertinent établi.')]
        if i in HTTP_PROXY_ONLY:
            if not v.proxy and v.other_routes: findings=[]
            findings += [finding(s,REVIEW,'Sémantique du module upstream non qualifiée pour ce contrôle; les directives proxy_* ne prouvent pas le comportement grpc/fastcgi/uwsgi/scgi.',
                                 [v.facts[x] for x in s.fact_ids if v.facts[x].target]) for s in v.other_routes]
        # Unqualified input cannot prove absence, inheritance or compliance.
        for f in findings:
            if (not v.complete or not v.version_ok or not supported_scope or
                v.control_uncertain(f['scope_id'],i)) and f['status']!=REVIEW:
                f['message']+=' Verdict suspendu : dépendances ou intégrité des données non qualifiées.';f['status']=REVIEW
        states={f['status'] for f in findings}
        static=FAIL if FAIL in states else REVIEW if REVIEW in states else PASS if PASS in states else NA
        status=static if static!=PASS or i in STATIC else REVIEW
        rows.append({**rule,'status':status,'static_status':static,'assessment_scope':'offline_configuration_only','findings':findings,'review_reason':rule['additional_evidence'] if status==REVIEW else None})
    counts=Counter(x['status'] for x in rows); sc=Counter(x['static_status'] for x in rows)
    return {'schema_version':'1.0','benchmark':{'name':'CIS NGINX Benchmark','version':'3.1.0','edition':'DEU/GER','profile':'Proxy','level':level},'input':{'target_version':c.target_version,'version_verified':False,'backend':c.backend,'completeness':c.declared_completeness,'configuration_qualified_for_static_checks':v.complete and v.version_ok and supported_scope and not v.uncertainty.global_gap and not v.uncertainty.gaps,'qualification_mode':'per_control_dependencies','semantic_validation':c.semantic_validation,'diagnostic_count':len(c.diagnostics),'unknown_count':len(c.unknown)},'disclaimer':'Offline static screening only. PASS is not live CIS certification. All CIS recommendations are Manual. No overall compliance score.','summary':{'total':len(rows),**{k:counts[k] for k in (PASS,FAIL,REVIEW,NA)}},'static_summary':{k:sc[k] for k in (PASS,FAIL,REVIEW,NA)},'controls':rows}
