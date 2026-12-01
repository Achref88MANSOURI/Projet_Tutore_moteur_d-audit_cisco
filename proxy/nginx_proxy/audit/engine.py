"""Deterministic offline checks on ProxyContractV1, never on raw configuration.

PASS means the *static* requirement was satisfied, not live CIS certification.
Manual evidence cannot be replaced by a successful string match.
"""
from collections import Counter
from pathlib import Path
import json
import re
from ..models import ProxyContractV1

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
            for e in s.effective.values():
                if any(x not in self.facts or self.facts[x].scope_id not in seen for x in e.fact_ids): raise ValueError('Invalid effective reference')
        if any(f.scope_id not in self.scopes or f.id not in self.scopes[f.scope_id].fact_ids for f in c.facts): raise ValueError('Orphan fact')
        self.main=next(s for s in c.scopes if s.parent_id is None)
        self.http=[s for s in c.scopes if s.kind=='http' and s.parent_id==self.main.id]
        self.servers=[s for s in c.scopes if s.kind=='server' and s.parent_id in {h.id for h in self.http}]
        self.locations=[s for s in c.scopes if s.kind=='location' and self.server(s) is not None]
        self.request=self.servers+self.locations
        self.proxy=[s for s in self.locations if self.local(s,'proxy_pass')]
        self.other_targets=any(f.directive in {'fastcgi_pass','grpc_pass','uwsgi_pass','scgi_pass'} for f in c.facts)
        self.complete=(c.declared_completeness=='complete' and c.include_resolution=='resolved_in_supplied_files' and not c.diagnostics and not c.unknown and len(self.http)==1 and bool(self.servers) and not any(f.directive in {'load_module','add_header_inherit','more_set_headers','more_clear_headers'} for f in c.facts))
        self.version_ok=bool(re.fullmatch(r'1\.28\.\d+',c.target_version or ''))
        self.tls=[s for s in self.servers if any(f.listener and f.listener.tls for f in self.local(s,'listen'))]
        self.tls_request=[s for s in self.request if self.server(s) in self.tls]
        self.https_proxy=[s for s in self.proxy if (f:=self.local(s,'proxy_pass')[0]).target and f.target.scheme=='https' and not f.target.dynamic]
        self.dynamic_proxy=any(len(self.local(s,'proxy_pass'))!=1 or not (f:=self.local(s,'proxy_pass')[0]).target or f.target.dynamic or f.state!='observed' for s in self.proxy)
    def server(self,s):
        while s:
            if s.kind=='server': return s if s.parent_id in {h.id for h in self.http} else None
            s=self.scopes.get(s.parent_id)
        return None
    def local(self,s,n): return [self.facts[x] for x in s.fact_ids if self.facts[x].directive==n]
    def effective(self,s,n):
        e=s.effective.get(n)
        if e:
            fs=[self.facts[x] for x in e.fact_ids]
            names={'allow','deny'} if n=='access_rules' else {n}
            if any(f.directive not in names for f in fs): raise ValueError('Invalid effective directive')
            if e.state=='unresolved' or any(f.state!='observed' for f in fs): return None
            # Reconcile effective references with normalized local declarations, not raw CLI.
            p=s; expected=[]
            while p and p.kind in {'http','server','location'}:
                expected=[self.facts[x] for x in p.fact_ids if self.facts[x].directive in names]
                if expected: break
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
        for s in r:
            logs=v.effective(s,'access_log'); matched=[]; ok=True
            if not logs: ok=False
            for f in logs or []:
                if len(f.args)<2 or f.args[0] in {'off','/dev/null'} or f.args[1] not in formats:
                    ok=False;continue
                fmt=formats[f.args[1]];matched.append(fmt)
                variables=set(re.findall(r'\$(?:\{([A-Za-z_][A-Za-z_0-9]*)\}|([A-Za-z_][A-Za-z_0-9]*))',' '.join(fmt.args[1:])))
                names={a or b for a,b in variables}
                if not ({'remote_addr','remote_user','status','http_user_agent'}<=names and names&{'time_iso8601','time_local'} and ('request' in names or {'request_method','request_uri'}<=names)):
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
            if row['scope_id'] in {s.id for s in v.proxy} and row['evidence'] and all(v.facts[e['fact_id']].args and v.facts[e['fact_id']].args[0] in {'off','/dev/null'} for e in row['evidence']):
                row['status']=FAIL;row['message']='Access log désactivé sur une route proxy; examiner les éventuelles exceptions métier.'
        return out
    if i=='3.3':
        def errors(fs):
            if not fs: return REVIEW,'Destination ou niveau non établi.'
            if all(f.args and (f.args[0]=='/dev/null' or (len(f.args)>1 and f.args[1] in {'crit','alert','emerg'})) for f in fs): return FAIL,'Destinations ou niveaux explicitement insuffisants.'
            if all(len(f.args)>=2 and f.args[0]!='/dev/null' and f.args[1]=='info' for f in fs): return PASS,'Niveau info configuré; confirmer politique et écriture.'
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
        if i in {'4.1.4','4.1.6'} and hp: out+=check(v,hp,['proxy_ssl_protocols'],modern)
        if i=='4.1.6':
            for row in out:
                if row['status']==PASS: row['status']=NA;row['message']='TLS 1.3 exclusif : paramètres DH personnalisés non applicables.'
                else: row['status']=REVIEW;row['message']='Évaluer les paramètres DH en présence de TLS ancien.'
        if i=='4.1.5':
            for row in out:
                if row['status']==PASS: row['message']='TLS 1.3 exclusif; confirmer bibliothèque et suites réellement négociées.'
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
            if i=='4.1.9': out+=check(v,[s],['proxy_ssl_certificate','proxy_ssl_certificate_key'],lambda a,b:result(present(a) and present(b),'Certificat et clé client attendus; confirmer authentification côté backend.'))
            else: out+=check(v,[s],['proxy_ssl_verify','proxy_ssl_trusted_certificate','proxy_ssl_name'],lambda a,b,c:result(scalar(a,'boolean') is True and present(b) and bool(c),'Vérification activée, CA et nom explicites; confirmer identité et chaîne.'))
        return out or [finding(None,REVIEW,'Aucune route proxy HTTP qualifiée.')]
    if i=='4.1.11': return check(v,tls,['ssl_session_tickets'],lambda fs:result(scalar(fs,'boolean',True) is True,'Le CIS demande de ne pas désactiver les tickets TLS; vérifier reprise effective.'))
    if i=='5.1.1':
        def acl(fs):
            if not fs: return REVIEW,'Aucune ACL; vérifier nécessité selon politique.'
            first=next((f for f in fs if f.args==['all']),None)
            if first and first.directive=='allow': return REVIEW,'allow all autorise les sources non filtrées auparavant; comparer à la politique.'
            if first and first.directive=='deny': return PASS,'Fermeture générale présente; vérifier CIDR approuvés, ordre et satisfy.'
            return REVIEW,'Pas de fermeture générale démontrée.'
        return check(v,v.proxy,['access_rules'],acl)
    if i=='5.1.2':
        out=[]
        for s in v.proxy:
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
        n='limit_conn' if i=='5.2.4' else 'limit_req'; zones={}
        for h in v.http:
            for f in v.local(h,n+'_zone'):
                for a in f.args:
                    if a.startswith('zone='): zones[a[5:].split(':')[0]]=f
        def limits(fs,dry):
            if scalar(dry,'boolean',False) is True: return FAIL,'Mode dry-run : limitation non appliquée.'
            if not fs: return REVIEW,'Limite absente; vérifier si cet endpoint doit être limité.'
            names=[f.args[0] if n=='limit_conn' else next((a[5:] for a in f.args if a.startswith('zone=')),None) for f in fs if f.args]
            if len(names)!=len(fs) or any(x not in zones for x in names): return REVIEW,'Zone de limitation non résolue.'
            if any(not zones[x].args or zones[x].args[0] not in {'$binary_remote_addr','$remote_addr'} for x in names): return REVIEW,'Clé de limitation à vérifier (IP effective).'
            if n=='limit_conn':
                valid=all(len(f.args)==2 and re.fullmatch(r'[1-9]\d*',f.args[1]) for f in fs)
            else:
                valid=all(any(re.fullmatch(r'rate=[1-9]\d*r/[sm]',a) for a in zones[x].args) for x in names)
            return (PASS if valid else REVIEW),'Zone et application présentes; valider seuil, burst, criticité et clé IP.'
        out=check(v,v.proxy,[n,n+'_dry_run'],limits)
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
    supported_scope=bool(v.proxy) and not v.other_targets and not v.dynamic_proxy and all(f.scope_id in {s.id for s in v.proxy} for f in c.facts if f.directive=='proxy_pass') and all(f.listener and f.listener.port is not None and f.listener.transport in {'tcp','udp'} for f in c.facts if f.directive=='listen')
    for rule in CATALOG:
        if rule['level']>level: continue
        i=rule['id']; findings=inspect(v,i) or [finding(None,REVIEW,'Aucun contexte pertinent établi.')]
        # Unqualified input cannot prove absence, inheritance or compliance.
        if not v.complete or not v.version_ok or not supported_scope:
            for f in findings:
                if f['status']!=REVIEW:
                    f['message']+=' Verdict suspendu : périmètre ou données non qualifiés.';f['status']=REVIEW
        states={f['status'] for f in findings}
        static=FAIL if FAIL in states else REVIEW if REVIEW in states else PASS if PASS in states else NA
        status=static if static!=PASS or i in STATIC else REVIEW
        rows.append({**rule,'status':status,'static_status':static,'assessment_scope':'offline_configuration_only','findings':findings,'review_reason':rule['additional_evidence'] if status==REVIEW else None})
    counts=Counter(x['status'] for x in rows); sc=Counter(x['static_status'] for x in rows)
    return {'schema_version':'1.0','benchmark':{'name':'CIS NGINX Benchmark','version':'3.1.0','edition':'DEU/GER','profile':'Proxy','level':level},'input':{'target_version':c.target_version,'version_verified':False,'backend':c.backend,'completeness':c.declared_completeness,'configuration_qualified_for_static_checks':v.complete and v.version_ok and supported_scope,'semantic_validation':c.semantic_validation,'diagnostic_count':len(c.diagnostics),'unknown_count':len(c.unknown)},'disclaimer':'Offline static screening only. PASS is not live CIS certification. All CIS recommendations are Manual. No overall compliance score.','summary':{'total':len(rows),**{k:counts[k] for k in (PASS,FAIL,REVIEW,NA)}},'static_summary':{k:sc[k] for k in (PASS,FAIL,REVIEW,NA)},'controls':rows}
