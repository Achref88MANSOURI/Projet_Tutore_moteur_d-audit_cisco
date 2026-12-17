"""Offline Nokia SR OS native JSON inventory and conservative semantic projection."""
from __future__ import annotations
import json, re, hashlib, ipaddress
import math
from pathlib import Path
from collections import Counter
from typing import Any

ROOT='nokia-conf:configure'
MAX_BYTES=32*1024*1024
MAX_DEPTH=100
MAX_NODES=500_000
class ConfigError(ValueError): pass

def local(k): return k.split(':',1)[-1] if isinstance(k,str) else k
def schema_name(k): return k.removeprefix('nokia-conf:') if isinstance(k,str) else k
def schema_path(p): return '/'.join(schema_name(x) for x in p[1:] if isinstance(x,str))
def pointer(p): return ''.join('/'+str(x).replace('~','~0').replace('/','~1') for x in p)
def pairs(items):
    out={}
    for k,v in items:
        if k in out: raise ConfigError('Duplicate JSON member')
        out[k]=v
    return out

def bad_constant(_): raise ConfigError('Non-finite JSON number')
def load(raw:bytes, *, reject_aliases=False):
    if len(raw)>MAX_BYTES: raise ConfigError('Input exceeds size limit')
    try: t=raw.decode('utf-8-sig')
    except UnicodeError: raise ConfigError('Expected UTF-8 JSON') from None
    try: obj=json.loads(t,object_pairs_hook=pairs,parse_constant=bad_constant)
    except (json.JSONDecodeError,RecursionError,ValueError) as e:
        if isinstance(e,ConfigError): raise
        raise ConfigError('Invalid or truncated JSON') from None
    if not isinstance(obj,dict) or ROOT not in obj or not isinstance(obj[ROOT],dict):
        raise ConfigError('Expected native Nokia configuration root nokia-conf:configure')
    if set(obj)!={ROOT}: raise ConfigError('Expected only configure region; state and other regions are not supported')
    validate_structure(obj[ROOT], reject_aliases=reject_aliases)
    return obj


def validate_structure(root, *, reject_aliases=False):
    nodes = 0

    def visit(value, depth):
        nonlocal nodes
        nodes += 1
        if nodes > MAX_NODES or depth > MAX_DEPTH:
            raise ConfigError('Configuration exceeds structural limits')
        if isinstance(value, float) and not math.isfinite(value):
            raise ConfigError('Non-finite numeric value')
        if isinstance(value, str):
            try:
                value.encode('utf-8')
            except UnicodeError:
                raise ConfigError('Invalid Unicode in configuration') from None
        elif isinstance(value, dict):
            names = {schema_name(key) for key in value}
            if reject_aliases and len(names) != len(value):
                raise ConfigError('Ambiguous namespace aliases')
            for key, child in value.items():
                try:
                    key.encode('utf-8')
                except UnicodeError:
                    raise ConfigError('Invalid Unicode in configuration') from None
                visit(child, depth + 1)
        elif isinstance(value, list):
            for child in value:
                visit(child, depth + 1)

    visit(root, 0)

# Secret values are deliberately omitted; policy settings and references remain usable.
# This is conservative but cannot identify arbitrary secrets embedded in free text.
SAFE_POLICY={'permit-empty-passwords','minimum-password-length','password-length','password-aging','password-history','password-policy','password-complexity','password-expiration','password-change','password-retries','password-hashing','password-hash-algorithm','authentication-key-id','key-id','keychain','key-chain','public-key','public-key-algorithms','key-exchange','key-re-exchange','preserve-key','key-size','key-type','key-name','key-index','keychain-name','authentication-keychain','privacy-protocol','authentication-protocol','authentication-algorithm','privacy-algorithm','password-algorithm','password-format'}
SECRET=re.compile(r'(^|[-_])(password|passwd|secret|community-string|private-key|pre-shared-key|preshared-key|authentication-key|auth-key|privacy-key|encryption-key|key-value|passphrase|token|credential|psk)([-_]|$)',re.I)


def opaque_credential(name, context):
    if name in ('community-string', 'privacy-key', 'hello-authentication-key'):
        return True
    if name == 'md5':
        return 'message-digest-key' in context
    return name == 'authentication-key' and bool(
        context.intersection(('bgp', 'ospf', 'ospf3', 'isis', 'ldp', 'msdp', 'rsvp', 'rip', 'snmp', 'keychain')))


def sensitive(k,v,path):
    n=local(k).lower()
    context={local(x) for x in path if isinstance(x,str)}
    if isinstance(v,str) and re.search(r'-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----',v):return True
    if n in SAFE_POLICY:return False
    if opaque_credential(n, context):
        return True
    # Preserve object/list structure (e.g. NTP authentication-key is a list).
    if isinstance(v,dict) or isinstance(v,list) and any(isinstance(z,(dict,list)) for z in v):return False
    # Additional encrypted-leaf names identified in Nokia modules; restrict by context.
    if n in {'ascii','hex'} and 'ppk' in context:return True
    if n=='cak' and 'static-cak' in context:return True
    if n=='local-name' and 'l2tp' in context:return True
    if n in {'value','data','text','ascii','hex'} and context & {'private-key','pre-shared-key','credential','secret','authentication-key','privacy-key','ppk'}:return True
    if n in {'key','community','hash','authentication','privacy'} and isinstance(v,(str,int)) and type(v) is not bool:
        return n in {'key','hash'} or any(local(x) in {'snmp','security','radius','tacplus','tacacs','ntp','bgp','ospf','isis','ipsec'} for x in path if isinstance(x,str))
    return bool(SECRET.search(n))

def domains(path):
    names=[local(x) for x in path if isinstance(x,str)]; n=set(names)
    d=set(); top=names[0] if names else ''
    if top in {'system','aaa','log','python','redundancy','saa','bof','groups'}: d.add('management')
    if n & {'bgp','ospf','ospf3','isis','rip','ripng','ldp','rsvp','bfd','pim','igmp','mld','msdp','routing-options','policy-options','static-routes','static-route','mpls','segment-routing','cpm-filter','cpm','origin-validation'}: d.add('control')
    if top in {'port','lag','filter','qos','service','router','ipsec','macsec','nat','card','chassis','sfm','esa','subscriber-mgmt','application-assurance','mirror','pw-port','eth-cfm','eth-ring','pxc','conn-prof','satellite'}: d.add('data')
    if n & {'security','ssh','snmp','tls','pki','aaa','radius','tacplus','tacacs-plus','management-access-filter','cpm','cpm-filter','ipsec','macsec','filter','keychain'}: d.add('security')
    if top in {'card','chassis','sfm','esa','redundancy','groups'}: d.add('system')
    if top=='service': d.add('services')
    if n & {'nat','ipsec','macsec','qos','filter','port','sap','sdp','interface'}: d.add('data')
    return sorted(d or {'other'})

def normalize_bytes(raw:bytes):
    original=load(raw); diagnostics=[]; facts=[]; groups=[]; nodes=0; redacted=0
    def walk(v,p,secret=False):
        nonlocal nodes,redacted
        nodes+=1
        if secret:
            redacted+=1
            nonempty = None if v is None else bool(v)
            if not isinstance(v, str) and opaque_credential(
                    local(p[-1]), {local(part) for part in p[:-1] if isinstance(part, str)}):
                nonempty = None
            facts.append({'path':pointer(p),'schema_path':schema_path(p),'type':'redacted','value':None,'presence':'present','origin':'unknown','domains':domains(p[1:]),'nonempty_in_export':nonempty})
            return {'$redacted':True,'nonempty_in_export':nonempty}
        if isinstance(v,dict):
            canon=[schema_name(k) for k in v]
            if len(canon)!=len(set(canon)): diagnostics.append({'code':'AMBIGUOUS_NAMESPACE_ALIAS','paths':[pointer(p)]})
            if any(local(k) in {'apply-groups','apply-groups-exclude'} and w != [] for k,w in v.items()): groups.append(pointer(p))
            if not v: facts.append({'path':pointer(p),'schema_path':schema_path(p),'type':'object','value':{},'presence':'present','origin':'unknown','domains':domains(p[1:])})
            return {k:walk(w,p+(k,),sensitive(k,w,p)) for k,w in v.items()}
        if isinstance(v,list):
            # RFC7951 empty is [null]; no schema => preserve, do not interpret as empty leaf.
            if schema_path(p) in ('system/security/snmp/community', 'system/security/snmp/usm-community',
                                  'service/vprn/snmp/community'):
                seen = {}
                for i, entry in enumerate(v):
                    if not isinstance(entry, dict):
                        continue
                    secret_key = get(entry, 'community-string')
                    if not isinstance(secret_key, str) or not 1 <= len(secret_key) <= 114:
                        diagnostics.append({'code':'INVALID_LIST_IDENTITY','paths':[pointer(p+(i,))]})
                    elif secret_key in seen:
                        diagnostics.append({'code':'DUPLICATE_LIST_IDENTITY',
                                            'paths':[pointer(p+(seen[secret_key],)), pointer(p+(i,))]})
                    else:
                        seen[secret_key] = i
            if not v: facts.append({'path':pointer(p),'schema_path':schema_path(p),'type':'array','value':[],'presence':'present','origin':'unknown','domains':domains(p[1:])})
            return [walk(w,p+(i,)) for i,w in enumerate(v)]
        typ={str:'string',int:'integer',bool:'boolean',float:'number',type(None):'null'}[type(v)]
        facts.append({'path':pointer(p),'schema_path':schema_path(p),'type':typ,'value':v,'presence':'present','origin':'unknown','domains':domains(p[1:])})
        return v
    native=walk(original[ROOT],(ROOT,))
    for f in facts:
        f['scope']='group_template' if f['schema_path'].split('/')[0]=='groups' else 'configuration_export'
        f['effective_status']='unqualified'
    if groups: diagnostics.append({'code':'GROUP_INHERITANCE_UNRESOLVED','paths':groups})
    diagnostics.append({'code':'EXPORT_ORIGIN_COMPLETENESS_RELEASE_UNVERIFIED','paths':['/'+ROOT]})
    diagnostics.append({'code':'MISSING_VALUES_NOT_INFERRED','paths':['/'+ROOT]})
    projection=Projector(native,diagnostics,groups).run()
    from .inventory import build_inventory, DEFAULT_REFERENCES
    inventory=build_inventory(native,diagnostics)
    from .semantic import build_semantic, annotate_facts
    annotate_facts(facts,diagnostics)
    projection['additional']=build_semantic(native,inventory,diagnostics)
    projection=fix_sources(projection,{ROOT:native})
    counts=Counter(d for f in facts for d in f['domains'])
    return {'schema_version':'1.0.0','source':{'format':'nokia-sros-native-json','target_release':'25.7','observed_release':None,'datastore':'unknown','completeness':'unknown','sha256':hashlib.sha256(raw).hexdigest()},'native':{ROOT:native},'facts':facts,'domain_counts':dict(sorted(counts.items())),'common':projection,'inventory':inventory,'documented_defaults':DEFAULT_REFERENCES,'diagnostics':diagnostics,'statistics':{'nodes_visited':nodes,'fact_records':len(facts),'redacted_subtrees':redacted,'typed_fact_records':sum(f['semantic_validation']=='mapped' for f in facts),'unqualified_fact_records':sum(f['semantic_validation']=='not_qualified' for f in facts),'invalid_or_unsupported_fact_records':sum(f['semantic_validation']=='invalid_or_unsupported' for f in facts),'identified_entities':sum(e['identity_status']=='observed' for e in inventory['entities'])},'limitations':{'yang_full_validation':False,'inheritance_resolved':False,'operational_state_verified':False,'router_contract_v1_validated':False,'secret_redaction_guaranteed':False}}

def get(d,k):
    if not isinstance(d,dict): return None
    keys=[x for x in d if x==k or x=='nokia-conf:'+k]
    return d[keys[0]] if len(keys)==1 else None

def obj(x): return x if isinstance(x,dict) else {}
def rows(x): return [(i,v) for i,v in enumerate(x) if isinstance(v,dict)] if isinstance(x,list) else []
def text(x): return x if type(x) is str and x else None
def integer(x,lo=0,hi=4294967295): return x if type(x) is int and lo<=x<=hi else None
def boolean(x): return x if type(x) is bool else None
def enabled(x): return {'enable':True,'disable':False}.get(x) if isinstance(x,str) else None
def address(x,version=None):
    if not isinstance(x,str): return None
    try:
        a=ipaddress.ip_address(x)
        return str(a) if version is None or a.version==version else None
    except ValueError:return None

def field(value,p): return {'value':value,'source':pointer(p),'qualification':'observed_in_export' if value is not None else 'unknown','effective_status':'unqualified'}
class Projector:
    def __init__(self,native,diagnostics,groups):self.n=native;self.d=diagnostics;self.groups=groups
    def f(self,d,k,p,convert=lambda x:x):
        ks=[x for x in d if x==k or x=='nokia-conf:'+k] if isinstance(d,dict) else []
        if len(ks)>1:
            self.d.append({'code':'AMBIGUOUS_MEMBER','paths':[pointer(p+(x,)) for x in ks]});return field(None,p+(k,))
        v=get(d,k); out=convert(v)
        if v is not None and out is None:self.d.append({'code':'UNPROJECTED_VALUE','paths':[pointer(p+(ks[0] if ks else k,))]})
        return field(out,p+(ks[0] if ks else k,))
    def run(self):
        p=(ROOT,); s=obj(get(self.n,'system')); sec=obj(get(s,'security')); ssh=obj(get(sec,'ssh')); ntp=obj(get(obj(get(s,'time')),'ntp'))
        # Projections use the canonical unprefixed descendants of native Nokia JSON.
        # Prefixed nested objects remain available via exact native pointers; avoid false paths.
        m={'identity':{'hostname':self.f(s,'name',p+('system',),text)},'ssh':{'enabled':self.f(ssh,'server-admin-state',p+('system','security','ssh'),enabled),'protocol_version':self.f(ssh,'version',p+('system','security','ssh'),lambda x:x if type(x) is int and x in (1,2) else int(x) if x in ('1','2') else None),'permit_empty_passwords':self.f(ssh,'permit-empty-passwords',p+('system','security','ssh'),boolean),'listening_port':self.f(ssh,'listening-port',p+('system','security','ssh'),lambda x:integer(x,1,65535))},'telnet_enabled':self.f(sec,'telnet-server',p+('system','security'),boolean),'ftp_enabled':self.f(sec,'ftp-server',p+('system','security'),boolean),'ntp':{'enabled':self.f(ntp,'admin-state',p+('system','time','ntp'),enabled),'servers':[]},'native_sections':{k:pointer(p+(k,)) for k in ('system','aaa','log') if k in self.n}}
        for i,v in rows(get(ntp,'server')):
            q=p+('system','time','ntp','server',i);m['ntp']['servers'].append({'address':self.f(v,'ip-address',q,text),'network_instance':self.f(v,'router-instance',q,text)})
        routers=[]; interfaces=[]; ports=[]; services=[]; filters=[]; lags=[]
        for i,r in rows(get(self.n,'router')):
            q=p+('router',i); rn=self.f(r,'router-name',q,text); rd={'name':rn,'autonomous_system':self.f(r,'autonomous-system',q,lambda x:integer(x,1)),'router_id':self.f(r,'router-id',q,lambda x:address(x,4)),'protocols':{},'source':pointer(q)}
            for j,it in rows(get(r,'interface')):
                z=q+('interface',j); ipv4=obj(get(obj(get(it,'ipv4')),'primary')); a=self.f(ipv4,'address',z+('ipv4','primary'),lambda x:address(x,4)); pl=self.f(ipv4,'prefix-length',z+('ipv4','primary'),lambda x:integer(x,0,32))
                interfaces.append({'name':self.f(it,'interface-name',z,text),'routing_instance':rn,'admin_enabled':self.f(it,'admin-state',z,enabled),'port_reference':self.f(it,'port',z,text),'description':self.f(it,'description',z,text),'ipv4_primary':{'address':a,'prefix_length':pl},'source':pointer(z)})
            for protocol in ('bgp','ospf','ospf3','isis','rip','ripng','ldp','mpls','rsvp','bfd','pim','igmp','mld','static-routes','static-route','nat','segment-routing'):
                if get(r,protocol) is not None:rd['protocols'][protocol]=pointer(q+(protocol,))
            bgp=obj(get(r,'bgp'))
            if bgp:
                z=q+('bgp',); b={'admin_enabled':self.f(bgp,'admin-state',z,enabled),'router_id':self.f(bgp,'router-id',z,lambda x:address(x,4)),'groups':[],'neighbors':[]}
                for j,g in rows(get(bgp,'group')):
                    a=z+('group',j);b['groups'].append({'name':self.f(g,'group-name',a,text),'peer_as':self.f(g,'peer-as',a,lambda x:integer(x,1)),'source':pointer(a)})
                for j,g in rows(get(bgp,'neighbor')):
                    a=z+('neighbor',j);b['neighbors'].append({'address':self.f(g,'ip-address',a,text),'group':self.f(g,'group',a,text),'peer_as':self.f(g,'peer-as',a,lambda x:integer(x,1)),'admin_enabled':self.f(g,'admin-state',a,enabled),'source':pointer(a)})
                rd['bgp']=b
            for prot,identity in [('ospf','ospf-instance'),('ospf3','ospf-instance'),('isis','isis-instance')]:
                if isinstance(get(r,prot),list):
                    rd[prot]=[{'instance':self.f(v,identity,q+(prot,j),lambda x:x if type(x) in (str,int) else None),'admin_enabled':self.f(v,'admin-state',q+(prot,j),enabled),'source':pointer(q+(prot,j))} for j,v in rows(get(r,prot))]
            routers.append(rd)
        for i,v in rows(get(self.n,'port')):
            q=p+('port',i);ports.append({'id':self.f(v,'port-id',q,text),'admin_enabled':self.f(v,'admin-state',q,enabled),'description':self.f(v,'description',q,text),'source':pointer(q)})
        for i,v in rows(get(self.n,'lag')):
            q=p+('lag',i);lags.append({'name':self.f(v,'lag-name',q,text),'admin_enabled':self.f(v,'admin-state',q,enabled),'members':[self.f(x,'port-id',q+('port',j),text) for j,x in rows(get(v,'port'))],'source':pointer(q)})
        svc=obj(get(self.n,'service'))
        for k in ('vprn','vpls','ies','epipe','cpipe','ipipe'):
            for i,v in rows(get(svc,k)):
                q=p+('service',k,i);services.append({'kind':k,'name':self.f(v,'service-name',q,text),'service_id':self.f(v,'service-id',q,lambda x:integer(x,1)),'admin_enabled':self.f(v,'admin-state',q,enabled),'source':pointer(q)})
        for k in ('ip-filter','ipv6-filter','mac-filter'):
            for i,v in rows(get(obj(get(self.n,'filter')),k)):
                q=p+('filter',k,i);filters.append({'kind':k,'name':self.f(v,'filter-name',q,text),'filter_id':self.f(v,'filter-id',q,lambda x:integer(x,1)),'entries':[{'id':self.f(x,'entry-id',q+('entry',j),lambda x:integer(x,1)),'source':pointer(q+('entry',j))} for j,x in rows(get(v,'entry'))],'source':pointer(q)})
        # Unresolved references are candidates only: absence is never a proven dangling reference.
        refs=[]; portnames={x['id']['value'] for x in ports}; lagnames={x['name']['value'] for x in lags}
        for i in interfaces:
            val=i['port_reference']['value']
            if val:
                candidates=[x['source'] for x in ports if x['id']['value']==val]+[x['source'] for x in lags if x['name']['value']==val]
                refs.append({'source':i['port_reference']['source'],'target_kind':'port_or_lag','target':val,'status':'observed_target' if len(candidates)==1 else 'ambiguous' if candidates else 'target_not_observed','candidate_sources':candidates})
        for r in routers:
            b=r.get('bgp',{});names={x['name']['value'] for x in b.get('groups',[])}
            for n in b.get('neighbors',[]):
                val=n['group']['value']
                if val:
                    candidates=[x['source'] for x in b.get('groups',[]) if x['name']['value']==val]
                    refs.append({'source':n['group']['source'],'target_kind':'bgp_group','target':val,'status':'observed_target' if len(candidates)==1 else 'ambiguous' if candidates else 'target_not_observed','candidate_sources':candidates})
        return {'management':m,'control':{'routing_instances':routers},'data':{'interfaces':interfaces,'ports':ports,'lags':lags,'filters':filters,'services':services},'references':refs,'collection_completeness':'unknown','effective_values_qualified':False}

def fix_sources(value,root):
    """Resolve canonical paths to exact namespace-preserving pointers. Missing paths stay null."""
    def fix(path):
        cur=root; actual=[]
        for part in path[1:].split('/'):
            key=part.replace('~1','/').replace('~0','~')
            if isinstance(cur,dict):
                keys=[k for k in cur if k==key or k=='nokia-conf:'+key]
                if len(keys)!=1:return None
                k=keys[0];actual.append(k);cur=cur[k]
            elif isinstance(cur,list) and key.isdigit() and int(key)<len(cur):
                i=int(key);actual.append(i);cur=cur[i]
            else:return None
        return pointer(actual)
    def walk(v):
        if isinstance(v,dict):
            for k,w in list(v.items()):
                if k=='candidate_sources' and isinstance(w,list):
                    v[k]=[fix(a) if isinstance(a,str) and a.startswith('/'+ROOT+'/') else a for a in w]
                elif isinstance(w,str) and w.startswith('/'+ROOT+'/') and (k=='source' or k in ('paths',) or k in ('system','aaa','log') or k in ('bgp','ospf','ospf3','isis','rip','ripng','ldp','mpls','rsvp','bfd','pim','igmp','mld','static-routes','static-route','nat','segment-routing')):v[k]=fix(w)
                else:walk(w)
        elif isinstance(v,list):
            for w in v:walk(w)
    walk(value);return value

def normalize_file(path):
    with Path(path).open('rb') as f: raw=f.read(MAX_BYTES+1)
    return normalize_bytes(raw)

def lookup(result,path):
    """Exact RFC6901 pointer into sanitized native tree; absent means unknown."""
    if not isinstance(path,str) or not path.startswith('/'):raise ValueError('Expected JSON pointer')
    current=result['native']
    for part in path[1:].split('/'):
        if re.search(r'~(?![01])',part):raise ValueError('Invalid JSON pointer escape')
        key=part.replace('~1','/').replace('~0','~')
        if isinstance(current,dict) and key in current:current=current[key]
        elif isinstance(current,list) and re.fullmatch(r'0|[1-9][0-9]*',key) and int(key)<len(current):current=current[int(key)]
        else:return {'status':'unknown','value':None}
    return {'status':'present','value':current}
