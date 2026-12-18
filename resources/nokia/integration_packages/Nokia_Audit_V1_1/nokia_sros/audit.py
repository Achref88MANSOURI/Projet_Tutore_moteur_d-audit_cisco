"""Configuration-only checks derived from Nokia STIG V1R1. No operational claims."""
import json, ipaddress, re
from pathlib import Path
from collections import Counter
from .core import ROOT, normalize_file, normalize_bytes, pointer

MISSING=object()
P=(ROOT,)
RULES={
760:('management','SSH session limits','SSH inbound/outbound <= 3','system-login-control'),
763:('management','Login lockout','attempt count = 3; lockout = 15 minutes','system-security-user-parameters'),
770:('management','Local password length','minimum length >= 15','system-security-user-parameters'),
771:('management','Local password complexity','each of four required classes >= 1','system-security-user-parameters'),
772:('management','Password change distance','minimum change >= 8','system-security-user-parameters'),
773:('management','Password hashing policy','sha2-pbkdf2 or sha3-pbkdf2','system-security-user-parameters'),
775:('management','Idle timeout','1–5 minutes; no exception assumed','system-login-control'),
768:('management','Insecure administrative servers','Telnet IPv4/IPv6 and FTP servers disabled (server subset)','system-security'),
780:('management','SNMP authentication algorithm','observed local SNMP user HMAC-SHA2 algorithm (algorithm selection only)','system-security-user-parameters'),
794:('management','NTP configuration','NTP enabled with at least one configured IP server','system-time'),
779:('management','Syslog timestamp precision','millisecond format on observed Syslog targets','log'),
788:('management','Remote log configuration','two distinct IP destinations each bound to enabled main/security/change log policies','log'),
834:('control','MSDP source-active limit','explicit positive effective limit on observed MSDP peers','router-msdp'),
849:('control','Router advertisement hop limit','observed configured RA hop limit >= 32','router'),
825:('data','VPLS FDB limit','observed finite FDB limit in valid range; suitability not evaluated','svc-vpls'),
827:('control','BGP first AS','effective enforce-first-as on observed eBGP neighbors','router-bgp; svc-vprn'),
830:('control','iBGP source address','explicit local address matches system IPv4 loopback','router-bgp; router'),
890:('control','BGP TTL security','effective TTL security value 1–255 on observed eBGP neighbors; threshold suitability not established','router-bgp; svc-vprn'),
902:('data','Directed broadcast','false on observed applicable L3 interfaces','router; svc-vprn'),
899:('data','IPv6 site-local address','no FEC0::/10 on observed interface IPv6 addresses','router'),
}
def member(d,k):
    if not isinstance(d,dict):return MISSING
    keys=[x for x in d if x in (k,'nokia-conf:'+k)]
    return d[keys[0]] if len(keys)==1 else MISSING

def locate(d,p,parts):
    for k in parts:
        keys=[x for x in d if x in (k,'nokia-conf:'+k)] if isinstance(d,dict) else []
        if len(keys)!=1:return MISSING,p
        d=d[keys[0]];p=p+(keys[0],)
    return d,p

def items(d,p,parts):
    v,q=locate(d,p,parts)
    if not isinstance(v,list):return []
    return [(x,q+(i,)) for i,x in enumerate(v) if isinstance(x,dict)]

def validint(v,lo,hi):return type(v) is int and lo<=v<=hi

def int64(v):
    return int(v) if isinstance(v,str) and re.fullmatch(r'[0-9]{1,4}',v) else v

def testval(d,p,parts,valid,predicate,expected):
    v,q=locate(d,p,parts)
    ok=valid(v)
    return {'status':('PASS' if predicate(v) else 'FAIL') if ok else 'NEEDS_REVIEW','evidence':[pointer(q)] if v is not MISSING else [],'expected':expected,'observed':v if ok else None}

def intcheck(d,p,path,lo,hi,fn,exp):return testval(d,p,path,lambda x:validint(x,lo,hi),fn,exp)
def boolcheck(d,p,path,exp):return testval(d,p,path,lambda x:type(x) is bool,lambda x:x is exp,exp)
def unknown(reason):return {'status':'NEEDS_REVIEW','evidence':[],'reason':reason}
def audit_normalized(n):
    root=n['native'][ROOT]; findings={k:[] for k in RULES}
    def add(k,v):findings[k].append(v)
    s=('system','security'); u=s+('user-params',); pw=u+('local-user','password'); cr=pw+('complexity-rules',); lc=('system','login-control')
    for key,hi in [('inbound-max-sessions',50),('outbound-max-sessions',15)]:add(760,intcheck(root,P,lc+('ssh',key),0,hi,lambda x:x<=3,'<=3'))
    add(763,intcheck(root,P,u+('attempts','count'),1,64,lambda x:x==3,3));add(763,intcheck(root,P,u+('attempts','lockout'),0,1440,lambda x:x==15,15))
    add(770,intcheck(root,P,cr+('minimum-length',),6,50,lambda x:x>=15,'>=15'))
    for k in ('lowercase','uppercase','numeric','special-character'):add(771,intcheck(root,P,cr+('required',k),1,10,lambda x:x>=1,'>=1'))
    add(772,intcheck(root,P,pw+('minimum-change',),1,20,lambda x:x>=8,'>=8'))
    add(773,testval(root,P,pw+('hashing',),lambda x:isinstance(x,str) and x in ('bcrypt','sha2-pbkdf2','sha3-pbkdf2'),lambda x:x in ('sha2-pbkdf2','sha3-pbkdf2'),'sha2-pbkdf2 or sha3-pbkdf2'))
    add(775,testval(root,P,lc+('idle-timeout',),lambda x:x=='none' or validint(int64(x),1,1440),lambda x:validint(int64(x),1,5),'1–5 minutes'))
    for k in ('telnet-server','telnet6-server','ftp-server'):add(768,boolcheck(root,P,s+(k,),False))
    for d,p in items(root,P,u+('local-user','user')):
        if member(d,'snmp') is not MISSING:
            add(780,testval(d,p,('snmp','authentication','authentication-protocol'),lambda x:isinstance(x,str) and x in ('hmac-md5-96','hmac-sha1-96','hmac-sha2-224','hmac-sha2-256','hmac-sha2-384','hmac-sha2-512','md5','sha1'),lambda x:x.startswith('hmac-sha2-'),'HMAC-SHA2'))
    ntp,np=locate(root,P,('system','time','ntp'))
    if isinstance(ntp,dict):
        add(794,testval(ntp,np,('admin-state',),lambda x:x in ('enable','disable'),lambda x:x=='enable','enable'))
        servers=items(ntp,np,('server',))
        def valid_address(x):
            try:return isinstance(x,str) and bool(ipaddress.ip_address(x))
            except ValueError:return False
        observed=[pointer(locate(d,p,('ip-address',))[1]) for d,p in servers if valid_address(member(d,'ip-address'))]
        add(794,{'status':'PASS' if observed else 'NEEDS_REVIEW','evidence':observed,'expected':'at least one IP server'})
    for d,p in items(root,P,('log','syslog')):
        add(779,testval(d,p,('timestamp-format',),lambda x:x=='millisecond',lambda x:True,'millisecond'))
    # Only count distinct configured IP addresses with enabled, explicitly bound log policies.
    targets={}; ambiguous=set(); ev=[]
    for d,p in items(root,P,('log','syslog')):
        name=member(d,'syslog-name'); a=member(d,'address')
        if not isinstance(name,str):continue
        if name in targets:ambiguous.add(name)
        try:targets[name]=(str(ipaddress.ip_address(a)),p) if isinstance(a,str) else None
        except ValueError:targets[name]=None
    addresses=set()
    for d,p in items(root,P,('log','log-id')):
        ref,q=locate(d,p,('destination','syslog'))
        if isinstance(ref,str) and ref not in ambiguous and targets.get(ref) and member(d,'admin-state')=='enable' and all(member(member(d,'source'),k) is True for k in ('main','security','change')):
            a,t=targets[ref];addresses.add(a);ev.extend([pointer(q),pointer(t),pointer(locate(d,p,('admin-state',))[1])])
    add(788,{'status':'PASS' if len(addresses)>=2 else 'NEEDS_REVIEW','observed':len(addresses),'expected':'>=2 distinct bound enabled destinations','evidence':ev})
    for d,p in items(root,P,('service','vpls')):
        add(825,intcheck(d,p,('fdb','table','size'),1,511999,lambda x:True,'1–511999'))
    scopes=items(root,P,('router',))+items(root,P,('service','vprn'))
    for d,p in scopes:
        is_base=member(d,'router-name')=='Base'; is_vprn=any(x in ('service','nokia-conf:service') for x in p)
        interfaces=items(d,p,('interface',))
        if is_vprn:interfaces+=items(d,p,('network-interface',))
        loopbacks=set()
        for it,q in interfaces:
            if member(it,'interface-name')=='system' or member(it,'loopback')==[None]:
                a,_=locate(it,q,('ipv4','primary','address'))
                if isinstance(a,str):loopbacks.add(a)
            if (is_base and member(it,'flavor')!='pdn') or is_vprn:add(902,boolcheck(it,q,('ipv4','allow-directed-broadcasts'),False))
            for addr,z in items(it,q,('ipv6','address')):
                def ipv6(x):
                    try:return isinstance(x,str) and ipaddress.ip_address(x).version==6
                    except ValueError:return False
                add(899,testval(addr,z,('ipv6-address',),ipv6,lambda x:ipaddress.ip_address(x) not in ipaddress.ip_network('fec0::/10'),'outside fec0::/10'))
        if is_base:
            for ra,rp in items(d,p,('ipv6','router-advertisement','interface')):
                add(849,intcheck(ra,rp,('current-hop-limit',),0,255,lambda x:x>=32,'>=32'))
            ms,mp=locate(d,p,('msdp',))
            if isinstance(ms,dict):
                mspeers=[(peer,pp,[(ms,mp)]) for peer,pp in items(ms,mp,('peer',))]
                for g,gp in items(ms,mp,('group',)):
                    mspeers += [(peer,pp,[(g,gp),(ms,mp)]) for peer,pp in items(g,gp,('peer',))]
                for peer,pp,parents in mspeers:
                    for obj,path in [(peer,pp)]+parents:
                        v,q=locate(obj,path,('active-source-limit',))
                        if v is not MISSING:
                            add(834,intcheck(obj,path,('active-source-limit',),0,1000000,lambda x:x>0,'positive limit'));break
                    else:add(834,unknown('MSDP limit not observed'))
        b,bp=locate(d,p,('bgp',))
        if not isinstance(b,dict):continue
        groups=items(b,bp,('group',))
        if any(member(g,'dynamic-neighbor') is not MISSING for g,_ in groups) or member(d,'confederation') is not MISSING:
            for k in (827,830,890):add(k,unknown('Dynamic BGP or confederation not resolved'))
        for peer,pp in items(b,bp,('neighbor',)):
            group=member(peer,'group'); candidates=[(g,gp) for g,gp in groups if member(g,'group-name')==group]
            if not isinstance(group,str) or len(candidates)!=1:
                for k in (827,830,890):add(k,unknown('BGP group ambiguous or absent'))
                continue
            chain=[(peer,pp)]+candidates+[(b,bp)]
            def effective(k):
                for obj,path in chain:
                    val,q=locate(obj,path,(k,))
                    if val is not MISSING:return val,q
                return MISSING,pp
            remote,_=effective('peer-as'); local,_=effective('local-as')
            if local is MISSING:local=member(d,'autonomous-system')
            elif isinstance(local,dict):local=member(local,'as-number')
            else:local=MISSING
            if not validint(remote,1,4294967295) or not validint(local,1,4294967295):
                for k in (827,830,890):add(k,unknown('AS relationship unknown'))
                continue
            if remote!=local:
                for k,key,valid,pred,exp in [(827,'enforce-first-as',lambda x:type(x) is bool,lambda x:x is True,True),(890,'ttl-security',lambda x:validint(x,1,255),lambda x:True,'1–255')]:
                    v,q=effective(key);good=valid(v);add(k,{'status':('PASS' if pred(v) else 'FAIL') if good else 'NEEDS_REVIEW','observed':v if good else None,'expected':exp,'evidence':[pointer(q)] if good else []})
            else:
                v,q=effective('local-address'); good=isinstance(v,str) and bool(loopbacks)
                add(830,{'status':('PASS' if v in loopbacks else 'FAIL') if good else 'NEEDS_REVIEW','observed':v if good else None,'expected':'system loopback address','evidence':[pointer(q)] if good else []})
    from .audit_extension import extend
    extend(root, findings, n)
    unsafe=any(x['code'] in ('GROUP_INHERITANCE_UNRESOLVED','AMBIGUOUS_NAMESPACE_ALIAS','AMBIGUOUS_MEMBER','DUPLICATE_LIST_IDENTITY','EXPECTED_LIST_SHAPE','EXPECTED_LIST_ENTRY_OBJECT') for x in n['diagnostics'])
    result=[]
    for k,(plane,title,criterion,module) in RULES.items():
        checks=findings[k] or [unknown('No qualified observed target')]
        states={x['status'] for x in checks}
        status='NEEDS_REVIEW' if unsafe else 'FAIL' if 'FAIL' in states else 'NEEDS_REVIEW' if 'NEEDS_REVIEW' in states else 'PASS'
        if unsafe:
            checks=[dict(x,status='NEEDS_REVIEW',candidate_status=x['status'],reason='Unresolved inheritance, identity or structural ambiguity') for x in checks]
        result.append({'id':f'CFG-{k}','stig_id':f'V-283{k}','plane':plane,'title':title,'criterion':criterion,'yang_module':module,'status':status,'stig_status':'NOT_EVALUATED','scope':'observed_configuration_subset','checks':checks,'review_reason':'Unresolved inheritance, identity or structural ambiguity' if unsafe else None})
    catalog=load_catalog()
    for row in result:
        original=catalog[row['stig_id']]
        row.update(severity=original['ruleSeverity'],stig_title=original['ruleTitle'],remediation_reference=original['ruleFixText'])
    return {'audit_version':'1.1.0','profile':'Nokia SR OS 25.7 configuration-only','source':n['source'],'results':result,'summary':dict(Counter(r['status'] for r in result)),'disclaimer':'PASS means observed configuration predicate only, not full STIG compliance or proof of export completeness.'}

from .audit_extension import EXTRA_RULES
RULES.update(EXTRA_RULES)

def load_catalog():
    result={}
    for path in sorted(Path(__file__).with_name('catalog').glob('*.json')):
        for row in json.loads(path.read_text(encoding='utf-8'))['groups']:
            result[row['groupId']]=row
    return result

def audit_file(path):return audit_normalized(normalize_file(path))

def main():
    import argparse,sys
    from .core import ConfigError
    p=argparse.ArgumentParser(description='Offline Nokia configuration audit; only observed configuration predicates')
    p.add_argument('configuration');p.add_argument('-o','--output');p.add_argument('--normalized-output');a=p.parse_args()
    try:
        paths=[Path(x).resolve() for x in (a.configuration,a.output,a.normalized_output) if x]
        if len(set(paths))!=len(paths):raise ConfigError('Input and output paths must differ')
        if any(Path(x).exists() for x in (a.output,a.normalized_output) if x):raise ConfigError('Output already exists')
        n=normalize_file(a.configuration);r=audit_normalized(n)
        for out,data in ((a.normalized_output,n),(a.output,r)):
            if out:
                with Path(out).open('x',encoding='utf-8') as f:json.dump(data,f,ensure_ascii=True,indent=2,allow_nan=False)
            elif data is r:print(json.dumps(data,ensure_ascii=True,indent=2,allow_nan=False))
        return 0
    except (ConfigError,OSError,ValueError,RecursionError) as e:
        print('Audit failed: '+(str(e) if isinstance(e,ConfigError) else type(e).__name__),file=sys.stderr);return 2
if __name__=='__main__':raise SystemExit(main())
