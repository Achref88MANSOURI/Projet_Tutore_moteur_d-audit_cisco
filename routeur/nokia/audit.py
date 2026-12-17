"""Configuration-only checks derived from Nokia STIG V1R1. No operational claims."""
import json, ipaddress, re
from pathlib import Path
from collections import Counter
from . import audit_v14, audit_v15
from .core import ROOT, normalize_file, normalize_bytes, pointer
from .audit_scope import CONDITIONAL_TARGET, DEPENDENCIES, MANDATORY_TARGET, apply_blockers, impacted_rules
from .bgp_resolution import evaluate_bgp
from .config_groups import resolve_groups
from .protocol_resolution import infrastructure_references, log_destinations, msdp_peers
from .defaults import DEFAULTS
from .resolution import GROUP_SOURCE, MISSING, absence, check, effective, inherited, members, not_applicable, read, rows
from .core import schema_path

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
830:('control','iBGP source address','effective local address resolves to an IPv4 or IPv6 loopback in the same routing instance','router-bgp; router'),
890:('control','BGP TTL security','effective TTL security value 1–255 on observed eBGP neighbors; threshold suitability not established','router-bgp; svc-vprn'),
902:('data','Directed broadcast','false on observed applicable L3 interfaces','router; svc-vprn'),
899:('data','IPv6 site-local address','no FEC0::/10 on observed interface IPv6 addresses','router'),
}
def member(d,k):
    if not isinstance(d,dict):return MISSING
    keys=members(d,k)
    return d[keys[0]] if len(keys)==1 else MISSING

def locate(d,p,parts):
    result = read(d,p,parts)
    return (result.value, result.paths[0]) if result.status == 'RESOLVED' else (MISSING,p)

def items(d,p,parts):
    v,q=locate(d,p,parts)
    if not isinstance(v,list):return []
    return [(x,q+(i,)) for i,x in enumerate(v) if isinstance(x,dict)]

def validint(v,lo,hi):return type(v) is int and lo<=v<=hi

def int64(v):
    return int(v) if isinstance(v,str) and re.fullmatch(r'[0-9]{1,4}',v) else v

def testval(d,p,parts,valid,predicate,expected,*,required=False,allow_default=True):
    result = read(d,p,parts,valid=valid)
    key = schema_path(p + parts)
    result = effective(result, default=key if allow_default and key in DEFAULTS else None, required=required)
    return check(result, expected, predicate, observed=True)

def intcheck(d,p,path,lo,hi,fn,exp,**options):return testval(d,p,path,lambda x:validint(x,lo,hi),fn,exp,**options)
def boolcheck(d,p,path,exp,**options):return testval(d,p,path,lambda x:type(x) is bool,lambda x:x is exp,exp,**options)
def unknown(reason):return {'status':'NEEDS_REVIEW','evidence':[],'reason':reason}
def audit_normalized(n):
    values, diagnostics = resolve_groups(n['native'][ROOT], n['diagnostics'])
    token = GROUP_SOURCE.set(values)
    try:
        return evaluate_normalized(n, diagnostics)
    finally:
        GROUP_SOURCE.reset(token)


def evaluate_normalized(n, diagnostics):
    root=n['native'][ROOT]; findings={k:[] for k in RULES}
    redacted = {fact['path'] for fact in n['facts'] if fact['type'] == 'redacted'}
    keychains = rows(root, P, ('system', 'security', 'keychains', 'keychain'))
    def add(k,v):findings[k].append(v)
    s=('system','security'); u=s+('user-params',); pw=u+('local-user','password'); cr=pw+('complexity-rules',); lc=('system','login-control')
    for key,hi in [('inbound-max-sessions',50),('outbound-max-sessions',15)]:add(760,intcheck(root,P,lc+('ssh',key),0,hi,lambda x:x<=3,'<=3'))
    add(763,intcheck(root,P,u+('attempts','count'),1,64,lambda x:x==3,3,required=True));add(763,intcheck(root,P,u+('attempts','lockout'),0,1440,lambda x:x==15,15,required=True))
    add(770,intcheck(root,P,cr+('minimum-length',),6,50,lambda x:x>=15,'>=15'))
    for k in ('lowercase','uppercase','numeric','special-character'):add(771,intcheck(root,P,cr+('required',k),1,10,lambda x:x>=1,'>=1',required=True))
    add(772,intcheck(root,P,pw+('minimum-change',),1,20,lambda x:x>=8,'>=8'))
    add(773,testval(root,P,pw+('hashing',),lambda x:isinstance(x,str) and x in ('bcrypt','sha2-pbkdf2','sha3-pbkdf2'),lambda x:x in ('sha2-pbkdf2','sha3-pbkdf2'),'sha2-pbkdf2 or sha3-pbkdf2'))
    add(775,testval(root,P,lc+('idle-timeout',),lambda x:x=='none' or validint(int64(x),1,1440),lambda x:validint(int64(x),1,5),'1–5 minutes'))
    for k in ('telnet-server','telnet6-server','ftp-server'):add(768,boolcheck(root,P,s+(k,),False))
    for d,p in items(root,P,u+('local-user','user')):
        if member(d,'snmp') is not MISSING or member(member(d,'access'),'snmp') is True:
            add(780,testval(d,p,('snmp','authentication','authentication-protocol'),lambda x:isinstance(x,str) and x in ('hmac-md5-96','hmac-sha1-96','hmac-sha2-224','hmac-sha2-256','hmac-sha2-384','hmac-sha2-512','md5','sha1'),lambda x:x.startswith('hmac-sha2-'),'HMAC-SHA2',required=True))
    ntp,np=locate(root,P,('system','time','ntp'))
    if isinstance(ntp,dict):
        add(794,testval(ntp,np,('admin-state',),lambda x:x in ('enable','disable'),lambda x:x=='enable','enable'))
        servers=items(ntp,np,('server',))
        def valid_address(x):
            try:return isinstance(x,str) and bool(ipaddress.ip_address(x))
            except ValueError:return False
        observed=[pointer(locate(d,p,('ip-address',))[1]) for d,p in servers if valid_address(member(d,'ip-address'))]
        invalid = any(not valid_address(member(d,'ip-address')) for d,p in servers)
        add(794, {'status':'PASS','evidence':observed,'expected':'at least one IP server'} if observed else
            unknown('NTP server identity invalid') if invalid else
            absence(np, 'server', 'At least one configured IP server', paths=(np,)))
    for d,p in items(root,P,('log','syslog')):
        add(779,testval(d,p,('timestamp-format',),lambda x:x=='millisecond',lambda x:True,
                        'Explicit millisecond timestamp format',required=True))
    # Only count distinct configured IP addresses with enabled, explicitly bound log policies.
    bindings = list(log_destinations(root, P))
    addresses = {ref.value for ref, _ in bindings if ref.status == 'RESOLVED'}
    ev = list(dict.fromkeys(pointer(path) for ref, paths in bindings if ref.status == 'RESOLVED'
                            for path in ref.paths + paths))
    invalid_binding = any(ref.status in ('AMBIGUOUS', 'INVALID') for ref, _ in bindings)
    add(788, {'status': 'PASS' if len(addresses) >= 2 else 'NEEDS_REVIEW' if invalid_binding else 'FAIL',
              'observed': len(addresses), 'expected': 'Two distinct qualified Syslog bindings', 'evidence': ev,
              'reason': None if len(addresses) >= 2 else 'Fewer than two observed enabled, relevant Syslog bindings',
              'references': [ref.public() for ref, _ in bindings]})
    for d,p in items(root,P,('service','vpls')):
        add(825,intcheck(d,p,('fdb','table','size'),1,511999,lambda x:True,'Explicit FDB limit in 1–511999',
                         required=True,allow_default=False))
    scopes=items(root,P,('router',))+items(root,P,('service','vprn'))
    for d,p in scopes:
        is_base=member(d,'router-name')=='Base'; is_vprn=any(x in ('service','nokia-conf:service') for x in p)
        interfaces=items(d,p,('interface',))
        if is_vprn:interfaces+=items(d,p,('network-interface',))
        for it,q in interfaces:
            if (is_base and member(it,'flavor')!='pdn') or is_vprn:add(902,boolcheck(it,q,('ipv4','allow-directed-broadcasts'),False))
            for addr,z in items(it,q,('ipv6','address')):
                def ipv6(x):
                    try:return isinstance(x,str) and ipaddress.ip_address(x).version==6
                    except ValueError:return False
                add(899,testval(addr,z,('ipv6-address',),ipv6,lambda x:ipaddress.ip_address(x) not in ipaddress.ip_network('fec0::/10'),'outside fec0::/10'))
        if is_base:
            for ra,rp in items(d,p,('ipv6','router-advertisement','interface')):
                add(849,intcheck(ra,rp,('current-hop-limit',),0,255,lambda x:x>=32,'>=32',required=True))
            for chain in msdp_peers(d,p):
                limit = inherited(chain, ('active-source-limit',), valid=lambda value: validint(value, 0, 1000000))
                add(834, check(effective(limit,required=True), 'Positive source-active limit', bool, observed=True))
        evaluate_bgp(d,p,findings,redacted,keychains)
    from .audit_extension import extend
    extend(root, findings, n, bindings)
    audit_v14.evaluate(root, P, findings)
    audit_v15.evaluate(root, P, findings, redacted, keychains)
    impacts = impacted_rules(diagnostics)
    result = []
    for k, (plane, title, criterion, module) in RULES.items():
        checks = findings[k]
        if not checks:
            if k in MANDATORY_TARGET:
                checks = [absence(P,DEPENDENCIES[k][0],MANDATORY_TARGET[k])]
            elif k in CONDITIONAL_TARGET:
                checks = [not_applicable(P,CONDITIONAL_TARGET[k])]
            else:
                checks = [unknown('No applicable target could be qualified for this static predicate')]
        checks = apply_blockers(k, checks, impacts.get(k, ()))
        states = {x['status'] for x in checks}
        for item in checks:
            if item['status'] == 'NEEDS_REVIEW':
                item['reason'] = item.get('reason') or 'Required configuration evidence not qualified'
                expected = item.get('expected', criterion)
                item['required_evidence'] = (expected if isinstance(expected, str)
                                             else f'Qualified property with value {json.dumps(expected)}')
                resolution_status = item.get('resolution',{}).get('resolution_status')
                item.setdefault('decision_category',
                                'TECHNICAL_BLOCKER' if resolution_status in ('INVALID','AMBIGUOUS')
                                else 'EVIDENCE_UNQUALIFIED')
            elif item['status'] == 'FAIL':
                item.setdefault('decision_category', 'CONFIGURATION_NONCOMPLIANCE')
        status = next(state for state in ('FAIL', 'NEEDS_REVIEW', 'PASS', 'NOT_APPLICABLE') if state in states)
        reasons = list(dict.fromkeys(item['reason'] for item in checks if item['status'] == 'NEEDS_REVIEW'))
        local = k in LOCAL_RULES
        result.append({'id': k if local else f'CFG-{k}', 'stig_id': None if local else f'V-283{k}',
                       'control_source': 'LOCAL_HARDENING' if local else 'DISA_STIG', 'plane': plane, 'title': title,
                       'criterion': criterion, 'yang_module': module, 'status': status,
                       'applicability': ('NOT_APPLICABLE' if status == 'NOT_APPLICABLE' else
                                         'APPLICABLE' if status in ('PASS', 'FAIL') or
                                         any(item.get('applicability') == 'APPLICABLE' for item in checks)
                                         else 'APPLICABILITY_UNKNOWN'),
                       'stig_status': None if local else 'NOT_EVALUATED', 'scope': 'observed_configuration_subset',
                       'checks': checks, 'dependencies': list(DEPENDENCIES[k]),
                       'review_reason': ' | '.join(reasons) if reasons else None,
                       'technical_issue': any(item.get('decision_category')=='TECHNICAL_BLOCKER' for item in checks)})
    catalog=load_catalog()
    for row in result:
        if row['control_source'] == 'LOCAL_HARDENING':
            row.update(severity='local', remediation_reference=LOCAL_REMEDIATION[row['id']])
            continue
        original=catalog[row['stig_id']]
        row.update(severity=original['ruleSeverity'],stig_title=original['ruleTitle'],remediation_reference=original['ruleFixText'])
    source = dict(n['source'], assumed_release='25.7', completeness='assumed_complete',
                  completeness_basis='input_contract', operational_state_verified=False)
    return {'audit_version':'1.6.0','profile':'Nokia SR OS 25.7 configuration-only','source':source,
            'resolution_diagnostics':diagnostics, 'configuration_references': list(infrastructure_references(root,P)),
            'resolution_summary':dict(Counter(item['resolution']['origin']
                                               for row in result for item in row['checks'] if 'resolution' in item)),
            'results':result,'summary':dict(Counter(r['status'] for r in result)),
            'disclaimer':'PASS means observed configuration predicate only, not full STIG compliance or proof of export completeness.'}

from .audit_extension import EXTRA_RULES
RULES.update(EXTRA_RULES)
RULES.update(audit_v14.STIG_RULES)
RULES.update(audit_v15.STIG_RULES)
LOCAL_RULES = audit_v14.LOCAL_RULES | audit_v15.LOCAL_RULES
LOCAL_REMEDIATION = audit_v14.LOCAL_REMEDIATION | audit_v15.LOCAL_REMEDIATION
RULES.update(LOCAL_RULES)

def load_catalog():
    from .catalogue import source_documents
    return {row['groupId']: row.copy()
            for document in source_documents() for row in document['groups']}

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
