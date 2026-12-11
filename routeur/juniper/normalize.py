"""Effective facts, conservative inheritance and a loss-aware V1 projection."""
from hashlib import sha256
import hmac
import secrets
from ipaddress import ip_interface
from .models import Fact, Source, Issue, JunosConfiguration
from .parser import parse
from .privacy import SENSITIVE, ExportPolicy, alias, credential_index, uri_alias, uri_scheme, value_positions

_PROCESS_KEY=secrets.token_bytes(32)
SCALAR_KEYS=frozenset({'version','host-name','domain-name','root-login','protocol-version','idle-timeout','connection-limit','rate-limit','retry-options','tries-before-disconnect','backoff-threshold','backoff-factor','minimum-time','maximum-time','lockout-period','authentication-order','authentication-key','authentication-key-chain','authentication-type','authentication-algorithm','authentication-keychain','key-chain','algorithm','key','secret','encrypted-password','mtu','description','hold-time','minimum-length','maximum-length','minimum-uppercase','minimum-lowercase','minimum-numerics','minimum-punctuations','format','time-zone','source-address','port','service-filter','maximum-sessions-per-connection'})
LIST_KEYS=frozenset({'ciphers','macs','key-exchange','hostkey-algorithm','permissions','apply-groups','apply-groups-except','client-list','client-list-name'})


def _same_property(left,right):
    # A facility has one effective severity per destination. Local selectors
    # override inherited selectors; contradictory local leaves stay ambiguous.
    from .projection import FACILITIES
    if len(left)==len(right) and left[:-1]==right[:-1] and left[-2] in FACILITIES:
        if any(left[i:i+2]==('system','syslog') and left[i+2] in ('host','file') and len(left)==i+6 for i in range(len(left)-5)):
            return True
    return left==right or len(left)==len(right) and len(left)>1 and left[:-1]==right[:-1] and left[-2] in SCALAR_KEYS|LIST_KEYS


def _expand_compounds(parsed):
    facts=[];issues=list(parsed.issues)
    definitions=[(('system','ntp','authentication-key'),{'type':1,'value':1}),
        (('system','radius-server'),{'secret':1,'source-address':1,'port':1,'authentication-port':1,'accounting-port':1,'timeout':1,'retry':1,'routing-instance':1}),
        (('system','tacplus-server'),{'secret':1,'source-address':1,'port':1,'timeout':1,'single-connection':0,'routing-instance':1})]
    for fact in parsed.facts:
        expanded=False
        for marker,options in definitions:
            matches=[i for i in range(len(fact.path)-len(marker)) if fact.path[i:i+len(marker)]==marker]
            if not matches:continue
            start=matches[0]+len(marker)+1
            if len(fact.path)<=start+2:continue
            prefix=fact.path[:start];index=start;rows=[]
            while index<len(fact.path):
                option=fact.path[index];arity=options.get(option)
                if arity is None or index+arity>=len(fact.path):
                    issues.append(Issue(code='UNSUPPORTED_COMPOUND',scope=prefix,source_lines=fact.source.source_lines,detail='Unsupported compound option grammar'));rows=[];break
                positions=tuple(i for i in fact.literal_positions if i<start)+tuple(start+i-index for i in fact.literal_positions if index<=i<=index+arity)
                rows.append(fact.model_copy(update={'path':prefix+fact.path[index:index+arity+1],'literal_positions':positions}));index+=arity+1
            if rows:facts.extend(rows);expanded=True
            break
        if not expanded:facts.append(fact)
    return parsed.model_copy(update={'facts':tuple(facts),'issues':tuple(issues)})


def _seal(document):
    policy=document._export_policy
    private=policy.seal_material() if type(policy) is ExportPolicy else 'NO_POLICY'
    return hmac.new(_PROCESS_KEY,(document.model_dump_json(context={'_junos_internal':True})+private).encode(),sha256).hexdigest()


def trusted(document):
    return type(document) is JunosConfiguration and type(document._export_policy) is ExportPolicy and isinstance(document._producer_seal,str) and hmac.compare_digest(document._producer_seal,_seal(document))


def _redact(fact):
    path=list(fact.path);kind=None;annotations=dict(fact.annotations)
    positions=value_positions(fact)
    secret_index=credential_index(fact)
    for i,part in enumerate(path):
        if i in positions:continue
        if i+1==secret_index:
            raw=path[i+1]
            kind=('sha512' if raw.startswith('$6$') else 'sha256' if raw.startswith('$5$') else 'md5' if raw.startswith('$1$') else 'configured')
            path[i+1:]=['[configured]'];break
        if part=='community' and i+1<len(path):
            annotations['common_name_match']=path[i+1].lower() in ('public','private','admin','monitor','security')
            path[i+1]=alias(path[i+1], 'community')
        if part=='user' and i+1<len(path):
            annotations['reserved_remote_template']=path[i+1]=='remote'
            path[i+1]=alias(path[i+1],'user')
        if part in ('host-name','message','announcement','description') and i+1<len(path):
            # Values can contain credentials embedded in prose. Keep only presence.
            if part in ('message','announcement'):path[i+1:]=['[present]'];break
    scope=tuple(path[:2]) if path and path[0]=='logical-systems' else ()
    if 'routing-instances' in path:
        i=path.index('routing-instances');scope+=tuple(path[i:i+2])
    for i,part in enumerate(path):
        if '://' in part:
            scheme=uri_scheme(part)
            if scheme is not None:
                annotations['uri_scheme']=scheme
            path[i]=uri_alias(part)
    native=fact.native_path
    if native is not None:
        native=_redact(fact.model_copy(update={'path':native,'literal_positions':fact.native_literal_positions,'native_path':None})).path
    return fact.model_copy(update={'path':tuple(path),'native_path':native,'literal_positions':tuple(sorted(i for i in positions if i<len(path))),'secret_kind':kind,'annotations':annotations,'source':fact.source.model_copy(update={'device_scope':scope})})


def resolve(parsed):
    groups={};direct=[];applications=[];exclusions=[];issues=list(parsed.issues)
    for fact in parsed.facts:
        if fact.path[0]=='groups' and len(fact.path)>2:
            groups.setdefault(fact.path[1],[]).append(fact.model_copy(update={'path':fact.path[2:],'literal_positions':tuple(i-2 for i in fact.literal_positions if i>=2)}));continue
        if not fact.active:direct.append(fact);continue
        if any(p=='apply-groups-except' and i not in fact.literal_positions for i,p in enumerate(fact.path)):
            i=next(i for i,p in enumerate(fact.path) if p=='apply-groups-except' and i not in fact.literal_positions);exclusions.append((fact.path[:i],fact.path[i+1:]));continue
        if any(p=='apply-groups' and i not in fact.literal_positions for i,p in enumerate(fact.path)):
            i=next(i for i,p in enumerate(fact.path) if p=='apply-groups' and i not in fact.literal_positions);applications.append((fact.path[:i],fact.path[i+1:],fact.source,()));continue
        direct.append(fact)
        for special in ('apply-path','interface-range'):
            if any(p==special and i not in fact.literal_positions for i,p in enumerate(fact.path)):
                i=next(i for i,p in enumerate(fact.path) if p==special and i not in fact.literal_positions);scope=fact.path[:i] if special=='apply-path' else ('interfaces',)
                issues.append(Issue(code='UNRESOLVED_'+special.upper().replace('-','_'),scope=scope,source_lines=fact.source.source_lines,detail='Supply committed configuration with inheritance expanded'))
    inherited=[];steps=0
    while applications:
        scope,names,source,chain=applications.pop(0)
        for name in names:
            steps+=1
            if steps>1000:raise ValueError('Group expansion limit exceeded')
            if name in chain or name not in groups:
                issues.append(Issue(code='UNRESOLVED_GROUP',scope=scope,source_lines=source.source_lines,detail='Missing or cyclic configuration group'));continue
            members=groups[name]
            if any(any((t=='when' or '<' in t or '>' in t) and i not in f.literal_positions for i,t in enumerate(f.path)) for f in members):
                issues.append(Issue(code='CONDITIONAL_OR_WILDCARD_GROUP',scope=scope,source_lines=source.source_lines,detail='Conditional/wildcard inheritance requires qualified expanded export'));continue
            for fact in members:
                if not fact.active or fact.path[:len(scope)]!=scope:continue
                if any(name in excluded and fact.path[:len(prefix)]==prefix for prefix,excluded in exclusions):continue
                if any(p=='apply-groups' and i not in fact.literal_positions for i,p in enumerate(fact.path)):
                    i=fact.path.index('apply-groups');applications.append((fact.path[:i],fact.path[i+1:],source,chain+(name,)));continue
                if any(p=='apply-groups-except' and i not in fact.literal_positions for i,p in enumerate(fact.path)):continue
                candidates=[f for f in direct if f.active and _same_property(f.path,fact.path)]
                if candidates:continue  # Explicit local leaf has precedence.
                same=[f for f in inherited if f.path==fact.path or f.source.inherited_from!=name and _same_property(f.path,fact.path)]
                if same:continue  # Earlier apply-groups member takes precedence.
                inherited.append(fact.model_copy(update={'source':Source(source_kind='inherited',source_file=fact.source.source_file,source_lines=tuple(sorted(set(fact.source.source_lines+source.source_lines))),inherited_from=name)}))
    effective=direct+inherited
    for fact in inherited:
        for special in ('apply-path','interface-range'):
            if special in fact.path:
                i=fact.path.index(special)
                issues.append(Issue(code='UNRESOLVED_'+special.upper().replace('-','_'),scope=fact.path[:i],source_lines=fact.source.source_lines,detail='Expanded committed export required'))
    return tuple(_redact(f) for f in effective),tuple(issues)


def normalize(text, *, input_completeness='unknown', source_kind='unknown', source_file='input', format=None, platform=None):
    from schemas.router_contract_v1 import RouterContractV1
    parsed=parse(text,source_file=source_file,format=format)
    from .projection import canonicalize
    canonical=_expand_compounds(canonicalize(parsed))
    policy=ExportPolicy((*canonical.facts, *parsed.facts) if canonical.facts != parsed.facts else canonical.facts)
    facts,issues=resolve(canonical)
    # Unknown service/SSH syntax can change effective management security.
    # Keep the facts for inspection but disqualify conclusions in that scope.
    known_services={'ssh','telnet','reverse','reverse-telnet','ftp','finger','web-management','netconf','rest','xnm-clear-text','xnm-ssl','dhcp','dhcp-local-server','subscriber-management','extension-service','outbound-ssh','r2cp','service-deployment','flow-tap-dtcp','subscriber-management','analytics','streaming-server'}
    ssh_fields={'root-login','protocol-version','connection-limit','rate-limit','max-sessions-per-connection','maximum-sessions-per-connection','ciphers','macs','key-exchange','hostkey-algorithm','fingerprint-hash','tcp-forwarding','no-tcp-forwarding','no-passwords','no-challenge-response','client-alive-count-max','client-alive-interval','sftp-server','allow-tcp-forwarding','log-key-changes','v1','v2','disable'}
    for fact in facts:
        if not fact.active:continue
        p=fact.path
        for i in range(len(p)-2):
            if p[i:i+2]!=('system','services'):continue
            if p[i+2] not in known_services:
                issues+=(Issue(code='UNKNOWN_SERVICE',scope=p[:i+2],source_lines=fact.source.source_lines,detail='Unrecognized service syntax can affect management security'),)
            elif p[i+2]=='ssh' and len(p)>i+3 and (p[i+3] not in ssh_fields or i+3 in fact.literal_positions):
                issues+=(Issue(code='UNKNOWN_SSH_SETTING',scope=p[:i+3],source_lines=fact.source.source_lines,detail='Unrecognized SSH setting'),)
            elif p[i+2]=='ssh' and len(p)>i+4 and p[i+3]=='protocol-version' and p[i+4] not in ('v1','v2','v1-v2'):
                issues+=(Issue(code='UNKNOWN_SSH_VERSION',scope=p[:i+4],source_lines=fact.source.source_lines,detail='Unrecognized SSH protocol version'),)
    versions={f.path[1] for f in facts if f.active and len(f.path)==2 and f.path[0]=='version'}
    version=next(iter(versions)) if len(versions)==1 else None
    if len(versions)>1:issues+=(Issue(code='VERSION_CONFLICT',scope=(),detail='Multiple declared software versions'),)
    if version and ('evo' in version.lower() or 'screenos' in version.lower()):raise ValueError('Only classic Junos OS is supported')
    names={f.path[2] for f in facts if f.active and len(f.path)==3 and f.path[:2]==('system','host-name')}
    hostname=next(iter(names)) if len(names)==1 else None
    common=RouterContractV1(contract_version='1.0.0',device={'vendor':'juniper','platform':platform,'software_version':version},system={'identity':{'hostname':hostname}},interfaces=None,interface_aggregations=None,network_instances=None,routing={},routing_policies={},security={},nat={},vpn={},qos={},mpls={},multicast={},pki={},extensions={})
    # Native identifiers and units are equivalent to V1 interface identities.
    interfaces={}
    for f in facts:
        p=f.path
        if not f.active or len(p)<2 or p[0]!='interfaces':continue
        name=p[1]
        if name=='interface-range':continue
        unit=p[3] if len(p)>3 and p[2]=='unit' else None
        if unit is not None:
            interfaces.setdefault(name,dict(name=name,kind='loopback' if name.startswith('lo') else 'lag' if name.startswith('ae') else 'physical'))
        identity=name+'.'+unit if unit is not None else name
        item=interfaces.setdefault(identity,dict(name=identity,kind='subinterface' if unit is not None else 'loopback' if name.startswith('lo') else 'lag' if name.startswith('ae') else 'physical',parent_interface=name if unit is not None else None,subinterface_index=int(unit) if unit and unit.isdecimal() else None))
        if p[-1]=='disable':item['admin_enabled']=False
        if 'address' in p:
            i=p.index('address')
            if i+1<len(p):
                try:
                    addr=ip_interface(p[i+1]);key='ipv4_addresses' if addr.version==4 else 'ipv6_addresses'
                    row=dict(address=str(addr.ip),prefix_length=addr.network.prefixlen)
                    if row not in item.setdefault(key,[]):item[key].append(row)
                except ValueError:pass
    # Keep the conservative common projection small; native typed facts retain all domains.
    if interfaces:
        from schemas.router_contract_v1 import Interface
        valid=[]
        for item in interfaces.values():
            v4=item.pop('ipv4_addresses',None);v6=item.pop('ipv6_addresses',None)
            if v4:item['ipv4']={'addresses':v4,'assignment_method':'static'}
            if v6:item['ipv6']={'addresses':v6}
            valid.append(Interface(**item))
        common.interfaces=valid
    result=JunosConfiguration(platform=platform,software_version=version,source_format=parsed.format,source_kind=source_kind,input_completeness=input_completeness,document_id=sha256(text.encode()).hexdigest(),common=common.model_dump(mode='json'),facts=facts,declarations=tuple(_redact(f) for f in parsed.facts),issues=issues)
    result._export_policy=policy
    result._producer_seal=_seal(result)
    from .semantics import materialize_bgp
    from .common_projection import project_common
    effective=materialize_bgp(result)
    common=project_common(result,effective)
    result=result.model_copy(update={'effective_bgp':effective,'common':common})
    result._producer_seal=_seal(result)
    return result
