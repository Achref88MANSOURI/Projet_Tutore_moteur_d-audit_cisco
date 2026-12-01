"""Normalize configuration facts without issuing CIS verdicts."""
import re
import ipaddress
from .syntax import ConfigError, expand
from .registry import DIRECTIVES, INHERIT_GROUPS, SCALARS, CONTEXTS, DEFAULTS, COUPLED_LISTS
from .models import ProxyContractV1, Scope, Source, Fact, Listener, Target, Effective, Issue, Unknown, ListenerGroup
from .extraction import capture
from .uncertainty import Uncertainty

BOOL=set('http2 http3 ssl_reject_handshake daemon master_process autoindex proxy_intercept_errors proxy_buffering proxy_request_buffering real_ip_recursive ssl_prefer_server_ciphers ssl_stapling ssl_stapling_verify ssl_session_tickets proxy_ssl_verify proxy_ssl_server_name proxy_ssl_session_reuse log_not_found limit_req_dry_run limit_conn_dry_run'.split())
TIME=set('keepalive_timeout send_timeout client_header_timeout client_body_timeout proxy_connect_timeout proxy_read_timeout proxy_send_timeout resolver_timeout ssl_session_timeout keepalive_time'.split())
SIZE=set('client_max_body_size client_header_buffer_size'.split())
TARGETS=set('proxy_pass fastcgi_pass grpc_pass uwsgi_pass scgi_pass'.split())
HEADERS={'add_header','proxy_set_header','grpc_set_header'}
BOOL.update({'grpc_ssl_verify','grpc_ssl_server_name'})
SAFE_HEADERS={'host','x-real-ip','x-forwarded-for','x-forwarded-proto','x-forwarded-host','x-forwarded-port','upgrade','connection','strict-transport-security','x-content-type-options','content-security-policy','referrer-policy','x-frame-options','permissions-policy'}
STRUCTURAL={'http','events','server','location','upstream','limit_except','if','map','geo','stream','mail','types','split_clients'}
HTTP_CONTEXT={'http','server','location'}
DATA_BLOCKS={'map','geo','types'}
DATA_CONTEXTS={'map':{'http'},'geo':{'http'},'types':HTTP_CONTEXT}


def data_args(args, kind):
    """Minimize arbitrary map/geo strings; do not export credentials in data rows.

    Only bounded, non-secret literals are retained. Redaction preserves position,
    repetition and source but does not claim lossless value export.
    """
    safe={'', 'default', 'hostnames', 'volatile', 'ranges', 'delete', 'proxy',
          'proxy_recursive', 'upgrade', 'close'}
    out=[]
    for value in args:
        ok=(value in safe or re.fullmatch(r'\$\{?\w+\}?',value) or
            re.fullmatch(r'[0-9.:/]+',value) or
            (kind=='types' and re.fullmatch(r'[a-zA-Z0-9.+_/-]+',value)))
        out.append(value if ok else '[REDACTED]')
    return out, out!=args


def duration(v):
    # NGINX compound time values, decreasing unit order. Bare numbers = seconds.
    if re.fullmatch(r'\d+',v): return int(v)*1000
    units={'y':31536000000,'M':2592000000,'w':604800000,'d':86400000,'h':3600000,'m':60000,'s':1000,'ms':1}
    parts=list(re.finditer(r'(\d+)(ms|[yMwdhms])',v))
    if not parts or ''.join(p[0] for p in parts)!=v: return None
    scales=[units[p[2]] for p in parts]
    if any(a<=b for a,b in zip(scales,scales[1:])): return None
    return sum(int(p[1])*units[p[2]] for p in parts)


def size(v):
    m=re.fullmatch(r'(\d+)([kKmMgG]?)',v)
    return int(m[1])*{'':1,'k':1024,'m':1048576,'g':1073741824}[m[2].lower()] if m else None


def safe_args(name,args):
    """Best-effort minimization, not a general secret detector."""
    a=list(args)
    if name.endswith(('_certificate','_certificate_key')):
        minimized = ['[REDACTED]' if value.startswith('data:') else value for value in a]
        if minimized != a:
            return minimized, True
    if name in HEADERS and a and a[0].lower() not in SAFE_HEADERS:
        return [a[0]]+['[REDACTED]']*(len(a)-1),True
    # Headers on the allowlist can still contain application-specific secrets.
    if name in {'proxy_set_header','grpc_set_header'} and len(a)>1 and not re.fullmatch(r'(?:\$[\w]+|\$\{\w+\}|close|upgrade|keep-alive|)',a[1],re.I):
        return [a[0],'[REDACTED]']+a[2:],True
    if name in {'more_set_headers','proxy_cache_key','log_format','return','rewrite','server','proxy_redirect','error_page','try_files'} or name in TARGETS:
        changed=False
        for i,v in enumerate(a):
            if '://' in v and ('@' in v.split('://',1)[1].split('/',1)[0] or '?' in v or '#' in v):
                a[i]='[REDACTED]';changed=True
        if name in {'more_set_headers','proxy_cache_key'}: return ['[REDACTED]']*len(a),True
        # Free-form response bodies may contain credentials.
        if name=='return' and len(a)>1 and not re.match(r'^https?://',a[1]):
            a[1:]=['[REDACTED]']*(len(a)-1); changed=True
        return a,changed
    return a,False


def listen(a):
    if not a: return None
    v=a[0]; opts=a[1:]; port=None
    if v.startswith('unix:'): transport='unix'
    else:
        transport='udp' if 'udp' in opts or 'quic' in opts else 'tcp'
        m=re.fullmatch(r'(?:\[[^\]]+\]|[^:]+):(\d+)',v)
        if v.isdecimal(): port=int(v)
        elif m: port=int(m[1])
        if port is not None and not 1<=port<=65535: return None
    return Listener(endpoint=v,port=port,transport=transport,tls=('ssl' in opts or 'quic' in opts),default_server='default_server' in opts or 'default' in opts,options=opts)


def target(a,upstreams):
    if len(a)!=1 or a[0]=='[REDACTED]': return None
    v=a[0]; dynamic='$' in v; scheme=None; dest=v
    if '://' in v:
        scheme,dest=v.split('://',1)
    # Keep exact target string, but resolve only unambiguous static named upstreams.
    host=dest.split('/',1)[0]
    candidate=upstreams.get(host) if not dynamic else None
    return Target(scheme=scheme,destination=dest,dynamic=dynamic,upstream_scope_id=candidate)


def normalize(files:dict[str,str], root:str, *, backend='ttp', target_version=None, completeness='unknown', source_kind='files'):
    nodes,issues,includes=expand(files,root)
    scopes=[Scope(id='s0',parent_id=None,kind='main',args=[],source=None,fact_ids=[],children=[],effective={})]
    scope_by={'s0':scopes[0]}; rows=[]; scope_for={}; unknown=[]; upstream_names={}
    def walk(items,sid):
        parent=scope_by[sid]
        for n in items:
            src=Source(file=n.file,line=n.line)
            if n.unresolved_include:
                issues.append({'code':'UNRESOLVED_INCLUDE','file':n.file,'line':n.line,'scope_id':sid})
                continue
            if n.children is not None:
                kind=n.name
                if kind in DATA_CONTEXTS and parent.kind not in DATA_CONTEXTS[kind]:
                    issues.append({'code':'INVALID_BLOCK_CONTEXT','file':n.file,'line':n.line,'scope_id':sid})
                if kind not in STRUCTURAL or kind in {'stream','mail','if','split_clients'} or parent.kind in DATA_BLOCKS:
                    issues.append({'code':'UNSUPPORTED_BLOCK_SEMANTICS','file':n.file,'line':n.line,'scope_id':sid})
                # Free-form map/if expressions are not exported verbatim.
                args=n.args if kind in {'server','location','upstream','limit_except'} else data_args(n.args,kind)[0] if kind in DATA_BLOCKS else []
                child=Scope(id=f's{len(scopes)}',parent_id=sid,kind=kind,args=args,source=src,fact_ids=[],children=[],effective={})
                scopes.append(child);scope_by[child.id]=child;parent.children.append(child.id)
                if kind=='upstream' and parent.kind=='http' and len(n.args)==1:
                    upstream_names.setdefault(n.args[0],[]).append(child.id)
                walk(n.children,child.id)
            else:
                n.data_entry=parent.kind in DATA_BLOCKS
                i=len(rows)+1;rows.append((i,n));scope_for[i]=sid
    walk(nodes,'s0')
    captured=capture(rows,backend); facts=[]; by_scope={s.id:{} for s in scopes}
    for i,n in rows:
        sid=scope_for[i];src=Source(file=n.file,line=n.line)
        if str(i) not in captured:
            unknown.append({'name':n.name if re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*',n.name) else '[data-token]','scope_id':sid,'argument_count':len(n.args),'source':src.model_dump()})
            continue
        name,args=captured[str(i)]
        a,redacted=data_args(args,scope_by[sid].kind) if n.data_entry else safe_args(name,args)
        f=Fact(id=f'd{i}',scope_id=sid,domain='data' if n.data_entry else DIRECTIVES[name],directive=name,source=src,args=a,state='redacted' if redacted else 'observed')
        bad=False
        if name in BOOL:
            if len(a)==1 and a[0] in {'on','off'}: f.boolean=a[0]=='on'
            else: bad=True
        if name in TIME:
            valid_len=len(a)==1 or (name=='keepalive_timeout' and len(a)==2 and duration(a[1]) is not None)
            f.milliseconds=duration(a[0]) if a and valid_len and len(a[0])<40 else None;bad=f.milliseconds is None
        if name in SIZE:
            f.bytes=size(a[0]) if len(a)==1 and len(a[0])<30 else None;bad=f.bytes is None
        if name=='proxy_cache_valid':
            codes=a[:-1]
            bad=(not a or len(a[-1])>=40 or duration(a[-1]) is None or
                 any(not (c=='any' or re.fullmatch(r'[1-5][0-9]{2}',c)) for c in codes))
        if name in CONTEXTS and scope_by[sid].kind not in CONTEXTS[name]:
            bad=True
            issues.append({'code':'INVALID_DIRECTIVE_CONTEXT','file':n.file,'line':n.line,'scope_id':sid,'directive':name})
        if name=='listen': f.listener=listen(a);bad=f.listener is None
        if name in TARGETS:
            f.target=target(a,{k:v[0] for k,v in upstream_names.items() if len(v)==1});bad=f.target is None
        if name in {'ssl_protocols','proxy_ssl_protocols','grpc_ssl_protocols','ssl_ciphers','proxy_ssl_ciphers','grpc_ssl_ciphers','server_name'}: f.tokens=a
        if name in {'ssl_conf_command','proxy_ssl_conf_command','grpc_ssl_conf_command'}:
            bad=len(a)!=2
        if name in HEADERS:
            if len(a) in ({2,3} if name=='add_header' else {2}):
                f.header_name=a[0].lower();f.header_value=a[1];f.always=(len(a)==3 and a[2]=='always') if name=='add_header' else None
                bad=len(a)==3 and a[2]!='always'
            else: bad=True
        if bad and not redacted:
            f.state='unsupported_value';issues.append({'code':'UNSUPPORTED_VALUE','file':n.file,'line':n.line,'scope_id':sid,'directive':name})
        facts.append(f);scope_by[sid].fact_ids.append(f.id);by_scope[sid].setdefault(name,[]).append(f)
    # This layer resolves a deliberately limited set of ordinary HTTP inheritance
    # rules only. Dynamic request selection / special contexts are not simulated.
    uncertainty=Uncertainty(scopes,facts,[Unknown(**u) for u in unknown],
                            [Issue(**issue) for issue in issues],completeness)
    for s in scopes:
        parent=scope_by.get(s.parent_id); lineage=[]; p=s
        while p:
            lineage.append(p.kind);p=scope_by.get(p.parent_id)
        ordinary=(s.kind in HTTP_CONTEXT and 'http' in lineage and
                  not any(k not in HTTP_CONTEXT|{'main'} for k in lineage))
        if not ordinary and s.kind!='main': continue
        for group,names in INHERIT_GROUPS.items():
            if s.kind=='main' and group!='error_log': continue
            if not any(s.kind in CONTEXTS.get(name,HTTP_CONTEXT) for name in names): continue
            related=COUPLED_LISTS.get(group,names)
            gaps=uncertainty.affects(s.id,set(related)|{group})
            # Preserve declaration order for ACLs and other repeated directives.
            fs=sorted((f for name in names for f in by_scope[s.id].get(name,[])),key=lambda f:int(f.id[1:]))
            refs=[f.id for f in fs]
            if fs:
                ok=all(f.state=='observed' for f in fs) and (group not in SCALARS or len(fs)==1)
                state='explicit' if ok and not gaps else 'unresolved'
                s.effective[group]=Effective(state=state,fact_ids=refs)
            elif group in COUPLED_LISTS and any(by_scope[s.id].get(n) for n in related):
                s.effective[group]=Effective(state='unresolved' if gaps else 'unknown',fact_ids=[])
            elif parent and group in parent.effective and parent.effective[group].fact_ids:
                prev=parent.effective[group]; s.effective[group]=Effective(state='inherited' if prev.state in {'explicit','inherited'} and not gaps else 'unresolved',fact_ids=prev.fact_ids)
            else:
                default=DEFAULTS.get(group) if not gaps and re.fullmatch(r'1\.28\.\d+',target_version or '') else None
                s.effective[group]=Effective(state='unresolved' if gaps else 'unknown',fact_ids=[],
                                            default_args=default[0] if default else None,
                                            default_source=default[1] if default else None)
    listener_groups=qualify_tls_vhosts(scopes,facts,issues)
    return ProxyContractV1(target_version=target_version,backend=backend,root=root,source_kind=source_kind,declared_completeness=completeness,include_resolution='unresolved' if any(x['code']=='UNRESOLVED_INCLUDE' for x in issues) else 'resolved_in_supplied_files',semantic_validation='not_validated_by_nginx',scopes=scopes,facts=facts,includes=includes,unknown=unknown,diagnostics=issues,listener_groups=listener_groups)


def qualify_tls_vhosts(scopes, facts, issues):
    """Bound TLS selection from supplied listeners, never guess SNI/library state.

    1.28.0 initializes SSL in the address's default context. If candidate virtual
    servers disagree, library/SNI effects cannot be proven by this contract.
    Exact numeric sockets are grouped; hostname, wildcard/address overlap and
    duplicate defaults remain unresolved. Original facts and references survive.
    """
    by_id={f.id:f for f in facts}
    scope_by={s.id:s for s in scopes}
    groups={}
    for s in scopes:
        if s.kind!='server' or not s.parent_id or scope_by[s.parent_id].kind!='http':
            continue
        for f in (by_id[x] for x in s.fact_ids):
            if f.directive!='listen' or not f.listener:
                continue
            listener=f.listener
            endpoint=listener.endpoint
            address=None
            if endpoint.isdecimal() or endpoint.startswith('*:'): address='0.0.0.0'
            elif ':' in endpoint:
                try: address=str(ipaddress.ip_address(endpoint.rsplit(':',1)[0].strip('[]')))
                except ValueError: pass
            key=(s.parent_id,listener.transport,address or f.id,listener.port)
            groups.setdefault(key,[]).append((s,f))
    result=[]
    # A wildcard binding and a concrete binding on one transport/port can interact.
    for key, members in groups.items():
        parent_id,transport,address,port=key
        overlap=any(k!=key and k[0]==parent_id and k[1]==transport and k[3]==port and
                    (address in {'0.0.0.0','::'} or k[2] in {'0.0.0.0','::'})
                    for k in groups)
        duplicate_defaults=sum(f.listener.default_server for _,f in members)>1
        unknown_address=address in by_id
        uncertain=overlap or duplicate_defaults or unknown_address or port is None
        defaults=[s.id for s,f in members if f.listener.default_server]
        group=ListenerGroup(id=f'l{len(result)}',address=None if unknown_address else address,
                            port=port,transport=transport,
                            server_scope_ids=list(dict.fromkeys(s.id for s,_ in members)),
                            listen_fact_ids=[f.id for _,f in members],
                            default_server_scope_id=None if uncertain else defaults[0] if defaults else members[0][0].id,
                            default_selection='unresolved' if uncertain else 'explicit' if defaults else 'first',
                            tls=any(f.listener.tls for _,f in members),
                            state='unresolved' if uncertain else 'resolved')
        result.append(group)
        # No cross-sibling references are fabricated in ProxyContractV1.
        parameters = ('client_header_timeout','large_client_header_buffers')
        if group.tls:
            parameters += ('ssl_protocols','ssl_session_cache','ssl_session_timeout',
                           'ssl_session_tickets','ssl_conf_command','ssl_reject_handshake')
        for name in parameters:
            signatures=[]
            for s,_ in members:
                e=s.effective.get(name)
                signatures.append(None if not e or e.state=='unresolved' else
                                  tuple(tuple(by_id[x].args) for x in e.fact_ids) if e.fact_ids else
                                  (tuple(e.default_args),) if e.default_args is not None else ('absent',))
            if uncertain or any(sig is None for sig in signatures) or len(set(signatures))>1:
                group.unresolved_parameters.append(name)
                if name.startswith('ssl_'):
                    for s,f in members:
                        mark_tls_uncertain(s,f,name,issues)
    return result


def mark_tls_uncertain(scope, fact, name, issues):
    e=scope.effective.get(name)
    if e:
        e.state='unresolved'; e.default_args=None; e.default_source=None
    issue={'code':'TLS_VHOST_SELECTION_UNRESOLVED','file':fact.source.file,
           'line':fact.source.line,'scope_id':scope.id,'directive':name}
    if issue not in issues: issues.append(issue)
