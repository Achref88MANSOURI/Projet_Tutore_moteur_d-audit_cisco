"""Normalize configuration facts without issuing CIS verdicts."""
import re
from .syntax import ConfigError, expand
from .registry import DIRECTIVES, INHERIT_GROUPS, SCALARS
from .models import ProxyContractV1, Scope, Source, Fact, Listener, Target, Effective
from .extraction import capture

BOOL=set('http2 http3 ssl_reject_handshake daemon master_process autoindex proxy_intercept_errors proxy_buffering proxy_request_buffering real_ip_recursive ssl_prefer_server_ciphers ssl_stapling ssl_stapling_verify ssl_session_tickets proxy_ssl_verify proxy_ssl_server_name proxy_ssl_session_reuse log_not_found limit_req_dry_run limit_conn_dry_run'.split())
TIME=set('keepalive_timeout send_timeout client_header_timeout client_body_timeout proxy_connect_timeout proxy_read_timeout proxy_send_timeout resolver_timeout ssl_session_timeout keepalive_time'.split())
SIZE=set('client_max_body_size client_header_buffer_size'.split())
TARGETS=set('proxy_pass fastcgi_pass grpc_pass uwsgi_pass scgi_pass'.split())
HEADERS=set('add_header proxy_set_header'.split())
SAFE_HEADERS={'host','x-real-ip','x-forwarded-for','x-forwarded-proto','x-forwarded-host','x-forwarded-port','upgrade','connection','strict-transport-security','x-content-type-options','content-security-policy','referrer-policy','x-frame-options','permissions-policy'}
STRUCTURAL={'http','events','server','location','upstream','limit_except','if','map','geo','stream','mail','types','split_clients'}
HTTP_CONTEXT={'http','server','location'}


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
    if name in HEADERS and a and a[0].lower() not in SAFE_HEADERS:
        return [a[0]]+['[REDACTED]']*(len(a)-1),True
    # Headers on the allowlist can still contain application-specific secrets.
    if name=='proxy_set_header' and len(a)>1 and not re.fullmatch(r'(?:\$[\w]+|\$\{\w+\}|close|upgrade|keep-alive|)',a[1],re.I):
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
            if n.children is not None:
                kind=n.name
                if kind not in STRUCTURAL or kind in {'stream','mail','if','map','geo','types','split_clients'}:
                    issues.append({'code':'UNSUPPORTED_BLOCK_SEMANTICS','file':n.file,'line':n.line})
                # Free-form map/if expressions are not exported verbatim.
                args=n.args if kind in {'server','location','upstream','limit_except'} else []
                child=Scope(id=f's{len(scopes)}',parent_id=sid,kind=kind,args=args,source=src,fact_ids=[],children=[],effective={})
                scopes.append(child);scope_by[child.id]=child;parent.children.append(child.id)
                if kind=='upstream' and parent.kind=='http' and len(n.args)==1:
                    upstream_names.setdefault(n.args[0],[]).append(child.id)
                walk(n.children,child.id)
            else:
                i=len(rows)+1;rows.append((i,n));scope_for[i]=sid
    walk(nodes,'s0')
    captured=capture(rows,backend); facts=[]; by_scope={s.id:{} for s in scopes}
    for i,n in rows:
        sid=scope_for[i];src=Source(file=n.file,line=n.line)
        if str(i) not in captured:
            unknown.append({'name':n.name if re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*',n.name) else '[data-token]','scope_id':sid,'argument_count':len(n.args),'source':src.model_dump()})
            continue
        name,args=captured[str(i)];a,redacted=safe_args(name,args)
        f=Fact(id=f'd{i}',scope_id=sid,domain=DIRECTIVES[name],directive=name,source=src,args=a,state='redacted' if redacted else 'observed')
        bad=False
        if name in BOOL:
            if len(a)==1 and a[0] in {'on','off'}: f.boolean=a[0]=='on'
            else: bad=True
        if name in TIME:
            valid_len=len(a)==1 or (name=='keepalive_timeout' and len(a)==2 and duration(a[1]) is not None)
            f.milliseconds=duration(a[0]) if a and valid_len and len(a[0])<40 else None;bad=f.milliseconds is None
        if name in SIZE:
            f.bytes=size(a[0]) if len(a)==1 and len(a[0])<30 else None;bad=f.bytes is None
        if name=='listen': f.listener=listen(a);bad=f.listener is None
        if name in TARGETS:
            f.target=target(a,{k:v[0] for k,v in upstream_names.items() if len(v)==1});bad=f.target is None
        if name in {'ssl_protocols','proxy_ssl_protocols','ssl_ciphers','proxy_ssl_ciphers','server_name'}: f.tokens=a
        if name in HEADERS:
            if len(a) in ({2,3} if name=='add_header' else {2}):
                f.header_name=a[0].lower();f.header_value=a[1];f.always=(len(a)==3 and a[2]=='always') if name=='add_header' else None
                bad=len(a)==3 and a[2]!='always'
            else: bad=True
        if bad and not redacted:
            f.state='unsupported_value';issues.append({'code':'UNSUPPORTED_VALUE','file':n.file,'line':n.line})
        facts.append(f);scope_by[sid].fact_ids.append(f.id);by_scope[sid].setdefault(name,[]).append(f)
    # This layer resolves a deliberately limited set of ordinary HTTP inheritance
    # rules only. Dynamic request selection / special contexts are not simulated.
    gaps=bool(issues) or completeness!='complete' or bool(unknown)
    for s in scopes:
        parent=scope_by.get(s.parent_id); lineage=[]; p=s
        while p:
            lineage.append(p.kind);p=scope_by.get(p.parent_id)
        if s.kind not in HTTP_CONTEXT or 'http' not in lineage or any(k not in HTTP_CONTEXT|{'main'} for k in lineage): continue
        for group,names in INHERIT_GROUPS.items():
            # Preserve declaration order for ACLs and other repeated directives.
            fs=sorted((f for name in names for f in by_scope[s.id].get(name,[])),key=lambda f:int(f.id[1:]))
            refs=[f.id for f in fs]
            if fs:
                ok=all(f.state=='observed' for f in fs) and (group not in SCALARS or len(fs)==1)
                state='explicit' if ok and not gaps else 'unresolved'
                s.effective[group]=Effective(state=state,fact_ids=refs)
            elif parent and group in parent.effective and parent.effective[group].fact_ids:
                prev=parent.effective[group]; s.effective[group]=Effective(state='inherited' if prev.state in {'explicit','inherited'} and not gaps else 'unresolved',fact_ids=prev.fact_ids)
            else: s.effective[group]=Effective(state='unresolved' if gaps else 'unknown',fact_ids=[])
    return ProxyContractV1(target_version=target_version,backend=backend,root=root,source_kind=source_kind,declared_completeness=completeness,include_resolution='unresolved' if any(x['code']=='UNRESOLVED_INCLUDE' for x in issues) else 'resolved_in_supplied_files',scopes=scopes,facts=facts,includes=includes,unknown=unknown,diagnostics=issues)
