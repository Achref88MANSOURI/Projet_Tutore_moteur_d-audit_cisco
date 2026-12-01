"""Optional IOS/XE show adapters for documented output families.

Common preflight owns echoes, paging, filters, identity and size. These
adapters never declare exhaustive coverage. Unknown forms remain unknown.
"""
import re
from ipaddress import ip_address
from schemas.operational_evidence_v1 import ParserResult
from schemas.xe17_show_rows import InterfaceBriefRow, NTPAssociationRow, WebAuthMapRow, ACERow, ACLRow, InterfaceACLRow
from .terminal import observed

_NAME=r'[A-Za-z0-9_][A-Za-z0-9_.:/-]{0,79}'
_IF=r'[A-Za-z][A-Za-z-]*[0-9][A-Za-z0-9./:-]{0,60}'

def _result(facts, *, partial=False):
    if not facts: return ParserResult(status='UNSUPPORTED')
    return ParserResult(status='PARTIAL' if partial else 'SUCCESS', fields=tuple(observed(k,v) for k,v in facts.items()))

def _put(facts,k,v):
    if k in facts and facts[k]!=v: raise ValueError('Conflicting observation')
    facts[k]=v

def parse_http(target,body):
    patterns={
      'http_enabled':(r'HTTP server status:\s*(Enabled|Disabled)',lambda v:v.lower()=='enabled'),
      'https_enabled':(r'HTTP secure server status:\s*(Enabled|Disabled)',lambda v:v.lower()=='enabled'),
      'http_auth_method':(r'HTTP server authentication method:\s*(aaa|enable|local|tacacs)',str.lower),
      'http_max_connections':(r'Maximum number of concurrent server connections allowed:\s*([0-9]{1,9})',int),
      'http_idle_seconds':(r'Server idle time-out:\s*([0-9]{1,9}) seconds?',int),
      'http_life_seconds':(r'Server life time-out:\s*([0-9]{1,9}) seconds?',int),
      'http_request_limit':(r'Maximum number of requests allowed on a connection:\s*([0-9]{1,9})',int),
    }
    if target.command.endswith('secure status'):
        patterns={'https_enabled':patterns['https_enabled']}
    f={}; malformed=False
    for line in body.splitlines():
        line=line.strip()
        for k,(p,convert) in patterns.items():
            if m:=re.fullmatch(p,line,re.I):
                value=convert(m[1]); _put(f,k,value)
            elif line.lower().startswith(p.split(':',1)[0].lower()+':'):
                malformed=True
    mandatory='https_enabled' if target.command.endswith('secure status') else 'http_enabled'
    if mandatory not in f: return ParserResult(status='UNSUPPORTED')
    return _result(f,partial=malformed)

def parse_ntp(target,body):
    lines=[x.strip() for x in body.splitlines() if x.strip()]
    if not lines or not re.fullmatch(r'address\s+ref clock\s+st\s+when\s+poll\s+reach\s+delay\s+offset\s+disp',lines[0],re.I):
        return ParserResult(status='UNSUPPORTED')
    rows=[]; partial=False; seen=set()
    for line in lines[1:]:
        if re.match(r'^[*+#x~-]\s*(?:sys\.peer|selected|candidate|configured|outlyer|falseticker|master|peer|insane|invalid)',line,re.I): continue
        if 'sys.peer' in line and 'configured' in line: continue
        cells=line.split()
        if len(cells)!=9: partial=True;continue
        m=re.fullmatch(r'([*+#x~.-]*)([0-9a-fA-F:.]+)',cells[0])
        if not m or not re.fullmatch(r'[0-7]{1,3}',cells[5]): partial=True;continue
        try:
            addr=str(ip_address(m[2])); row=NTPAssociationRow(address=addr,stratum=int(cells[2]),reach=int(cells[5],8),selected='*' in m[1],configured='~' in m[1])
        except (ValueError,TypeError): partial=True;continue
        if addr in seen: partial=True;continue
        seen.add(addr); rows.append(row)
        if len(rows)>512: return ParserResult(status='UNSUPPORTED')
    return _result({'ntp_associations':tuple(rows)} if rows else {},partial=partial)

def parse_interface_brief(target,body):
    lines=[x.strip() for x in body.splitlines() if x.strip()]
    if not lines or not re.fullmatch(r'Interface\s+IP-Address\s+OK\?\s+Method\s+Status\s+Protocol',lines[0],re.I):
        return ParserResult(status='UNSUPPORTED')
    pattern=re.compile(rf'({_IF})\s+(\S+)\s+(?:YES|NO)\s+\S+\s+(administratively down|up|down|reset|deleted)\s+(up|down)',re.I)
    rows=[];seen=set();partial=False
    for line in lines[1:]:
        m=pattern.fullmatch(line)
        if not m or m[1].casefold() in seen: partial=True;continue
        try: row=InterfaceBriefRow(name=m[1],ipv4=None if m[2].lower()=='unassigned' else str(ip_address(m[2])),status=m[3].lower().replace(' ','_'),protocol=m[4].lower())
        except (ValueError,TypeError): partial=True;continue
        seen.add(m[1].casefold());rows.append(row)
        if len(rows)>2048:return ParserResult(status='UNSUPPORTED')
    return _result({'interface_brief':tuple(rows)} if rows else {},partial=partial)

def parse_interface(target,body):
    # Global multi-interface output is not accepted by this adapter.
    if len(target.arguments)!=1:return ParserResult(status='UNSUPPORTED')
    lines=[x.strip() for x in body.splitlines() if x.strip()]
    header=re.compile(rf'({_IF}) is (?:administratively down|up|down|reset|deleted), line protocol is (?:up|down)(?:\s+\([^)]*\))?',re.I)
    hits=[m for line in lines if (m:=header.fullmatch(line))]
    if len(hits)!=1 or hits[0][1].casefold()!=target.arguments[0].casefold():return ParserResult(status='INVALID')
    f={'interface_identity':hits[0][1]};partial=False; bindings={}
    for line in lines:
        if m:=re.fullmatch(r'(Local Proxy ARP|Proxy ARP) is (enabled|disabled)',line,re.I):
            _put(f,'local_proxy_arp' if m[1].lower().startswith('local') else 'proxy_arp',m[2].lower()=='enabled')
        elif m:=re.fullmatch(r'IP verify source reachable-via (RX|ANY)(?:, allow default)?',line,re.I):
            _put(f,'urpf',m[1].lower())
        elif m:=re.fullmatch(rf'(Inbound|Outgoing)\s+access list is ({_NAME}|not set)',line,re.I):
            direction='in' if m[1].lower()=='inbound' else 'out'
            absent=m[2].lower()=='not set'
            _put(bindings,direction,InterfaceACLRow(direction=direction,configured=not absent,name=None if absent else m[2]))
        elif re.match(r'(?:Local Proxy ARP|Proxy ARP|IP verify source|(?:Inbound|Outgoing)\s+access list)',line,re.I):partial=True
    if bindings: f['acl']=tuple(bindings.values())
    return _result(f,partial=partial)

def parse_acl(target,body):
    header=re.compile(rf'(Standard|Extended) IP access list ({_NAME})',re.I)
    entry=re.compile(r'(?:(\d{1,10})\s+)?(permit|deny|remark)(?:\s+(.+))?',re.I)
    groups=[];current=None;partial=False;seen=set()
    for raw in body.splitlines():
        line=raw.strip()
        if not line:continue
        if m:=header.fullmatch(line):
            if m[2].casefold() in seen:return ParserResult(status='INVALID')
            seen.add(m[2].casefold());current=[m[2],m[1].lower(),[]];groups.append(current)
        elif current is not None and (m:=entry.fullmatch(line)):
            if m[2].lower() != 'remark' and m[3] is None:
                partial = True
                continue
            try:
                row = ACERow(sequence=int(m[1]) if m[1] else None, action=m[2].lower())
                if row.sequence is not None and current[2] and current[2][-1].sequence is not None:
                    if row.sequence <= current[2][-1].sequence:
                        partial = True
                current[2].append(row)
            except ValueError:
                partial = True
        else:partial=True
        if len(groups)>512 or current and len(current[2])>4096:return ParserResult(status='UNSUPPORTED')
    if target.arguments and (len(groups)!=1 or groups[0][0]!=target.arguments[0]):return ParserResult(status='INVALID')
    # Actions and order only. Operands, object-groups, counters and remarks
    # are not proof of equivalent filtering semantics.
    rows = tuple(ACLRow(name=n, kind=k, entries=tuple(e)) for n,k,e in groups)
    return _result({'ordered_entries':rows, **({'acl_identity':rows[0].name} if target.arguments else {})} if rows else {},
                   partial=partial or any(not row.entries for row in rows))

def parse_webauth(target,body):
    # Documented status form, not the CIS's older platform-dependent syntax.
    lines=body.splitlines()
    if not lines or lines[0].strip()!='IP admission status:':return ParserResult(status='UNSUPPORTED')
    rows=[];seen=set(); current=None; partial=False
    def flush():
        if current is not None: rows.append(WebAuthMapRow(**current))
    for raw in lines[1:]:
        line=raw.strip()
        if m:=re.fullmatch(rf'Parameter Map:\s*({_NAME})',line):
            flush(); name=m[1]
            if len(rows) >= 512: return ParserResult(status='UNSUPPORTED')
            if name in seen:return ParserResult(status='INVALID')
            seen.add(name);current={'ordinal':len(rows)+1,'kind':'unknown','text_present':None}
        elif current is not None and line=='Banner not configured' and current['kind']=='unknown':
            current['kind']='not_configured';current['text_present']=False
        elif current is not None and (m:=re.fullmatch(r'Type:\s*(text|file)',line)) and current['kind']=='unknown':current['kind']=m[1]
        elif current is not None and (m:=re.fullmatch(r'Banner\s+(.+)',line)) and current['kind'] in ('text','file'):
            # Never persist content. Nonempty text on this line is only a witness.
            if m[1].strip(' \t\"'):current['text_present']=True
        elif current is not None and current['kind'] in ('text','file') and re.fullmatch(
                r'(?:Html|Length|File(?: status| mod time| needs re-cached)?|Cache(?: len| time| access)?)\s+.+', line):
            continue
        elif line:partial=True
    flush()
    if len(rows)>512:return ParserResult(status='UNSUPPORTED')
    # Even a nonempty preview cannot establish effective parameter-map binding.
    return _result({'webauth_maps':tuple(rows)} if rows else {},
                   partial=partial or any(row.text_present is None for row in rows))
