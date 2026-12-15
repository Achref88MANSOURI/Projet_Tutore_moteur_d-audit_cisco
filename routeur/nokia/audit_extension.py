"""Configuration-only predicates using qualified SR OS 25.7 resolution."""
EXTRA_RULES={
764:('management','Pre-login banner','nonempty configured pre-login message; approved wording/display not evaluated','system-login-control'),
765:('management','Audit event streams','enabled log policy with main/security/change and a configured destination','log'),
778:('management','UTC log format','observed log policies use UTC (stricter configuration subset)','log'),
781:('management','NTP authentication configuration','authentication check enabled and observed server key references resolved; FIPS not evaluated','system-time'),
784:('management','Remote audit logging','at least one enabled security/main/change log bound to valid remote Syslog target','log'),
785:('management','AAA redundancy configuration','at least two distinct RADIUS/TACACS IP servers on primary method; LDAP and availability not evaluated','system-security-aaa; system-security-user-parameters'),
831:('control','MSDP source address','observed effective peer source matches configured system/loopback IPv4','router-msdp; router'),
832:('control','LDP link source','configured or default link transport source resolves to a loopback in its routing instance','router-ldp; router'),
854:('data','MPLS TTL propagation','local and transit TTL propagation disabled for observed MPLS and LDP shortcuts','router-mpls; router-ldp'),
856:('control','BGP prefix limits','observed eBGP IPv4/IPv6 enabled families have finite enforced limits; adequacy not evaluated','router-bgp; svc-vprn'),
860:('control','RSVP pacing','observed RSVP pacing with valid parameters or explicit refresh reduction on the observed active interfaces; sizing not evaluated','router-rsvp'),
874:('control','MSDP authentication','observed peer authentication-key nonempty; algorithm/operation not evaluated','router-msdp'),
878:('control','LDP authentication prerequisite','observed peer transport overrides and global TCP authentication credential; targeted coverage and FIPS not evaluated','router-ldp'),
769:('management','Local console account count','one observed console-capable local account; emergency role not evaluated','system-security-user-parameters'),
782:('management','SSH MAC lists','observed client and server MAC lists restricted to HMAC-SHA2-256/512; FIPS validation not evaluated','system-security-ssh'),
791:('management','OCSP configuration','observed responder and resolved transmission-profile; cache not evaluated','system-security-pki; system'),
841:('control','CPM filter configuration','observed enabled filter with entries; authorization and rule semantics not evaluated','system-security-cpm'),
891:('control','Fragmented ICMP first-rule filter','first IPv4 CPM entry unconditionally drops fragmented ICMP; other paths not evaluated','system-security-cpm'),
898:('data','Explicit drop logging references','observed applied IPv4/IPv6 filters have explicit drop entries referencing a defined filter log; default actions outside scope','filter'),
857:('control','IGMP/MLD interface limits','observed interfaces have positive group and group-source limits; DR role not evaluated','router-igmp; router-mld'),
858:('control','PIM SPT threshold','observed prefix threshold positive or infinity; ASM coverage not evaluated','router-pim'),
882:('data','VPLS multicast snooping','both IGMP and MLD explicitly enabled (strict dual-stack subset)','svc-vpls'),
}

def extend(root, findings, normalized, bindings):
 from .audit import MISSING,P,member,locate,items,testval,intcheck,boolcheck,validint,unknown,pointer
 from .protocol_resolution import (ROUTER_REFERENCE, authentication_choice, confirmed_target, cpm_fragment_policy, filter_attachments, ldp_sources,
                                   msdp_peers, ntp_authentication, vpls_targeted_peers)
 from .resolution import (Resolved, absence, address, check as resolved_check, effective, inherited, interface_sources,
                          loopback_source, not_applicable, read, reference_to, rows)
 import ipaddress
 redacted = {fact['path'] for fact in normalized['facts'] if fact['type'] == 'redacted'}
 keychains = rows(root, P, ('system','security','keychains','keychain'))
 def add(k,x): findings[k].append(x)
 def result(ok,ev,expected,observed=None):
  return {'status':'NEEDS_REVIEW' if ok is None else 'PASS' if ok else 'FAIL',
          'evidence':ev,'expected':expected,'observed':observed,
          'reason':None if ok is not False else 'Required configuration criterion is not satisfied'}
 def check(d,p,path,valid,pred,expected):return testval(d,p,path,valid,pred,expected)
 def enum(d,p,path,expected,allowed):return check(d,p,path,lambda v:isinstance(v,str) and v in allowed,lambda v:v==expected,expected)
 def ip(v,version=None):
  try:return isinstance(v,str) and (version is None or ipaddress.ip_address(v).version==version) and bool(ipaddress.ip_address(v))
  except ValueError:return False
 add(764,testval(root,P,('system','login-control','pre-login-message','message'),
                 lambda v:isinstance(v,str),lambda v:bool(v.strip()),'nonempty message',required=True))
 logs=items(root,P,('log','log-id'))
 for d,p in logs:add(778,enum(d,p,('time-format',),'utc',('utc','local')))
 goodlogs=[]
 for d,p in logs:
  source=member(d,'source');dest=member(d,'destination');state=member(d,'admin-state')
  if state=='enable' and all(member(source,k) is True for k in ('main','security','change')) and isinstance(dest,dict) and dest:
   goodlogs.append(pointer(p))
 add(765,result(True,goodlogs,'enabled log with all three streams and destination') if goodlogs else
     absence(P,'log/log-id','An enabled audit log with required streams and destination'))
 bound=list(dict.fromkeys(pointer(p) for ref, paths in bindings if ref.status == 'RESOLVED' for p in ref.paths + paths))
 remote_log = (result(True if bound else None,bound,'bound remote Syslog')
               if bound or any(ref.status in ('INVALID','AMBIGUOUS') for ref,_ in bindings) else
               absence(P,'log/log-id/destination/syslog','At least one enabled bound remote Syslog destination'))
 remote_log['references'] = [ref.public() for ref, _ in bindings]
 add(784,remote_log)
 u=('system','security','user-params')
 ordered = effective(read(root,P,u+('authentication-order','order'),
                          valid=lambda v:isinstance(v,list) and all(x in ('radius','tacplus','ldap','local') for x in v)),
                     default='system/security/user-params/authentication-order/order')
 order,order_paths = ordered.value, [pointer(p) for p in ordered.paths]
 if ordered.status != 'RESOLVED':
  add(785,resolved_check(ordered,'Qualified AAA authentication order'))
 elif order and order[0] in ('radius','tacplus','ldap'):
  servers=items(root,P,('system','security','aaa','remote-servers',order[0],'server'))
  addresses={str(ipaddress.ip_address(member(d,'address'))) for d,p in servers if ip(member(d,'address'))}
  enough = len(addresses)>=2
  qualified = None if any(not ip(member(d,'address')) for d,p in servers) and not enough else enough
  add(785,dict(result(qualified,order_paths+[pointer(p) for d,p in servers],'>=2 distinct configured IP servers',len(addresses)),
               authentication_order=ordered.public()|{'effective_value':order}))
 else:add(785,result(False,order_paths,'remote authentication first',order))
 ntp,np=locate(root,P,('system','time','ntp'))
 if isinstance(ntp,dict):
  add(781,boolcheck(ntp,np,('authentication-check',),True,required=True))
  auth = list(ntp_authentication(root, P, ntp, np, redacted))
  findings[781].extend(auth or [absence(np,'server','At least one authenticated NTP source',paths=(np,))])
 for d,p in items(root,P,('service','vpls')):
  for k in ('igmp-snooping','mld-snooping'):
   add(882,testval(d,p,(k,'admin-state'),lambda v:v in ('enable','disable'),lambda v:v=='enable',
                  'Snooping enabled for the audited VPLS family',required=True))
 vpls_peers = list(vpls_targeted_peers(root,P))
 base_ldp = None
 for d,p in items(root,P,('router',))+items(root,P,('service','vprn')):
  interfaces = list(interface_sources(d,p))
  ttl_leaves = ('shortcut-local-ttl-propagate','shortcut-transit-ttl-propagate')
  for protocol in ('mpls','ldp'):
   settings,pp=locate(d,p,(protocol,))
   if isinstance(settings,dict) and (protocol=='mpls' or any(
    member(settings,leaf) is not MISSING for leaf in (*ttl_leaves,'ldp-shortcut')
   )):
    for leaf in ttl_leaves:add(854,boolcheck(settings,pp,(leaf,),False))
  r,rp=locate(d,p,('rsvp',))
  if isinstance(r,dict):
   pacing,pp=locate(r,rp,('msg-pacing',))
   pacing_checks = [intcheck(pacing,pp,(key,),100,1000,lambda v:True,'100–1000; pacing configured')
                    for key in ('max-burst','period')] if isinstance(pacing,dict) else []
   if pacing_checks and all(item['status']=='PASS' for item in pacing_checks):
    findings[860].extend(pacing_checks)
   else:
    active = [item for item in rows(r,rp,('interface',))
              if read(*item,('admin-state',)).value != 'disable']
    alternatives = []
    for interface in active:
     state = read(*interface,('admin-state',))
     reduced = read(*interface,('refresh-reduction',),valid=lambda v:isinstance(v,dict))
     if state.value=='enable' and reduced.status=='RESOLVED':
      alternatives.append(result(True,[pointer(state.paths[0]),pointer(reduced.paths[0])],
                                 'Explicit RSVP refresh reduction on active interface'))
    if active and len(alternatives)==len(active):
     findings[860].extend(alternatives)
    else:
     findings[860].extend(pacing_checks or [absence(rp,'msg-pacing','Message pacing or refresh reduction required',
                                                  paths=(rp,))])
  l,lp=locate(d,p,('ldp',))
  if isinstance(l,dict):
   if member(d,'router-name')=='Base':
    base_ldp = l,lp,interfaces
   sources = list(ldp_sources(l,lp,interfaces))
   findings[832].extend(sources or [unknown('LDP enabled without qualified link/targeted-session inventory')])
   tcp = read(l,lp,('tcp-session-parameters',))
   if tcp.status == 'RESOLVED':
    global_scope = (tcp.value,tcp.paths[0])
    peers = rows(*global_scope,('peer-transport',))
    for peer in peers:
     add(878,authentication_choice([peer,global_scope],redacted,keychains,keychain_precedence=True))
    if not peers:
     add(878,authentication_choice([global_scope],redacted,keychains,keychain_precedence=True))
  for chain in msdp_peers(d,p):
   source = inherited(chain,('local-address',),valid=lambda value:ip(value,4),reference=ROUTER_REFERENCE)
   add(831,loopback_source(effective(source,required=True),interfaces,version=4))
   add(874,authentication_choice(chain,redacted,keychains))
 for target in vpls_peers:
  if base_ldp is None:
   for key, expected in ((832,'LDP source for the configured VPLS SDP'),
                         (878,'LDP credential for the configured VPLS SDP')):
    add(key,absence(P,'router/ldp',expected,paths=target.paths))
   continue
  ldp,lp,interfaces = base_ldp
  if target.status != 'RESOLVED':
   for key in (832,878):add(key,resolved_check(effective(target,required=True),'Valid SDP far-end address'))
   continue
  tcp = read(ldp,lp,('tcp-session-parameters',),valid=lambda v:isinstance(v,dict))
  if tcp.status == 'UNKNOWN':
   add(878,absence(lp,'tcp-session-parameters','Credential for targeted LDP',paths=target.paths))
  elif tcp.status == 'RESOLVED':
   global_scope = tcp.value,tcp.paths[0]
   matches = [entry for entry in rows(*global_scope,('peer-transport',))
              if address(read(*entry,('ip-address',)).value) == address(target.value)]
   if len(matches)>1:
    add(878,unknown('Duplicate TCP transport overrides for targeted LDP'))
   else:
    item = authentication_choice(matches+[global_scope],redacted,keychains,keychain_precedence=True)
    item['evidence'] = list(dict.fromkeys(item['evidence']+[pointer(p) for p in target.paths]))
    add(878,item)
  else:
   add(878,resolved_check(tcp,'Qualified targeted LDP credentials'))
  targeted_config = read(ldp,lp,('targeted-session',))
  if targeted_config.status == 'UNKNOWN':
   implicit = Resolved('targeted-session/transport-address',pointer(lp),'RESOLVED','YANG_DEFAULT',
                       'system',target.paths,'Default local transport for SDP-driven targeted LDP',
                       'https://documentation.nokia.com/sr/25-7/7750-sr/books/services-overview/service-entities.html')
   add(832,loopback_source(implicit,interfaces,version=address(target.value).version,allow_interface=True))
  else:
   add(832,unknown('Configured targeted LDP override requires peer/template qualification'))
 # Additional schema-qualified predicates. Configuration subset, not operational proof.
 for direction in ('server','client'):
  macs=items(root,P,('system','security','ssh',direction+'-mac-list-v2','mac'))
  if not macs:
   add(782,unknown(f'{direction} SSH MAC algorithms depend on the effective default list and device FIPS mode'))
  for d,p in macs:
   allowed=('hmac-sha2-512','hmac-sha2-256','hmac-sha1','hmac-sha1-96','hmac-md5','hmac-md5-96','hmac-ripemd160','hmac-ripemd160-openssh-com')
   add(782,check(d,p,('name',),lambda v:isinstance(v,str) and v in allowed,lambda v:v in allowed[:2],'HMAC-SHA2-256/512'))
 # A local console-capable account is a candidate for emergency access, not proof of its assigned role.
 users=items(root,P,('system','security','user-params','local-user','user'))
 console=[];uncertain=False
 for d,p in users:
  flags=[read(d,p,('access',k),valid=lambda v:type(v) is bool) for k in ('console','console-port-cli')]
  if any(x.value is True for x in flags):console.append(pointer(p))
  elif any(x.status in ('INVALID','AMBIGUOUS') for x in flags):uncertain=True
 if users:add(769,result(None if uncertain and len(console)<=1 else len(console)==1,console,'one observed console-capable local account; role not established',len(console)))
 # PKI configuration prerequisite; a cache cannot be observed from configuration.
 profiles=items(root,P,('system','transmission-profile'))
 for d,p in items(root,P,('system','security','pki','ca-profile')):
  ocsp,op=locate(d,p,('ocsp',))
  if not isinstance(ocsp,dict):
   value = effective(read(d,p,('ocsp',),valid=lambda v:isinstance(v,dict)),required=True)
   add(791,resolved_check(value,'CA profile with an OCSP configuration'));continue
  url,up=locate(ocsp,op,('responder-url',));ref,rp=locate(ocsp,op,('transmission-profile',))
  link = reference_to(read(ocsp,op,('transmission-profile',)),profiles,'name')
  if isinstance(url,str) and url.strip() and link.status == 'RESOLVED':
   add(791,result(True,[pointer(up), *(pointer(path) for path in link.paths)],'configured OCSP responder and resolved transmission profile'))
  else:
   if link.status != 'RESOLVED':
    add(791,resolved_check(confirmed_target(effective(link,required=True)),'Required OCSP transmission profile'))
   if not isinstance(url,str) or not url.strip():
    add(791,testval(ocsp,op,('responder-url',),lambda v:isinstance(v,str),lambda v:bool(v.strip()),
                    'Required OCSP responder URL',required=True))
 # CPM protection configuration and restricted first-rule subset for fragmented ICMP.
 cpm,cp=locate(root,P,('system','security','cpm-filter'))
 if isinstance(cpm,dict):
  add(891,cpm_fragment_policy(cpm,cp))
  for family in ('ip-filter','ipv6-filter','mac-filter'):
   f,fp=locate(cpm,cp,(family,))
   if isinstance(f,dict):
    state=member(f,'admin-state');entries=items(f,fp,('entry',))
    add(841,result(True if state=='enable' and entries else False if state=='disable' else None,[pointer(fp)],'enabled CPM filter with entries; policy semantics not evaluated'))
 # Explicit deny-entry logging subset on observed routed interfaces.
 flogs=items(root,P,('filter','log'))
 for fam in ('ip-filter','ipv6-filter'):
  attached = filter_attachments(root,P,fam)
  filters = items(root,P,('filter',fam))
  names = {read(f,fp,('filter-name',)).value for f,fp in filters
           if isinstance(read(f,fp,('filter-name',)).value,str)}
  for missing in attached.keys()-names:
   add(898,absence(P,fam,'Defined filter for observed attachment',paths=tuple(attached[missing])))
  for f,fp in filters:
   name = read(f,fp,('filter-name',)).value
   for e,ep in items(f,fp,('entry',)):
    a=member(e,'action')
    if isinstance(a,dict) and member(a,'drop')==[None]:
     link = confirmed_target(reference_to(effective(read(e,ep,('log',)),required=True),flogs,'log-id'))
     ports = attached.get(name,()) if isinstance(name,str) else ()
     paths = (ep,) + link.paths + tuple(ports)
     status = link.status if ports else 'ABSENT_CONFIRMED'
     reason = link.reason if ports else 'Explicit drop filter has no observed supported interface or SAP attachment'
     add(898,resolved_check(Resolved('filter/drop/log',pointer(ep),status,
                                    'DERIVED' if status=='RESOLVED' else 'UNKNOWN',
                                    status=='RESOLVED',paths,reason),
                            'Explicit drop with a qualified log on an applied filter',bool))
 # Additional protocol-specific observed parameters, Base only where model verified.
 for d,p in items(root,P,('router',)):
  for prot in ('igmp','mld'):
   for i,ipath in items(d,p,(prot,'interface')):
    for leaf,hi in [('maximum-number-groups',16000),('maximum-number-group-sources',32000)]:add(857,intcheck(i,ipath,(leaf,),1,hi,lambda v:True,'finite interface limit',required=True))
  pim = read(d,p,('pim',),valid=lambda v:isinstance(v,dict))
  switchover = items(d,p,('pim','spt-switchover'))
  if pim.status == 'RESOLVED' and not switchover:
   add(858,unknown('PIM configured; deployment role and ASM usage require qualification'))
  elif pim.status in ('INVALID','AMBIGUOUS'):
   add(858,resolved_check(pim,'Qualified PIM configuration'))
  for x,xp in switchover:
   add(858,check(x,xp,('threshold',),lambda v:v=='infinity' or validint(v,1,4294967294),lambda v:True,'positive threshold or infinity on observed prefix'))
