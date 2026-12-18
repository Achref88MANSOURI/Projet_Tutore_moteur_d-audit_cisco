"""V1.1 static subcriteria; absence and effective state remain unqualified.
No external data or CLI parsing. Rules refer to observed native JSON only.
"""
EXTRA_RULES={
764:('management','Pre-login banner','nonempty configured pre-login message; approved wording/display not evaluated','system-login-control'),
765:('management','Audit event streams','enabled log policy with main/security/change and a configured destination','log'),
778:('management','UTC log format','observed log policies use UTC (stricter configuration subset)','log'),
781:('management','NTP authentication configuration','authentication check enabled and observed server key references resolved; FIPS not evaluated','system-time'),
784:('management','Remote audit logging','at least one enabled security/main/change log bound to valid remote Syslog target','log'),
785:('management','AAA redundancy configuration','at least two distinct RADIUS/TACACS IP servers on primary method; LDAP and availability not evaluated','system-security-aaa; system-security-user-parameters'),
831:('control','MSDP source address','observed effective peer source matches configured system/loopback IPv4','router-msdp; router'),
832:('control','LDP system source prerequisite','configured system IPv4 address for observed LDP; source overrides not evaluated','router-ldp; router'),
854:('data','MPLS TTL propagation','both local and transit shortcut TTL propagation disabled','router-mpls'),
856:('control','BGP prefix limits','observed eBGP IPv4/IPv6 enabled families have finite enforced limits; adequacy not evaluated','router-bgp; svc-vprn'),
860:('control','RSVP pacing','observed RSVP pacing presence and valid max-burst/period; sizing not evaluated','router-rsvp'),
874:('control','MSDP authentication','observed peer authentication-key nonempty; algorithm/operation not evaluated','router-msdp'),
878:('control','LDP authentication prerequisite','observed global TCP authentication key nonempty; targeted overrides/FIPS not evaluated','router-ldp'),
769:('management','Local console account count','one observed console-capable local account; emergency role not evaluated','system-security-user-parameters'),
782:('management','SSH MAC lists','observed client and server MAC lists restricted to HMAC-SHA2-256/512; FIPS validation not evaluated','system-security-ssh'),
791:('management','OCSP configuration','observed responder and resolved transmission-profile; cache not evaluated','system-security-pki; system'),
841:('control','CPM filter configuration','observed enabled filter with entries; authorization and rule semantics not evaluated','system-security-cpm'),
891:('control','Fragmented ICMP first-rule filter','first IPv4 CPM entry unconditionally drops fragmented ICMP; other paths not evaluated','system-security-cpm'),
898:('data','Explicit drop logging references','observed IPv4/IPv6 drop entries reference defined filter log; defaults and attachment not evaluated','filter'),
857:('control','IGMP/MLD interface limits','observed interfaces have positive group and group-source limits; DR role not evaluated','router-igmp; router-mld'),
858:('control','PIM SPT threshold','observed prefix threshold positive or infinity; ASM coverage not evaluated','router-pim'),
882:('data','VPLS multicast snooping','both IGMP and MLD explicitly enabled (strict dual-stack subset)','svc-vpls'),
}

def extend(root, findings, normalized):
 from .audit import MISSING,P,member,locate,items,testval,intcheck,boolcheck,validint,unknown,pointer
 import ipaddress
 def add(k,x): findings[k].append(x)
 def result(ok,ev,expected,observed=None):return {'status':'NEEDS_REVIEW' if ok is None else 'PASS' if ok else 'FAIL','evidence':ev,'expected':expected,'observed':observed}
 def check(d,p,path,valid,pred,expected):return testval(d,p,path,valid,pred,expected)
 def enum(d,p,path,expected,allowed):return check(d,p,path,lambda v:isinstance(v,str) and v in allowed,lambda v:v==expected,expected)
 def ip(v,version=None):
  try:return isinstance(v,str) and (version is None or ipaddress.ip_address(v).version==version) and bool(ipaddress.ip_address(v))
  except ValueError:return False
 def effective(chain,path):
  for o,p in chain:
   v,q=locate(o,p,path)
   if v is not MISSING:return v,q
  return MISSING,chain[0][1]
 def effcheck(chain,path,valid,pred,exp):
  v,q=effective(chain,path);good=valid(v);return result(pred(v) if good else None,[pointer(q)] if good else [],exp,v if good else None)
 def secret(d,p,path):
  v,q=locate(d,p,path)
  if isinstance(v,dict) and v.get('$redacted') is True and type(v.get('nonempty_in_export')) is bool and any(f['path']==pointer(q) and f['type']=='redacted' for f in normalized['facts']):return result(v['nonempty_in_export'],[pointer(q)],'nonempty secret',v['nonempty_in_export'])
  return unknown('Secret presence not qualified')
 add(764,check(root,P,('system','login-control','pre-login-message','message'),lambda v:isinstance(v,str),lambda v:bool(v.strip()),'nonempty message'))
 logs=items(root,P,('log','log-id')); targets=items(root,P,('log','syslog'))
 for d,p in logs:add(778,enum(d,p,('time-format',),'utc',('utc','local')))
 goodlogs=[]; bound=[]
 for d,p in logs:
  source=member(d,'source');dest=member(d,'destination');state=member(d,'admin-state')
  if state=='enable' and all(member(source,k) is True for k in ('main','security','change')) and isinstance(dest,dict) and dest:
   goodlogs.append(pointer(p));ref=member(dest,'syslog');matches=[(t,tp) for t,tp in targets if isinstance(ref,str) and member(t,'syslog-name')==ref and ip(member(t,'address'))]
   if len(matches)==1:bound.extend([pointer(p),pointer(matches[0][1])])
 add(765,result(True if goodlogs else None,goodlogs,'enabled log with all three streams and destination'))
 add(784,result(True if bound else None,bound,'bound remote Syslog'))
 u=('system','security','user-params');order,op=locate(root,P,u+('authentication-order','order'))
 if isinstance(order,list) and order and order[0] in ('radius','tacplus'):
  servers=items(root,P,('system','security','aaa','remote-servers',order[0],'server'))
  addresses={str(ipaddress.ip_address(member(d,'address'))) for d,p in servers if ip(member(d,'address'))}
  add(785,result(True if len(addresses)>=2 else None,[pointer(op)]+[pointer(p) for d,p in servers],'>=2 distinct configured IP servers',len(addresses)))
 elif isinstance(order,list) and order and order[0]=='local':add(785,result(False,[pointer(op)],'remote authentication first','local'))
 ntp,np=locate(root,P,('system','time','ntp'))
 if isinstance(ntp,dict):
  add(781,boolcheck(ntp,np,('authentication-check',),True))
  keys=items(ntp,np,('authentication-key',));chains=items(root,P,('system','security','keychains','keychain'))
  for d,p in items(ntp,np,('server',)):
   kid=member(d,'key-id');cn=member(d,'authentication-keychain')
   matches=[(k,kp) for k,kp in keys if kid is not MISSING and member(k,'key-id')==kid]
   if len(matches)==1:add(781,secret(*matches[0],('key',)))
   elif isinstance(cn,str) and len([k for k,kp in chains if member(k,'keychain-name')==cn])==1:add(781,unknown('Keychain contents/algorithm not evaluated'))
   else:add(781,unknown('Server authentication reference unresolved'))
  if not items(ntp,np,('server',)):add(781,unknown('No observed NTP server'))
 for d,p in items(root,P,('service','vpls')):
  for k in ('igmp-snooping','mld-snooping'):add(882,enum(d,p,(k,'admin-state'),'enable',('enable','disable')))
 for d,p in items(root,P,('router',))+items(root,P,('service','vprn')):
  loops=set()
  for it,q in items(d,p,('interface',)):
   if member(it,'interface-name')=='system' or member(it,'loopback')==[None]:
    a,_=locate(it,q,('ipv4','primary','address'))
    if ip(a,4):loops.add(a)
  m,mp=locate(d,p,('mpls',))
  if isinstance(m,dict):
   for k in ('shortcut-local-ttl-propagate','shortcut-transit-ttl-propagate'):add(854,boolcheck(m,mp,(k,),False))
  r,rp=locate(d,p,('rsvp',))
  if isinstance(r,dict):
   pacing,pp=locate(r,rp,('msg-pacing',))
   if isinstance(pacing,dict):
    for k in ('max-burst','period'):add(860,intcheck(pacing,pp,(k,),100,1000,lambda v:True,'100–1000; pacing configured'))
   else:add(860,unknown('Pacing absent; refresh reduction alternative not evaluated'))
  l,lp=locate(d,p,('ldp',))
  if isinstance(l,dict):
   system=[(it,q) for it,q in items(d,p,('interface',)) if member(it,'interface-name')=='system' and ip(locate(it,q,('ipv4','primary','address'))[0],4)]
   add(832,result(True if len(system)==1 else None,[pointer(q) for it,q in system],'system IPv4 configured',len(system)))
   add(878,secret(l,lp,('tcp-session-parameters','authentication-key')))
  ms,mp=locate(d,p,('msdp',))
  if isinstance(ms,dict):
   peers=[[(v,vp),(ms,mp)] for v,vp in items(ms,mp,('peer',))]
   for g,gp in items(ms,mp,('group',)):peers.extend([[(v,vp),(g,gp),(ms,mp)] for v,vp in items(g,gp,('peer',))])
   for chain in peers:
    add(831,effcheck(chain,('local-address',),lambda v:ip(v,4) and bool(loops),lambda v:v in loops,'configured loopback source'))
    add(874,secret(*chain[0],('authentication-key',)))
  b,bp=locate(d,p,('bgp',))
  if not isinstance(b,dict):continue
  groups=items(b,bp,('group',))
  if any(member(g,'dynamic-neighbor') is not MISSING for g,gp in groups) or member(d,'confederation') is not MISSING:add(856,unknown('Dynamic neighbors/confederation unresolved'))
  for peer,pp in items(b,bp,('neighbor',)):
   group=member(peer,'group');gs=[(g,gp) for g,gp in groups if isinstance(group,str) and member(g,'group-name')==group]
   if len(gs)!=1:add(856,unknown('Group unresolved'));continue
   chain=[(peer,pp)]+gs+[(b,bp)];remote,_=effective(chain,('peer-as',));local,_=effective(chain,('local-as','as-number'))
   if local is MISSING:local=member(d,'autonomous-system')
   if not validint(local,1,4294967295) or not validint(remote,1,4294967295):add(856,unknown('AS relationship unresolved'));continue
   if local==remote:continue
   # Resolve each family separately, never treat a limit for one family as another.
   fam,_=effective(chain,('family',));enabled=[k for k in ('ipv4','ipv6') if member(fam,k) is True]
   if not enabled:add(856,unknown('IPv4/IPv6 family not explicitly resolved'));continue
   if any(type(member(fam,k)) is not bool for k in ('ipv4','ipv6')):add(856,unknown('One or more address families not explicitly resolved'))
   for family in enabled:
    for o,q in chain[:2]:
     candidates=[(v,vp) for v,vp in items(o,q,('prefix-limit',)) if member(v,'family')==family]
     if len(candidates)>1:add(856,unknown('Duplicate family limit'));break
     if candidates:
      v,vp=candidates[0];add(856,intcheck(v,vp,('maximum',),1,4294967295,lambda x:True,'positive maximum'));add(856,boolcheck(v,vp,('log-only',),False));break
    else:add(856,unknown('No observed family limit'))
 # Additional schema-qualified predicates. Configuration subset, not operational proof.
 for direction in ('server','client'):
  macs=items(root,P,('system','security','ssh',direction+'-mac-list-v2','mac'))
  if not macs:add(782,unknown(direction+' MAC list not observed'))
  for d,p in macs:
   allowed=('hmac-sha2-512','hmac-sha2-256','hmac-sha1','hmac-sha1-96','hmac-md5','hmac-md5-96','hmac-ripemd160','hmac-ripemd160-openssh-com')
   add(782,check(d,p,('name',),lambda v:isinstance(v,str) and v in allowed,lambda v:v in allowed[:2],'HMAC-SHA2-256/512'))
 # A local console-capable account is a candidate for emergency access, not proof of its assigned role.
 users=items(root,P,('system','security','user-params','local-user','user'))
 console=[];uncertain=False
 for d,p in users:
  flags=[member(member(d,'access'),k) for k in ('console','console-port-cli','ssh-cli','telnet-cli','bluetooth')]
  if any(x is True for x in flags):console.append(pointer(p))
  elif not all(x is False for x in flags):uncertain=True
 if users:add(769,result(False if len(console)>1 else True if len(console)==1 and not uncertain else None,console,'one observed console-capable local account; role not established',len(console)))
 # PKI configuration prerequisite; a cache cannot be observed from configuration.
 profiles=items(root,P,('system','transmission-profile'))
 for d,p in items(root,P,('system','security','pki','ca-profile')):
  ocsp,op=locate(d,p,('ocsp',))
  if not isinstance(ocsp,dict):add(791,unknown('OCSP configuration not observed'));continue
  url,up=locate(ocsp,op,('responder-url',));ref,rp=locate(ocsp,op,('transmission-profile',))
  if isinstance(url,str) and url.strip() and isinstance(ref,str) and len([1 for x,xp in profiles if member(x,'name')==ref])==1:
   add(791,result(True,[pointer(up),pointer(rp)],'configured OCSP responder and resolved transmission profile'))
  else:add(791,unknown('OCSP responder or reference not qualified'))
 # CPM protection configuration and restricted first-rule subset for fragmented ICMP.
 cpm,cp=locate(root,P,('system','security','cpm-filter'))
 if isinstance(cpm,dict):
  for family in ('ip-filter','ipv6-filter','mac-filter'):
   f,fp=locate(cpm,cp,(family,))
   if isinstance(f,dict):
    state=member(f,'admin-state');entries=items(f,fp,('entry',))
    add(841,result(True if state=='enable' and entries else False if state=='disable' else None,[pointer(fp)],'enabled CPM filter with entries; policy semantics not evaluated'))
  f,fp=locate(cpm,cp,('ip-filter',));entries=items(f,fp,('entry',))
  if isinstance(f,dict) and member(f,'admin-state')=='enable' and entries and all(validint(member(x,'entry-id'),1,4294967295) for x,xp in entries):
   ids=[member(x,'entry-id') for x,xp in entries]
   if len(ids)==len(set(ids)):
    x,xp=min(entries,key=lambda z:member(z[0],'entry-id'));m=member(x,'match');act=member(x,'action')
    keys={k.removeprefix('nokia-conf:') for k in m} if isinstance(m,dict) else set()
    if keys=={'protocol','fragment'} and member(m,'protocol') in ('icmp',1,'1') and member(m,'fragment')=='true' and isinstance(act,dict) and len(act)==1:
     if member(act,'drop')==[None]:add(891,result(True,[pointer(xp)],'first CPM entry drops all IPv4 fragmented ICMP'))
     elif member(act,'accept')==[None]:add(891,result(False,[pointer(xp)],'first CPM entry must not accept fragmented ICMP'))
 # Explicit deny-entry logging subset; default drops and filter attachment remain outside scope.
 flogs=items(root,P,('filter','log'))
 for fam in ('ip-filter','ipv6-filter'):
  for f,fp in items(root,P,('filter',fam)):
   for e,ep in items(f,fp,('entry',)):
    a=member(e,'action')
    if isinstance(a,dict) and member(a,'drop')==[None]:
     ref,q=locate(e,ep,('log',));matches=[(x,xp) for x,xp in flogs if ref is not MISSING and member(x,'log-id')==ref]
     add(898,result(True if len(matches)==1 else None,[pointer(ep)]+[pointer(xp) for x,xp in matches],'explicit drop references defined filter log'))
 # Additional protocol-specific observed parameters, Base only where model verified.
 for d,p in items(root,P,('router',)):
  for prot in ('igmp','mld'):
   for i,ipath in items(d,p,(prot,'interface')):
    for leaf,hi in [('maximum-number-groups',16000),('maximum-number-group-sources',32000)]:add(857,intcheck(i,ipath,(leaf,),1,hi,lambda v:True,'finite interface limit'))
  for x,xp in items(d,p,('pim','spt-switchover')):
   add(858,check(x,xp,('threshold',),lambda v:v=='infinity' or validint(v,1,4294967294),lambda v:True,'positive threshold or infinity on observed prefix'))
