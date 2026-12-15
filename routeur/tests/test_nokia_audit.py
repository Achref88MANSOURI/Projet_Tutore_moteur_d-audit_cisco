import copy,json,unittest,tempfile,subprocess,sys
from pathlib import Path
from nokia.core import ROOT,normalize_bytes,lookup
from nokia.audit import audit_normalized,RULES,load_catalog

def fixture():
 c={'system':{'login-control':{'idle-timeout':'5','ssh':{'inbound-max-sessions':3,'outbound-max-sessions':3}},'security':{'telnet-server':False,'ftp-server':False,'user-params':{'attempts':{'count':3,'lockout':15},'local-user':{'password':{'hashing':'sha2-pbkdf2','minimum-change':8,'complexity-rules':{'minimum-length':15,'required':dict.fromkeys(['lowercase','uppercase','numeric','special-character'],1)}},'user':[{'user-name':'u','snmp':{'authentication':{'authentication-protocol':'hmac-sha2-256'}}}]}}},'time':{'ntp':{'admin-state':'enable','server':[{'ip-address':'192.0.2.10','router-instance':'Base'}]}}},'log':{'syslog':[{'syslog-name':'a','address':'192.0.2.1','timestamp-format':'millisecond'},{'syslog-name':'b','address':'192.0.2.2','timestamp-format':'millisecond'}],'log-id':[{'name':'a','admin-state':'enable','destination':{'syslog':'a'}},{'name':'b','admin-state':'enable','destination':{'syslog':'b'}}]},'router':[{'router-name':'Base','autonomous-system':64512,'interface':[{'interface-name':'system','ipv4':{'primary':{'address':'192.0.2.3','prefix-length':32},'allow-directed-broadcasts':False}},{'interface-name':'WAN','ipv4':{'allow-directed-broadcasts':False},'ipv6':{'address':[{'ipv6-address':'2001:db8::1','prefix-length':64}]}}],'ipv6':{'router-advertisement':{'interface':[{'ip-int-name':'WAN','current-hop-limit':64}]}},'msdp':{'active-source-limit':10,'peer':[{'ip-address':'192.0.2.4'}]},'bgp':{'group':[{'group-name':'e','peer-as':64513,'enforce-first-as':True,'ttl-security':255},{'group-name':'i','peer-as':64512,'local-address':'192.0.2.3'}],'neighbor':[{'ip-address':'192.0.2.5','group':'e'},{'ip-address':'192.0.2.6','group':'i'}]}}],'service':{'vpls':[{'service-name':'v','fdb':{'table':{'size':500}}}]}}

 s=c['system']; sec=s['security']; u=sec['user-params']; r=c['router'][0]; log=c['log']; v=c['service']['vpls'][0]
 sec['telnet6-server']=False
 s['login-control']['pre-login-message']={'message':'Authorized access only'}
 u['authentication-order']={'order':['radius','local']}
 u['local-user']['user'][0]['access']={'console':True}
 sec['aaa']={'remote-servers':{'radius':{'server':[{'index':1,'address':'192.0.2.50'},{'index':2,'address':'192.0.2.51'}]}}}
 sec['ssh']={k+'-mac-list-v2':{'mac':[{'index':1,'name':'hmac-sha2-256'}]} for k in ('client','server')}
 s['transmission-profile']=[{'name':'ocsp-t'}]
 sec['pki']={'ca-profile':[{'ca-profile-name':'ca','ocsp':{'responder-url':'https://ocsp.example.invalid','transmission-profile':'ocsp-t'}}]}
 sec['cpm-filter']={'ip-filter':{'admin-state':'enable','entry':[{'entry-id':10,'match':{'protocol':'icmp','fragment':'true'},'action':{'drop':[None]}}]}}
 for l in log['log-id']:l.update(source={'main':True,'security':True,'change':True},**{'time-format':'utc'})
 ntp=s['time']['ntp'];ntp['authentication-check']=True;ntp['authentication-key']=[{'key-id':1,'key':'test-only-ntp-secret','type':'message-digest'}];ntp['server'][0]['key-id']=1
 r['msdp']['local-address']='192.0.2.3';r['msdp']['peer'][0]['authentication-key']='test-only-msdp-secret'
 r['ldp']={'tcp-session-parameters':{'authentication-key':'test-only-ldp-secret'},
           'interface-parameters':{'interface':[{'interface-name':'WAN','ipv4':{'local-lsr-id':{'interface-name':'system'}}}]}}
 r['mpls']={'shortcut-local-ttl-propagate':False,'shortcut-transit-ttl-propagate':False}
 r['rsvp']={'msg-pacing':{'max-burst':200,'period':200}}
 r['bgp']['group'][0].update(family={'ipv4':True,'ipv6':True},**{'prefix-limit':[{'family':k,'maximum':500,'log-only':False} for k in ('ipv4','ipv6')]})
 for prot in ('igmp','mld'):r[prot]={'interface':[{'ip-interface-name':'WAN','maximum-number-groups':200,'maximum-number-group-sources':400}]}
 r['pim']={'spt-switchover':[{'ip-prefix':'239.4.4.0/24','threshold':'infinity'}]}
 v['igmp-snooping']={'admin-state':'enable'};v['mld-snooping']={'admin-state':'enable'}
 r['interface'][1]['ingress']={'filter':{'ip':'test'}}
 c['filter']={'log':[{'log-id':101}],'ip-filter':[{'filter-name':'test','entry':[{'entry-id':10,'action':{'drop':[None]},'log':101}]}]}
 return c

V13_IDS = frozenset({
    760, 763, 764, 765, 768, 769, 770, 771, 772, 773, 775, 778, 779, 780,
    781, 782, 784, 785, 788, 791, 794, 825, 827, 830, 831, 832, 834, 841,
    849, 854, 856, 857, 858, 860, 874, 878, 882, 890, 891, 898, 899, 902,
})

def run(c):
 n=normalize_bytes(json.dumps({ROOT:c}).encode());a=audit_normalized(n)
 return n,{int(r['id'][4:]):r for r in a['results'] if r['id'].startswith('CFG-') and int(r['id'][4:]) in V13_IDS}

def setpath(c,p,v):
 for k in p[:-1]:c=c[k]
 c[p[-1]]=v

class Audit(unittest.TestCase):
 def test_all_rules_pass_observed(self):
  n,r=run(fixture());self.assertEqual(set(r),V13_IDS);self.assertEqual({k:x['status'] for k,x in r.items()},{k:'PASS' for k in V13_IDS})
  for x in r.values():
   self.assertEqual(x['stig_status'],'NOT_EVALUATED')
   for ch in x['checks']:
    for p in ch['evidence']:self.assertEqual(lookup(n,p)['status'],'present',p)
 def test_empty(self):
  _, findings=run({})
  outcomes={key:row['status'] for key,row in findings.items()}
  mandatory={760,763,764,765,769,770,771,772,773,775,781,784,785,788,794,841,891}
  self.assertEqual({key for key,status in outcomes.items() if status=='FAIL'},mandatory)
  self.assertEqual(outcomes[768],'PASS')
  self.assertEqual(outcomes[782],'NEEDS_REVIEW')
  self.assertEqual(set(outcomes)-mandatory-{768,782},{key for key,status in outcomes.items() if status=='NOT_APPLICABLE'})
 def test_catalog(self):self.assertEqual(len(load_catalog()),132)
 def test_mutations(self):
  u=['system','security','user-params'];pw=u+['local-user','password'];lc=['system','login-control'];b=['router',0,'bgp','group']; cases=[(760,lc+['ssh','inbound-max-sessions'],4,'FAIL'),(763,u+['attempts','lockout'],10,'FAIL'),(770,pw+['complexity-rules','minimum-length'],14,'FAIL'),(771,pw+['complexity-rules','required','numeric'],0,'NEEDS_REVIEW'),(772,pw+['minimum-change'],7,'FAIL'),(773,pw+['hashing'],'bcrypt','FAIL'),(775,lc+['idle-timeout'],'6','FAIL'),(768,['system','security','ftp-server'],True,'FAIL'),(780,u+['local-user','user',0,'snmp','authentication','authentication-protocol'],'hmac-md5-96','FAIL'),(779,['log','syslog',0,'timestamp-format'],False,'NEEDS_REVIEW'),(788,['log','syslog',1,'address'],'192.0.2.1','FAIL'),(794,['system','time','ntp','admin-state'],'disable','FAIL'),(834,['router',0,'msdp','active-source-limit'],0,'FAIL'),(849,['router',0,'ipv6','router-advertisement','interface',0,'current-hop-limit'],31,'FAIL'),(825,['service','vpls',0,'fdb','table','size'],0,'NEEDS_REVIEW'),(827,b+[0,'enforce-first-as'],False,'FAIL'),(830,b+[1,'local-address'],'192.0.2.99','FAIL'),(890,b+[0,'ttl-security'],0,'NEEDS_REVIEW'),(902,['router',0,'interface',1,'ipv4','allow-directed-broadcasts'],True,'FAIL'),(899,['router',0,'interface',1,'ipv6','address',0,'ipv6-address'],'fec0::1','FAIL')]
  for k,p,v,expected in cases:
   with self.subTest(rule=k):
    c=fixture();setpath(c,p,v);self.assertEqual(run(c)[1][k]['status'],expected)
 def test_neighbor_override(self):
  c=fixture();c['router'][0]['bgp']['neighbor'][0]['enforce-first-as']=False;self.assertEqual(run(c)[1][827]['status'],'FAIL')
 def test_groups_block(self):
  c=fixture();c['apply-groups']=['x'];self.assertTrue(all(x['status']=='NEEDS_REVIEW' for x in run(c)[1].values()))
 def test_duplicate_group(self):
  c=fixture();c['router'][0]['bgp']['group'].append(copy.deepcopy(c['router'][0]['bgp']['group'][0]));self.assertEqual(run(c)[1][827]['status'],'NEEDS_REVIEW')
 def test_cli(self):
  with tempfile.TemporaryDirectory() as tmp:
   p=Path(tmp);src=p/'in.json';src.write_text(json.dumps({ROOT:fixture()}));out=p/'audit.json';norm=p/'norm.json'
   proc=subprocess.run([sys.executable,'-m','nokia.audit',str(src),'-o',str(out),'--normalized-output',str(norm)],capture_output=True);self.assertEqual(proc.returncode,0,proc.stderr);self.assertEqual(len(json.loads(out.read_text())['results']),len(RULES));self.assertIn('native',json.loads(norm.read_text()))
