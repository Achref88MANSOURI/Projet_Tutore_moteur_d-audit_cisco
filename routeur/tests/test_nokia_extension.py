import unittest
from test_nokia_audit import fixture,run,setpath
from nokia.audit_extension import EXTRA_RULES

class ExtensionTests(unittest.TestCase):
 def test_each_extension_mutation(self):
  s=['system','security']; r=['router',0]; v=['service','vpls',0]; l=['log','log-id']; u=s+['user-params']; cases=[
   (764,['system','login-control','pre-login-message','message'],'','FAIL'),
   (765,l,[], 'NEEDS_REVIEW'),(778,l+[0,'time-format'],'local','FAIL'),
   (781,['system','time','ntp','authentication-check'],False,'FAIL'),(784,l,[],'NEEDS_REVIEW'),
   (785,u+['authentication-order','order'],['local'],'FAIL'),
   (831,r+['msdp','local-address'],'192.0.2.99','FAIL'),(832,r+['interface',0,'ipv4','primary','address'],'invalid','NEEDS_REVIEW'),
   (854,r+['mpls','shortcut-local-ttl-propagate'],True,'FAIL'),(856,r+['bgp','group',0,'prefix-limit',0,'log-only'],True,'FAIL'),
   (860,r+['rsvp','msg-pacing','period'],0,'NEEDS_REVIEW'),(874,r+['msdp','peer',0,'authentication-key'],'','FAIL'),
   (878,r+['ldp','tcp-session-parameters','authentication-key'],'','FAIL'),
   (769,u+['local-user','user'],[{'user-name':'a','access':{'console':True}},{'user-name':'b','access':{'console':True}}],'FAIL'),
   (782,s+['ssh','server-mac-list-v2','mac',0,'name'],'hmac-md5','FAIL'),
   (791,s+['pki','ca-profile',0,'ocsp','transmission-profile'],'missing','NEEDS_REVIEW'),
   (841,s+['cpm-filter','ip-filter','admin-state'],'disable','FAIL'),
   (891,s+['cpm-filter','ip-filter','entry',0,'action'],{'accept':[None]},'FAIL'),
   (898,['filter','ip-filter',0,'entry',0,'log'],999,'NEEDS_REVIEW'),
   (857,r+['igmp','interface',0,'maximum-number-groups'],0,'NEEDS_REVIEW'),
   (858,r+['pim','spt-switchover',0,'threshold'],0,'NEEDS_REVIEW'),
   (882,v+['igmp-snooping','admin-state'],'disable','FAIL')]
  self.assertEqual({c[0] for c in cases},set(EXTRA_RULES))
  for k,p,value,expected in cases:
   with self.subTest(rule=k):
    c=fixture();setpath(c,p,value);self.assertEqual(run(c)[1][k]['status'],expected)
