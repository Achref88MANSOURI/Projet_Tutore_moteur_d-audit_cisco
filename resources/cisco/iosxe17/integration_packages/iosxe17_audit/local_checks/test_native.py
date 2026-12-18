"""Independent unit tests, runnable without the GitHub repository."""
import sys
from pathlib import Path
from copy import deepcopy
from collections import Counter
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'overlay'))
from audit.rules import xe17 as x
from audit.catalog.xe17_loader import CISIOSXE17Catalog

class TestRules(unittest.TestCase):
    def setUp(self):
        self.raw={'system':{'management':{'http':{'enabled':True,'authentication':'local','authentication_setting':'configured','max_connections':2,'max_connections_setting':'configured','timeout_idle_seconds':600,'timeout_policy_setting':'configured'},'https':{'enabled':False},'ssh':{'timeout_seconds':60}},'aaa':{'local_users':[{'credential_configured':True,'credential_type':'secret:9'}]},'logging':{'login_success_logging':True,'login_failure_logging':True},'config_archive':{'config_logging':{'enabled':True}}}}
        self.covered={n:True for n in ('xe17_http_server','xe17_http_secure_server','xe17_http_authentication','xe17_http_max_connections','xe17_http_timeout_policy','xe17_webauth','local_users','aaa_enabled','aaa_login','ssh_timeout_effective','xe17_login_on-success','xe17_login_on-failure','xe17_archive_logging')}
    def facts(self,complete=True,trusted=True):return x.Facts(self.raw,trusted,complete,self.covered)
    def http(self):return self.raw['system']['management']['http']
    def log(self):return self.raw['system']['logging']
    def test_catalog(self):
        c=CISIOSXE17Catalog();self.assertEqual(len(c.controls),84);self.assertEqual(Counter(v['strategy'] for v in c.controls),{'manual':33,'shared':44,'native':7})
    def test_profile(self):
        c=CISIOSXE17Catalog();self.assertEqual(len(c.controls_for_profile(1)),75);self.assertEqual(len(c.controls_for_profile(2,include_lower=False)),9)
    def test_id_mapping(self):
        c=CISIOSXE17Catalog();self.assertEqual(c.control('1.1.4')['legacy_id'],'1.1.6');self.assertEqual(c.control('1.2.8')['legacy_id'],'1.2.9');self.assertIsNone(c.control('1.1.5')['legacy_id'])
    def test_http_limit(self):
        for n,want in [(1,'PASS'),(2,'PASS'),(3,'FAIL'),(16,'FAIL'),(0,'NEEDS_REVIEW'),(True,'NEEDS_REVIEW')]:
            self.http()['max_connections']=n;self.assertEqual(x.http_connections(self.facts()).status,want)
    def test_http_gap(self):
        self.covered['xe17_http_max_connections']=False;self.assertEqual(x.http_connections(self.facts()).status,'NEEDS_REVIEW')
    def test_http_missing_coverage(self):
        del self.covered['xe17_http_max_connections'];self.assertEqual(x.http_connections(self.facts()).status,'NEEDS_REVIEW')
    def test_http_reset(self):
        self.http()['max_connections_setting']='reset';self.assertEqual(x.http_connections(self.facts()).status,'NEEDS_REVIEW')
    def test_http_disabled(self):
        self.http()['enabled']=False
        for fn in (x.http_auth,x.http_connections,x.http_idle,x.webauth):self.assertEqual(fn(self.facts()).status,'PASS')
    def test_partial_disabled(self):
        self.http()['enabled']=False;self.assertEqual(x.http_idle(self.facts(complete=False)).status,'NEEDS_REVIEW')
    def test_unknown_service(self):
        self.http()['enabled']=None;self.assertEqual(x.http_connections(self.facts()).status,'NEEDS_REVIEW')
    def test_idle(self):
        for n,want in [(1,'PASS'),(600,'PASS'),(601,'FAIL'),(0,'NEEDS_REVIEW')]:
            self.http()['timeout_idle_seconds']=n;self.assertEqual(x.http_idle(self.facts()).status,want)
    def test_local_auth(self):self.assertEqual(x.http_auth(self.facts()).status,'PASS')
    def test_enable_auth(self):
        self.http()['authentication']='enable';self.assertEqual(x.http_auth(self.facts()).status,'FAIL')
    def test_no_local_users(self):
        self.raw['system']['aaa']['local_users']=[];self.assertEqual(x.http_auth(self.facts()).status,'NEEDS_REVIEW')
    def test_local_nopassword(self):
        self.raw['system']['aaa']['local_users'][0]['nopassword']=True;self.assertEqual(x.http_auth(self.facts()).status,'NEEDS_REVIEW')
    def test_aaa_reference(self):
        self.http().update(authentication='aaa',authentication_method_list='HTTP-ADMIN');self.raw['system']['aaa'].update(enabled=True,authentication_method_lists=[{'name':'HTTP-ADMIN','service':'login','privilege_level':None}]);self.assertEqual(x.http_auth(self.facts(),lambda i,m:x.verdict(True,'test predicate')).status,'PASS')
        self.http()['authentication_method_list']='ABSENT';self.assertEqual(x.http_auth(self.facts(),lambda i,m:x.verdict(True,'test predicate')).status,'NEEDS_REVIEW')
    def test_aaa_disabled(self):
        self.http()['authentication']='aaa';self.raw['system']['aaa']['enabled']=False;self.assertEqual(x.http_auth(self.facts()).status,'FAIL')
    def test_banner(self):
        self.http().update(webauth_banner_kind='text',webauth_banner_text_present=True);self.assertEqual(x.webauth(self.facts()).status,'PASS')
        self.http()['webauth_banner_kind']='file';self.assertEqual(x.webauth(self.facts()).status,'NEEDS_REVIEW')
    def test_modern_map(self):
        self.http()['webauth_parameter_maps']=[{'name':'global','banner_kind':'text','banner_text_present':True}];self.assertEqual(x.webauth(self.facts()).status,'NEEDS_REVIEW')
    def test_ssh_boundary(self):
        for n,want in [(1,'PASS'),(60,'PASS'),(61,'FAIL'),(120,'FAIL'),(121,'NEEDS_REVIEW'),(0,'NEEDS_REVIEW')]:
            self.raw['system']['management']['ssh']['timeout_seconds']=n;self.assertEqual(x.ssh_timeout(self.facts()).status,want)
    def test_ssh_gap(self):
        self.covered['ssh_timeout_effective']=False;self.assertEqual(x.ssh_timeout(self.facts()).status,'NEEDS_REVIEW')
    def test_archive_ambiguity(self):self.assertEqual(x.archive_logging(self.facts()).status,'NEEDS_REVIEW')
    def test_login_logging(self):
        self.assertEqual(x.login_logging(self.facts()).status,'PASS');self.log()['login_failure_logging']=False;self.assertEqual(x.login_logging(self.facts()).status,'FAIL')
    def test_login_unknown(self):
        del self.log()['login_failure_logging'];self.assertEqual(x.login_logging(self.facts()).status,'NEEDS_REVIEW')
    def test_login_zero(self):
        self.log()['login_success_logging_every']=0;self.assertEqual(x.login_logging(self.facts()).status,'NEEDS_REVIEW')
    def test_untrusted(self):
        for fn in x.EVALUATORS.values():self.assertEqual(fn(self.facts(trusted=False)).status,'NEEDS_REVIEW')
    def test_all_registry(self):
        c=CISIOSXE17Catalog();self.assertEqual(set(x.EVALUATORS),{v['predicate'] for v in c.controls if v['strategy']=='native'})

if __name__=='__main__':unittest.main()
