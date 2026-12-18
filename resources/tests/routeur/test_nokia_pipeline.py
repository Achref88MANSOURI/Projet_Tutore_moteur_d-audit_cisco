import json, unittest, subprocess, sys, tempfile, pathlib, random
from nokia import normalize_bytes, normalize_file, lookup, ConfigError, find_facts, find_entities, observed_value
from nokia.core import ROOT, pointer
ROOTDIR=(pathlib.Path(__file__).resolve().parents[3] / 'routeur')

def run(conf):return normalize_bytes(json.dumps({ROOT:conf},ensure_ascii=False).encode())
class Native(unittest.TestCase):
    def test_all_planes_fixture(self):
        r=normalize_file(ROOTDIR/'../resources/tests/routeur/nokia_fixtures/router_all_planes.json')
        self.assertEqual(r['common']['management']['identity']['hostname']['value'],'LAB-PE1')
        self.assertFalse(r['common']['management']['telnet_enabled']['value'])
        self.assertEqual(r['common']['control']['routing_instances'][0]['autonomous_system']['value'],64512)
        self.assertEqual(r['common']['data']['interfaces'][1]['ipv4_primary']['prefix_length']['value'],30)
        self.assertEqual(r['common']['data']['services'][0]['name']['value'],'CUSTOMER')
        self.assertEqual(r['common']['data']['filters'][0]['name']['value'],'WAN-IN')
        self.assertIn('management',r['domain_counts']);self.assertIn('control',r['domain_counts']);self.assertIn('data',r['domain_counts'])
        self.assertEqual(r['native'][ROOT]['future-feature']['arbitrary-leaf'],'preserved')
    def test_additional_objects(self):
        a=normalize_file(ROOTDIR/'../resources/tests/routeur/nokia_fixtures/router_all_planes.json')['common']['additional']
        expected={'users':1,'aaa_servers':1,'snmp_communities':1,'syslog_servers':1,'log_policies':1,'static_routes':1,'routing_protocols':2,'service_interfaces':1,'service_access_points':2,'sdp':1,'routing_policies':1,'prefix_lists':1,'qos_policies':1,'ipsec_policies':1,'ipsec_transforms':1,'security_filters':1}
        for k,n in expected.items():self.assertEqual(len(a['objects'][k]),n,k)
        self.assertEqual(a['references'][0]['status'],'observed_target')
    def test_lossless_nonsecret(self):
        c={'future-module':{'a':[{'a':True,'b':False,'c':None,'d':0,'e':'0','f':[None]},{}],'empty':[],'float':2.5},'nokia-conf:unknown':{'x':'é','y':'/','z':'~'}}
        r=run(c);self.assertEqual(r['native'],{ROOT:c})
        for f in r['facts']:
            q=lookup(r,f['path']);self.assertEqual(q['status'],'present');self.assertEqual(q['value'],f['value'])
    def test_rfc7951_empty(self):
        r=run({'future':{'empty':[None]}});self.assertEqual(lookup(r,'/'+ROOT+'/future/empty')['value'],[None]);self.assertEqual(r['facts'][0]['type'],'null')
    def test_pointer_escape(self):
        r=run({'a/b':{'x~y':3,'123':4}});self.assertEqual(lookup(r,'/'+ROOT+'/a~1b/x~0y')['value'],3);self.assertEqual(find_facts(r,'a/b/123')[0]['value'],4)
        with self.assertRaises(ValueError):lookup(r,'/'+ROOT+'/a~2b')
    def test_order_and_repeatability(self):
        b=b'{"nokia-conf:configure":{"x":[3,2,1]}}'; self.assertEqual(normalize_bytes(b),normalize_bytes(b));self.assertEqual(normalize_bytes(b)['native'][ROOT]['x'],[3,2,1])
    def test_utf8_bom(self):self.assertEqual(normalize_bytes(b'\xef\xbb\xbf{"nokia-conf:configure":{"system":{"name":"R1"}}}')['common']['management']['identity']['hostname']['value'],'R1')
    def test_bgp_reference(self):
        r=normalize_file(ROOTDIR/'../resources/tests/routeur/nokia_fixtures/router_all_planes.json');refs=r['common']['references']; self.assertEqual([x['status'] for x in refs],['observed_target','observed_target'])
        self.assertTrue(all(lookup(r,x['source'])['status']=='present' for x in refs))
    def test_ref_not_observed_not_fail(self):
        r=run({'router':[{'router-name':'Base','interface':[{'interface-name':'X','port':'missing'}]}]});self.assertEqual(r['common']['references'][0]['status'],'target_not_observed')
    def test_duplicate_identity(self):
        r=run({'port':[{'port-id':'1/1/1'},{'port-id':'1/1/1'}],'router':[{'router-name':'Base','interface':[{'interface-name':'X','port':'1/1/1'}]}]});self.assertIn('DUPLICATE_LIST_IDENTITY',[d['code'] for d in r['diagnostics']]);self.assertEqual(r['common']['references'][0]['status'],'ambiguous')
    def test_qualified_paths(self):
        r=run({'nokia-conf:system':{'nokia-conf:name':'R1','nokia-conf:security':{'nokia-conf:ssh':{'nokia-conf:server-admin-state':'enable'}}}})
        h=r['common']['management']['identity']['hostname'];self.assertEqual(h['value'],'R1');self.assertEqual(lookup(r,h['source'])['value'],'R1')
        s=r['common']['management']['ssh']['enabled'];self.assertTrue(s['value']);self.assertEqual(lookup(r,s['source'])['value'],'enable')
    def test_namespace_alias_conflict(self):
        r=run({'system':{'name':'A','nokia-conf:name':'B'}});self.assertIsNone(r['common']['management']['identity']['hostname']['value']);self.assertIn('AMBIGUOUS_NAMESPACE_ALIAS',[x['code'] for x in r['diagnostics']])
    def test_foreign_namespace(self):
        r=run({'foreign:system':{'name':'other'}});self.assertIsNone(r['common']['management']['identity']['hostname']['value']);self.assertEqual(r['facts'][0]['schema_path'],'foreign:system/name')
    def test_group_inheritance(self):
        r=run({'apply-groups':['g'],'groups':{'group':[{'name':'g','system':{'name':'G'}}]}});self.assertIn('GROUP_INHERITANCE_UNRESOLVED',[d['code'] for d in r['diagnostics']]);self.assertEqual(find_facts(r,include_templates=False)[0]['scope'],'configuration_export');self.assertFalse(r['limitations']['inheritance_resolved']);self.assertIsNone(r['common']['management']['identity']['hostname']['value'])
        self.assertTrue(any(f['scope']=='group_template' for f in find_facts(r,include_templates=True)))
    def test_default_not_filled(self):
        r=run({'system':{'security':{'ssh':{}}}});self.assertIsNone(r['common']['management']['ssh']['enabled']['value']);self.assertTrue(all(not d['applied'] for d in r['documented_defaults']));self.assertEqual(observed_value(r,'system/security/ssh/server-admin-state')['status'],'unknown')
    def test_default_match_not_origin(self):
        r=run({'system':{'security':{'ssh':{'server-admin-state':'enable'}}}});f=find_facts(r,'system/security/ssh/server-admin-state')[0];self.assertTrue(f['matches_documented_default']);self.assertEqual(f['origin'],'unknown');self.assertEqual(f['effective_status'],'unqualified')
    def test_bad_typed_value_retained(self):
        r=run({'system':{'security':{'ssh':{'server-admin-state':'weird'}}}});self.assertIsNone(r['common']['management']['ssh']['enabled']['value']);self.assertEqual(r['native'][ROOT]['system']['security']['ssh']['server-admin-state'],'weird');self.assertEqual(find_facts(r,'system/security/ssh/server-admin-state')[0]['semantic_validation'],'invalid_or_unsupported')
    def test_boolean_not_integer(self):
        r=run({'router':[{'router-name':'Base','autonomous-system':True}]});self.assertIsNone(r['common']['control']['routing_instances'][0]['autonomous_system']['value'])
    def test_wrong_collection_shape(self):
        r=run({'router':{'router-name':'Base'}});self.assertIn('EXPECTED_LIST_SHAPE',[d['code'] for d in r['diagnostics']]);self.assertEqual(r['native'][ROOT]['router'],{'router-name':'Base'})
    def test_valid_lists_no_false_shape_diagnostic(self):
        r=normalize_file(ROOTDIR/'../resources/tests/routeur/nokia_fixtures/router_all_planes.json')
        self.assertNotIn('EXPECTED_LIST_SHAPE',[d['code'] for d in r['diagnostics']])
        self.assertNotIn('EXPECTED_LIST_ENTRY_OBJECT',[d['code'] for d in r['diagnostics']])
    def test_wrong_list_entry(self):
        r=run({'router':[1]});self.assertIn('EXPECTED_LIST_ENTRY_OBJECT',[d['code'] for d in r['diagnostics']]);self.assertEqual(r['native'][ROOT]['router'],[1])
    def test_sensitive_values(self):
        r=normalize_file(ROOTDIR/'../resources/tests/routeur/nokia_fixtures/router_all_planes.json');serialized=json.dumps(r);self.assertNotIn('SYNTHETIC_',serialized)
        self.assertFalse(r['common']['management']['ssh']['permit_empty_passwords']['value']);self.assertTrue(r['common']['additional']['objects']['users'][0]['password_material_present'])
    def test_ntp_key_preserve_context(self):
        r=run({'system':{'time':{'ntp':{'authentication-key':[{'key-id':1,'key':'HIDDEN','algorithm':'md5'}]}}}});v=r['native'][ROOT]['system']['time']['ntp']['authentication-key'][0];self.assertEqual(v['key-id'],1);self.assertEqual(v['algorithm'],'md5');self.assertTrue(v['key']['$redacted']);self.assertNotIn('HIDDEN',json.dumps(r))
    def test_model_sensitive_md5_cak_ppk(self):
        c={'router':[{'ospf':[{'area':[{'interface':[{'message-digest-key':[{'md5':'LEAK-A'}]}]}]}]}], 'macsec':{'connectivity-association':[{'static-cak':{'pre-shared-key':{'cak':'LEAK-B'}}}]},'ipsec':{'ppk-list':[{'ppk':[{'value':{'ascii':'LEAK-C'}}]}]}}
        self.assertNotIn('LEAK-',json.dumps(run(c)))
    def test_pem_redaction(self):self.assertNotIn('PRIVATE KEY',json.dumps(run({'other':{'text':'-----BEGIN RSA PRIVATE KEY-----x'}})))
    def test_entity_queries(self):
        r=normalize_file(ROOTDIR/'../resources/tests/routeur/nokia_fixtures/router_all_planes.json'); ent=find_entities(r,'router/interface',identity={'interface-name':'WAN'});self.assertEqual(len(ent),1); q=observed_value(r,'router/interface/ipv4/primary/address',within=ent[0]['source']);self.assertEqual(q['value'],'198.51.100.1');self.assertEqual(observed_value(r,'router/interface/ipv4/primary/address')['status'],'ambiguous')
    def test_redacted_query(self):
        r=run({'system':{'security':{'user-params':{'local-user':{'user':[{'user-name':'A','password':'secret'}]}}}}}); self.assertEqual(observed_value(r,'system/security/user-params/local-user/user/password')['status'],'redacted')
    def test_ospf3_identity(self):
        r=run({'router':[{'router-name':'Base','ospf3':[{'ospf-instance':1,'admin-state':'enable'}]}]});self.assertEqual(r['common']['control']['routing_instances'][0]['ospf3'][0]['instance']['value'],1)
    def test_release_unknown(self):
        r=run({});self.assertIsNone(r['source']['observed_release']);self.assertEqual(r['source']['completeness'],'unknown')
    def test_json_nonfinite(self):
        for val in ['NaN','Infinity','-Infinity','1e9999']:
            with self.subTest(val=val),self.assertRaises(ConfigError):normalize_bytes(('{"nokia-conf:configure":{"x":'+val+'}}').encode())
    def test_duplicate_member(self):
        with self.assertRaises(ConfigError):normalize_bytes(b'{"nokia-conf:configure":{"x":1,"x":2}}')
    def test_invalid_inputs(self):
        for val in [b'',b'{}',b'{"nokia-conf:configure":[]}',b'{"nokia-state:state":{}}',b'{"nokia-conf:configure":{},"nokia-state:state":{}}',b'{"nokia-conf:configure":{',b'\xff',b'configure { }']:
            with self.subTest(val=val),self.assertRaises(ConfigError):normalize_bytes(val)
    def test_deep(self):
        with self.assertRaises(ConfigError):normalize_bytes(('{"nokia-conf:configure":'+('['*200)+'0'+(']'*200)+'}').encode())
    def test_structural_depth(self):
        c={}; cur=c
        for i in range(105):cur['x']={};cur=cur['x']
        with self.assertRaises(ConfigError):run(c)
    def test_document_example_reconstructed(self):
        # Independently transcribed small structure from Nokia docs, not a full device export.
        r=run({'router':[{'router-name':'Base','bgp':{'connect-retry':90,'local-preference':250,'add-paths':{'ipv4':{'receive':True}}}}]});self.assertEqual(observed_value(r,'router/bgp/connect-retry')['value'],90);self.assertEqual(observed_value(r,'router/bgp/add-paths/ipv4/receive')['value'],True)
    def test_unknown_tree_randomized(self):
        rng=random.Random(123)
        def tree(d):
            if d==0:return rng.choice([None,False,True,0,7,'x'])
            return {f'x{i}':tree(d-1) for i in range(3)} if rng.randrange(2) else [tree(d-1) for _ in range(3)]
        for i in range(40):
            c={'custom':tree(4)};r=run(c);self.assertEqual(r['native'],{ROOT:c});self.assertTrue(all(lookup(r,f['path'])['value']==f['value'] for f in r['facts']))
    def test_cli_one_input(self):
        p=subprocess.run([sys.executable,'-m','nokia',str(ROOTDIR/'../resources/tests/routeur/nokia_fixtures/router_all_planes.json')],cwd=ROOTDIR,capture_output=True,text=True);self.assertEqual(p.returncode,0,p.stderr);self.assertEqual(json.loads(p.stdout)['schema_version'],'1.0.0')
    def test_cli_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'x.json';p.write_text('{"nokia-conf:configure":{}}');r=subprocess.run([sys.executable,'-m','nokia',str(p),'-o',str(p)],cwd=ROOTDIR,capture_output=True);self.assertEqual(r.returncode,2);self.assertEqual(p.read_text(),'{"nokia-conf:configure":{}}')
if __name__=='__main__':unittest.main()
