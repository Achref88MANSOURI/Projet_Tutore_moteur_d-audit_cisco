"""Independent, synthetic regression oracles. No authenticated device captures."""
import pytest
from huawei import parse_huawei, normalize_huawei
from huawei.projection import build_projection
from huawei.catalog import RULES

KW=dict(platform='NetEngine 8000 M8',release='V800R023C00SPC500',export_kind='include-default')
def run(body,**kw):
    return normalize_huawei(parse_huawei(body,**(KW|kw)),validate_common=False)
def one(d,k):
    return next(f for f in d.facts if f.key==k)

def test_observed_release_mismatch():
    d=run('!Software Version V800R024C10SPC500\nsysname LAB\nreturn')
    assert d.parsed.observed_release=='V800R024C10SPC500'
    assert not d.parsed.platform_qualified
    assert one(d,'hostname').state=='unresolved'
    assert build_projection(d.parsed,d.facts) is None

def test_offline_ancestor():
    # The R023 guide establishes the offline marker for all/inactive exports.
    d=run('*interface LoopBack1\n ip address 192.0.2.1 32\nreturn', export_kind='all')
    assert one(d,'interface').state=='offline'
    assert one(d,'ipv4').origin=='offline_marker'
    assert build_projection(d.parsed,d.facts) is None

def test_tilde_remains_unresolved():
    d=run('~ssh server rsa-key min-length 3072\nreturn')
    assert one(d,'ssh_rsa_min').state=='unresolved'
    assert not d.effective_facts

def test_ambiguous_marker_indent():
    d=run('interface LoopBack0\n~ ip address 192.0.2.1 32\nreturn')
    assert any(x.startswith('MARKER_INDENT_AMBIGUOUS:') for x in d.issues)
    assert build_projection(d.parsed,d.facts) is None

def test_group_isolation():
    d=run('command group G\ninterface LoopBack0\n ip address 192.0.2.1 32\nend-group\nsysname OUTSIDE\napply-command-group G\nreturn')
    assert not any(f.key=='interface' for f in d.facts)
    assert one(d,'hostname').value=='OUTSIDE'
    assert one(d,'group_reference').value=={'target_line':1}
    assert one(d,'group_reference').state=='unresolved'
    assert d.inheritance_status=='unresolved'
    assert build_projection(d.parsed,d.facts) is None

def test_group_without_delimiter():
    d=run('command group G\nsysname INSIDE\n#\nsysname AMBIGUOUS\nreturn')
    assert not any(f.key=='hostname' for f in d.facts)
    assert any(x.startswith('GROUP_BOUNDARY_UNVERIFIED:') for x in d.issues)
    assert build_projection(d.parsed,d.facts) is None

def test_malformed_group_does_not_leak():
    d=run('command group SECRET_SENTINEL EXTRA\nsysname SECRET_SENTINEL\nreturn')
    assert not any(f.key=='hostname' for f in d.facts)
    assert 'SECRET_SENTINEL' not in d.model_dump_json()

def test_multiline_fail_closed():
    d=run('header login information %\nsysname SECRET_SENTINEL\n%\nreturn')
    assert not any(f.key=='hostname' for f in d.facts)
    assert 'SECRET_SENTINEL' not in d.model_dump_json()
    assert build_projection(d.parsed,d.facts) is None

def test_direct_effective_only_when_complete_claim_and_echo():
    d=run('<LAB>display current-configuration include-default\n#\nsysname LAB\nreturn',declared_complete=True)
    assert d.effective_status=='direct_configuration_only'
    assert d.effective_facts[0].key=='hostname' and d.effective_facts[0].state=='effective'
    assert not run('sysname LAB\nreturn',declared_complete=True).effective_facts
    assert not run('<LAB>display current-configuration include-default\nsysname LAB\nunknown\nreturn',declared_complete=True).effective_facts

def test_aaa_schemes_and_refs():
    d=run('aaa\n authentication-scheme AUTH\n  authentication-mode local radius\n authorization-scheme AUTHZ\n accounting-scheme ACCT\n domain ADMIN\n  authentication-scheme AUTH\n  authorization-scheme AUTHZ\n  accounting-scheme ACCT\n#\nreturn')
    assert one(d,'aaa_auth_modes').value=={'modes':['local','radius']}
    assert one(d,'domain_auth_reference').state=='unresolved' # candidate syntax not upgraded
    assert one(d,'domain_auth_reference').lines==(7,2)

def test_radius_tacacs_secrets():
    d=run('radius-server group RAD\n radius-server authentication 192.0.2.1 1812\n radius-server shared-key cipher SECRET_SENTINEL\n#\nhwtacacs-server template TAC\n hwtacacs-server authentication 192.0.2.2\n hwtacacs-server shared-key cipher SECRET_SENTINEL\nreturn')
    assert one(d,'radius_auth').value=={'address':'192.0.2.1','port':1812}
    assert one(d,'radius_secret').value=={'credential_directive_present':True}
    assert one(d,'tacacs_secret').state=='unresolved'
    assert 'SECRET_SENTINEL' not in d.model_dump_json()

def test_dhcp_and_vrrp():
    d=run('ip pool POOL server\n gateway 192.0.2.1 255.255.255.0\n section 0 192.0.2.10 192.0.2.20\n server identifier ip 192.0.2.1\n remote-backup-profile PROFILE\n#\nremote-backup-service SERVICE\n peer 192.0.2.2 source 192.0.2.1 port 10000\n#\nremote-backup-profile PROFILE\n service-type dhcp-server\n backup-id 1 remote-backup-service SERVICE\n peer-backup hot\n#\ninterface Vlanif 100\n vrrp vrid 1 virtual-ip 192.0.2.254\n vrrp vrid 1 priority 200\n vrrp vrid 1 preempt-mode timer delay 600\n dhcp server enable\nreturn')
    assert one(d,'dhcp_gateway').value=={'address':'192.0.2.1','prefix_length':24}
    assert one(d,'dhcp_range').value=={'id':0,'start':'192.0.2.10','end':'192.0.2.20'}
    assert one(d,'backup_profile_ref_reference').state=='declared'
    assert one(d,'backup_id_reference').state=='declared'
    assert one(d,'vrrp_preempt').value=={'id':1,'seconds':600}
    assert one(d,'dhcp_server').value is True

def test_vrrp_keyed_conflict():
    d=run('interface Vlanif100\n vrrp vrid 1 priority 200\n vrrp vrid 2 priority 100\n vrrp vrid 1 priority 150\nreturn')
    assert [f.state for f in d.facts if f.key=='vrrp_priority']==['conflict','declared','conflict']

@pytest.mark.parametrize('text',[
 'radius-server group RAD\n radius-server authentication 192.0.2.1 65536\nreturn',
 'ip pool POOL server\n section 0 192.0.2.20 192.0.2.10\nreturn',
 'interface Vlanif100\n vrrp vrid 256 virtual-ip 192.0.2.254\nreturn',
 'interface Vlanif100\n vrrp vrid 1 priority 999\nreturn',
 'interface GigabitEthernet0/1/0\n port default vlan 4095\nreturn',
])
def test_bad_new_arguments(text):
    assert any(x.startswith('INVALID_ARGUMENT:') for x in run(text).issues)

def test_vlan_ref_and_mapping():
    d=run('vlan 100\n#\ninterface GigabitEthernet0/1/0\n portswitch\n port link-type access\n port default vlan 100\nreturn')
    assert one(d,'access_vlan_reference').state=='declared'
    assert build_projection(d.parsed,d.facts)['interfaces'][0]['switchport_access_vlan']==100

def test_portswitch_conflict():
    d=run('interface GigabitEthernet0/1/0\n portswitch\n undo portswitch\n port link-type access\nreturn')
    assert one(d,'portswitch').state=='conflict'
    assert 'switchport_mode' not in build_projection(d.parsed,d.facts)['interfaces'][0]

def test_isis_and_routing_policy_candidates():
    d=run('isis 1\n network-entity 49.0001.0000.0000.0001.00\n is-level level-2\n#\ninterface LoopBack0\n isis enable 1\n isis circuit-type p2p\n#\nroute-policy RP permit node 10\n if-match ip-prefix PREFIX\n apply local-preference 100\n#\nbgp 65000\n router-id 192.0.2.1\n ipv4-family unicast\n  peer 192.0.2.2 route-policy RP import\nreturn')
    assert one(d,'isis_net').state=='unresolved'
    assert one(d,'isis_enable_reference').state=='unresolved'
    assert one(d,'policy_local_pref').value=={'count':100}
    assert one(d,'bgp_peer_policy').state=='unresolved'

def test_multicast_and_session_log():
    d=run('interface GigabitEthernet0/1/0\n pim sm\n igmp enable\n#\nundo info-center session log disable\nreturn')
    assert one(d,'pim_sm').state=='declared'
    assert one(d,'igmp_enable').state=='declared'
    assert one(d,'session_log').value is True

def test_vrf_mapping_and_unresolved_reference():
    d=run('ip vpn-instance V\n ipv4-family\n#\ninterface LoopBack0\n ip binding vpn-instance V\n ip address 192.0.2.1 32\nreturn')
    assert build_projection(d.parsed,d.facts)['interfaces'][0]['vrf']=='V'
    d=run('interface LoopBack0\n ip binding vpn-instance V\n ip address 192.0.2.1 32\nreturn')
    assert 'vrf' not in build_projection(d.parsed,d.facts)['interfaces'][0]

def test_management_projection():
    d=run('ssh server cipher aes128_ctr aes256_gcm\nundo telnet server enable\nntp-service authentication enable\nreturn')
    p=build_projection(d.parsed,d.facts)
    assert p['system']['management']['ssh']['server_encryption_algorithms']==['aes128_ctr','aes256_gcm']
    assert p['system']['management']['telnet']['enabled'] is False
    assert p['system']['ntp']['authentication_enabled'] is True

def test_catalog_unique_ids():
    assert len({r.id for r in RULES})==len(RULES)


@pytest.mark.parametrize('body,key,expected',[
 ('aaa\n authentication-scheme A\n  authentication-mode local radius','aaa_auth_modes',{'modes':['local','radius']}),
 ('aaa\n authorization-scheme A','authz_scheme',{'name':'A'}),
 ('aaa\n accounting-scheme A','acct_scheme',{'name':'A'}),
 ('radius-server group A\n radius-server accounting 192.0.2.2 1813','radius_acct',{'address':'192.0.2.2','port':1813}),
 ('hwtacacs-server template A\n hwtacacs-server authorization 192.0.2.2','tacacs_authz',{'address':'192.0.2.2'}),
 ('hwtacacs-server template A\n hwtacacs-server accounting 192.0.2.2','tacacs_acct',{'address':'192.0.2.2'}),
 ('interface LoopBack0\n ipv6 enable','ipv6_enable',True),
 ('interface Ethernet0/0/0\n speed auto','speed_auto',{}),
 ('interface Ethernet0/0/0\n duplex auto','duplex_auto',{}),
 ('interface Ethernet0/0/0\n shutdown','shutdown_undo',False),
 ('interface Ethernet0/0/0\n eth-trunk 2','eth_trunk',{'id':2}),
 ('bgp 65000\n ipv4-family unicast\n  peer 192.0.2.2 enable','bgp_peer_enable',{'address':'192.0.2.2'}),
 ('route-policy RP permit node 10\n apply cost 20','policy_cost',{'count':20}),
 ('ospf 1\n router-id 192.0.2.1','ospf_router_id',{'address':'192.0.2.1'}),
 ('ip vpn-instance V\n ipv4-family\n  route-distinguisher 65000:1','vpn_rd',{'rd':'65000:1'}),
 ('ip vpn-instance V\n ipv4-family\n  vpn-target 65000:1 both','vpn_target',{'rt':'65000:1','direction':'both'}),
 ('bgp 65000\n ipv4-family vpn-instance V\n  import-route ospf 1 route-policy RP','vpn_import_ospf',{'id':1,'name':'RP'}),
 ('mpls l2vpn','mpls_l2vpn',{}),
 ('mpls\n mpls rsvp-te hello','mpls_hello',{}),
 ('mpls\n mpls rsvp-te hello support-peer-gr','mpls_hello_gr',{}),
 ('mpls\n mpls te cspf','mpls_cspf',{}),
 ('mpls\n mpls oam based-itu','mpls_oam',{}),
 ('snmp-agent sys-info version v3','snmp_versions',{'versions':'v3'}),
 ('snmp-agent community read cipher SECRET_SENTINEL','snmp_community',{'access':'read','credential_directive_present':True}),
 ('info-center loghost 192.0.2.2','syslog_host',{'address':'192.0.2.2'}),
 ('interface Vlanif100\n vrrp recover-delay 20','vrrp_recover',{'delay':20}),
 ('vlan 100\n#\ninterface GigabitEthernet0/1/0\n port trunk allow-pass vlan 100','trunk_vlan_single',{'id':100}),
])
def test_additional_signatures(body,key,expected):
    d=run(body+'\nreturn')
    assert one(d,key).value==expected
    assert 'SECRET_SENTINEL' not in d.model_dump_json()

def test_corpus_coverage_is_not_global():
    from resources.huawei.validation.coverage_report import summarize_corpus
    report=summarize_corpus([run('sysname LAB\nreturn')])
    assert report['observed_signatures']==1
    assert report['global_vrp_coverage'] is None
    assert 'hostname' not in report['unexercised_signatures']

def test_qos_candidates():
    d=run('traffic policy P\n undo share-mode\n statistics enable\n classifier C behavior B\n#\ntraffic behavior B\n remark dscp ef\nreturn')
    assert one(d,'traffic_classifier_binding').value=={'classifier':'C','name':'B'}
    assert one(d,'traffic_remark').value=={'dscp':'ef'}
    assert one(d,'traffic_statistics').state=='unresolved'

def test_nat_candidates():
    d=run('nat instance N id 2\n port-range 4096\n service-instance-group 1\n nat address-group G group-id 1\n  section 0 192.0.2.0 mask 24\n nat outbound any address-group G\nreturn')
    assert one(d,'nat_section').value=={'id':0,'address':'192.0.2.0','prefix_length':24}
    assert one(d,'nat_outbound_any').state=='unresolved'

def test_bfd_candidate():
    d=run('bfd S bind peer-ip default-ip interface gigabitethernet 1/0/1\nreturn')
    assert one(d,'bfd_default_peer').value=={'name':'S','interface':'gigabitethernet 1/0/1'}
    assert one(d,'bfd_default_peer').state=='unresolved'
