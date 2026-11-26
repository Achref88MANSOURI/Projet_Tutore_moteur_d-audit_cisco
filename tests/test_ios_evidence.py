"""Independent router examples. No device backup is needed by this suite."""
import json
from pathlib import Path
from secrets import token_hex

import pytest

from audit.cis import audit_cis_normalized
from cli import normalize
from normalizer.common.line_intervals import identity
from parser.logging_commands import possible_destination
from schemas.router_contract_v1 import router_contract_v1_schema
from web_analysis import analyze_request, validate_public_response


def run(commands, completeness='complete', platform='ios'):
    return analyze_request(dict(configuration='hostname LAB\n' + commands + '\nend\n',
                                input_completeness=completeness, os_family=platform), official=False)


def finding(report, cid):
    return next(f for f in report.audit.findings if f.check_id == 'CIS-' + cid)


def status(report, cid):
    return finding(report, cid).status.value


def test_contract_schema_matches_public_file():
    path = Path(__file__).resolve().parents[1] / 'schemas/router_contract_v1.schema.json'
    assert json.loads(path.read_text(encoding='utf-8')) == router_contract_v1_schema()


def test_absolute_line_identity_is_disjoint_and_bounded():
    assert identity('0003 6').kind == 'absolute'
    assert identity('3') != identity('tty 3')
    with pytest.raises(ValueError):
        identity('9 3')
    with pytest.raises(ValueError):
        identity('2147483648')


def test_absolute_ranges_retain_properties_without_establishing_tty_inventory():
    r = run('line 3 5\n exec-timeout 8 1\n no exec\nline 4\n exec-timeout 2')
    lines = r.normalized['system']['management']['lines']
    assert [(l['name'], l['idle_timeout_seconds']) for l in lines] == [('3',481),('4',120),('5',481)]
    assert all(l['exec_shell_enabled'] is False for l in lines)
    for cid in ('1.1.5','1.2.8'):
        assert status(r,cid) == 'NEEDS_REVIEW'
        assert finding(r,cid).applicability == 'APPLICABILITY_UNKNOWN'
    assert any(e.observed_value == 481 for e in finding(r,'1.2.8').evidence)


@pytest.mark.parametrize('platform', ['ios', 'iosxe'])
def test_standard_and_expanded_exports_share_configured_facts(platform):
    base = '''interface Tunnel7
 tunnel mode ipsec ipv4
 tunnel protection ipsec profile BRANCH
interface Ethernet1
 mtu 1600
 ip mtu 1480
 ip nat inside
interface Ethernet2
 ip nat outside
ip nat inside source list CLIENTS interface Ethernet2 overload
crypto ikev2 proposal default
 encryption aes-cbc-128
 group 14
crypto ipsec transform-set default esp-aes esp-sha-hmac
crypto ipsec transform-set PAYLOAD esp-aes 256 esp-sha256-hmac
crypto ipsec profile BRANCH
 set transform-set PAYLOAD
username operator privilege 9 nopassword
boot system flash disk-image.bin
ip domain list lab.example'''
    expanded = base + '''
interface Ethernet1
 ip redirects
 no mpls ip
router bgp 64496
 bgp enforce-first-as
 bgp default ipv4-unicast
no service call-home
call-home
 profile "support"
  no active'''
    standard, full = [normalize(c+'\nend\n', os_family=platform, official=False) for c in (base,expanded)]
    for key in ('nat','vpn'):
        assert standard[key] == full[key]
    assert sorted((r['interface_name'],r['role']) for r in full['nat']['interface_roles']) == [
        ('Ethernet1','inside'), ('Ethernet2','outside')]
    rule, = full['nat']['rules']
    assert (rule['type'],rule['acl_reference'],rule['egress_interface'],rule['overload']) == ('pat','CLIENTS','Ethernet2',True)
    tunnel, = full['vpn']['tunnels']
    assert (tunnel['mode'],tunnel['technology'],tunnel['ipsec_profile_reference']) == ('ipsec ipv4','ipsec','BRANCH')
    crypto = full['vpn']['crypto']
    assert [(x['kind'], x['name']) for x in crypto['proposals']] == [
        ('ikev2_proposal','default'),('ipsec_transform_set','default'),('ipsec_transform_set','PAYLOAD')]
    assert crypto['proposals'][0]['dh_groups'] == [14]
    assert crypto['proposals'][2]['encryption_algorithms'] == ['esp-aes 256']
    assert crypto['proposals'][2]['integrity_algorithms'] == ['esp-sha256-hmac']
    assert crypto['ipsec_profiles'][0]['proposal_references'] == ['PAYLOAD']
    user, = full['system']['aaa']['local_users']
    assert (user['privilege_level'],user['credential_type'],user['credential_configured'],user['nopassword']) == (9,None,False,True)
    interface = next(i for i in full['interfaces'] if i['name']=='Ethernet1')
    assert (interface['mtu'],interface['redirects'],interface['mpls_enabled']) == (1600,True,False)
    assert any(issue['reason'] == 'UNMAPPED' and issue['source_line'] == base.splitlines().index(' ip mtu 1480') + 1
               for issue in full['routing']['integrity_issues'])
    assert next(i for i in standard['interfaces'] if i['name']=='Ethernet1')['redirects'] is None
    assert full['system']['call_home']['enabled'] is False
    assert full['system']['call_home']['profiles'][0]['active'] is False
    assert full['system']['management']['ssh']['domain_list'] == ['lab.example']
    assert full['system']['boot']['images'][0]['source_device'] == 'flash'
    bgp, = full['routing']['bgp']
    assert bgp['default_ipv4_unicast'] is True and bgp['enforce_first_as'] is True


def test_removals_do_not_leave_references_or_conflate_link_and_ip_mtu():
    d = normalize('''interface Tunnel9
 tunnel mode gre ip
 tunnel protection ipsec profile IPSEC
 no tunnel protection ipsec profile IPSEC
 mtu 1500
 ip mtu 1400
 no ip mtu
 ip nat inside
 no ip nat inside
ip nat inside source list SRC interface Tunnel9 overload
no ip nat inside source list SRC interface Tunnel9 overload
crypto ipsec profile IPSEC
 set transform-set T
 no set transform-set
crypto ikev2 proposal OLD
no crypto ikev2 proposal OLD
ip domain-list old.example
ip domain list retain.example
no ip domain list old.example
end''', official=False)
    assert d['nat']['rules'] is None and d['nat']['interface_roles'] is None
    assert d['vpn']['tunnels'][0]['technology'] == 'gre'
    assert d['vpn']['tunnels'][0]['ipsec_profile_reference'] is None
    assert d['vpn']['crypto']['ipsec_profiles'][0]['proposal_references'] is None
    assert d['vpn']['crypto']['proposals'] is None
    assert d['interfaces'][0]['mtu'] == 1500 and d['interfaces'][0]['ipv4'].get('mtu') is None
    assert d['system']['management']['ssh']['domain_list'] == ['retain.example']


@pytest.mark.parametrize('scope, expected', [('complete','FAIL'), ('partial','NEEDS_REVIEW'), ('unknown','NEEDS_REVIEW')])
def test_absence_needs_complete_qualified_inventory(scope,expected):
    r = run('aaa new-model\nlogging buffered 8192\nlogging queue-limit 128\nline vty 0 3', scope)
    assert [status(r,c) for c in ('1.1.3','2.2.4','1.2.4')] == [expected]*3
    if scope == 'complete':
        imported = audit_cis_normalized(r.normalized, input_completeness='complete',platform_family='ios')
        assert all(f.status.value == 'NEEDS_REVIEW' for f in imported.findings
                   if f.check_id in ('CIS-1.1.3','CIS-2.2.4','CIS-1.2.4'))


def test_irrelevant_and_unresolved_logging_syntax_have_different_coverage():
    assert not possible_destination(['logging','queue-limit','200'])
    assert possible_destination(['logging','new-target-mode'])
    r = run('aaa new-model\naaa authentication enable default unsupported-method\nlogging host 192.0.2.5 unknown-option')
    assert status(r,'1.1.3') == status(r,'2.2.4') == 'NEEDS_REVIEW'


@pytest.mark.parametrize('command', ['logging 192.0.2.15','logging host 192.0.2.16 vrf OOB transport tcp port 601',
                                      'logging host ipv6 2001:db8::5', 'logging 2001:db8::6 transport udp port 514'])
def test_syslog_forms_and_declared_aaa(command):
    r = run('aaa new-model\naaa authentication enable default enable\n' + command, platform='iosxe')
    assert status(r,'1.1.3') == status(r,'2.2.4') == 'PASS'


BGP = '''interface Loopback1
 ip redirects
router bgp 64496
 neighbor 192.0.2.6 remote-as 64497
 timers bgp 30 90
 address-family ipv4
  neighbor 192.0.2.6 activate'''


def test_bgp_policy_gaps_persist_but_only_semantic_dependencies_block():
    r = run(BGP)
    assert status(r,'3.3.4.1') == 'FAIL'
    assert any(issue['reason']=='UNRECOGNIZED' and issue.get('bgp_password_independent')
               for issue in r.normalized['routing']['integrity_issues'])
    assert status(run(BGP,'partial'),'3.3.4.1') == 'NEEDS_REVIEW'
    assert status(run(BGP+'\n  neighbor 192.0.2.6 inherit unsupported X'),'3.3.4.1') == 'NEEDS_REVIEW'
    assert status(run(BGP+'\n  bgp listen range 198.51.100.0/24 peer-group NEW'),'3.3.4.1') == 'NEEDS_REVIEW'


@pytest.mark.parametrize('inheritance', ['group','session'])
def test_inherited_bgp_password_never_exports_credential(inheritance):
    credential = token_hex(16)
    cmds = (' neighbor G peer-group\n neighbor G remote-as 64497\n neighbor G password 0 '+credential+
            '\n neighbor 192.0.2.6 peer-group G') if inheritance == 'group' else (
            ' template peer-session S\n  password '+credential+'\n exit-peer-session\n neighbor 192.0.2.6 inherit peer-session S')
    r = run(BGP.replace(' timers bgp',cmds+'\n timers bgp'))
    assert status(r,'3.3.4.1') == 'PASS'
    assert credential not in r.model_dump_json()


def test_acl_definition_and_attachment_are_separate_questions():
    lines = 'line vty 0 2'
    unattached = run('access-list 18 permit host 192.0.2.20\n'+lines)
    assert status(unattached,'1.2.4') == 'NEEDS_REVIEW'
    assert status(unattached,'1.2.5') == 'FAIL'
    nat_only = run('access-list 18 permit host 192.0.2.20\nip nat inside source list 18 interface Ethernet2 overload\n'+lines)
    assert status(nat_only,'1.2.4') == 'FAIL'
    gap = run('ip access-list extended M\n future-entry condition\n'+lines)
    assert status(gap,'1.2.4') == 'NEEDS_REVIEW'
    defined = run('access-list 18 permit host 192.0.2.20\n'+lines+'\n access-class 18 in\nline vty 3 4')
    assert status(defined,'1.2.4') == 'PASS'
    assert status(defined,'1.2.5') == 'FAIL'


def test_snmp_policy_manual_evidence_and_aaa_default_boundary():
    r = run('''aaa new-model
aaa authentication login default local
line con 0
line vty 0 2
interface Ethernet2
 ip address 192.0.2.9 255.255.255.0
 ip nat outside
 ip proxy-arp''')
    for cid in ('1.5.2','1.5.3','1.5.4'):
        f = finding(r,cid)
        assert (f.status.value,f.applicability) == ('PASS','APPLICABLE')
    assert (status(r,'1.5.8'),finding(r,'1.5.8').applicability) == ('NEEDS_REVIEW','APPLICABILITY_UNKNOWN')
    assert all(status(r,cid)=='NEEDS_REVIEW' for cid in ('1.1.4','1.1.6','3.1.2','3.1.4','3.2.1','3.2.2'))
    assert any(e.observed_value is True for e in finding(r,'3.1.2').evidence)
    for cid in ('3.1.4','3.2.1','3.2.2'):
        assert any(e.json_pointer=='/nat/interface_roles/0/role' for e in finding(r,cid).evidence)
    assert len(r.audit.findings) == sum(r.audit.counts.values()) == 88
    assert finding(r,'3.1.2').execution_status == 'MANUAL'
    validate_public_response(r)


@pytest.mark.parametrize('extra,expected', [
    ('', 'FAIL'), ('\nsnmp-server enable traps snmp linkup', 'PASS'),
])
def test_snmp_traps_with_established_use(extra, expected):
    r = run('snmp-server group OBS v3 priv'+extra)
    assert status(r,'1.5.8') == expected
    assert finding(r,'1.5.8').applicability == 'APPLICABLE'


def test_syslog_removal_and_unknown_rewrite_keep_different_proof():
    r = run('logging host 192.0.2.8\nno logging 192.0.2.8')
    assert status(r,'2.2.4') == 'FAIL'
    r = run('logging 192.0.2.8\nlogging host 192.0.2.8 unhandled-option')
    assert status(r,'2.2.4') == 'NEEDS_REVIEW'
    r = run('logging host syslog.example')
    assert status(r,'2.2.4') == 'NEEDS_REVIEW'


def test_aaa_rewrites_and_user_credential_replacement():
    secret = token_hex(16)
    r = run('aaa new-model\naaa authentication enable default enable\nno aaa authentication enable default\n'
            'username agent privilege 6 nopassword\nusername agent privilege 1 secret 0 '+secret)
    assert status(r,'1.1.3') == 'FAIL'
    user, = r.normalized['system']['aaa']['local_users']
    assert (user['privilege_level'],user['credential_configured'],user['nopassword']) == (1,True,False)
    assert secret not in r.model_dump_json()


def test_legacy_routing_gap_without_classifier_remains_conservative():
    r = run(BGP)
    old = r.normalized
    for issue in old['routing']['integrity_issues']:
        issue.pop('bgp_password_independent',None)
    audit = audit_cis_normalized(old, profile_level=2, include_lower=True,
                                 platform_family='ios', input_completeness='complete')
    f = next(f for f in audit.findings if f.check_id == 'CIS-3.3.4.1')
    assert f.status.value == 'NEEDS_REVIEW'


def test_pool_pat_and_dynamic_nat_have_distinct_targets():
    d = normalize("""ip nat inside source list WEB pool PUBLIC overload
ip nat inside source list BACKEND pool SERVERS
ip nat inside source list OLD pool OLDPOOL overload
no ip nat inside source list OLD pool OLDPOOL overload
end""", official=False)
    assert [(r['type'], r['pool_reference'], r['acl_reference'], r['overload']) for r in d['nat']['rules']] == [
        ('pat', 'PUBLIC', 'WEB', True), ('dynamic', 'SERVERS', 'BACKEND', False)]
