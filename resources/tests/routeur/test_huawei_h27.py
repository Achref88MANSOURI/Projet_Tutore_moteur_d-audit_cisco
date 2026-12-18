"""H27 regressions using fixed expectations and mutations of synthetic inputs."""
import json
from pathlib import Path

import pytest

from cli import normalize
from huawei import normalize_configuration
from platforms import candidate_families, identify


CORPUS = Path(__file__).parent/'huawei_fixtures/h27'
META = dict(platform='NetEngine 8000 M8', release='V800R023C00SPC500', export_kind='include-default')


def build(text):
    return normalize_configuration(text, **META)


def load_case(name):
    return (CORPUS/'configs'/name).read_text(encoding='utf-8')


def test_mixed_families_differ_from_underdetermined_input():
    ambiguous = 'interface LoopBack0\n ip address 192.0.2.1 32\nreturn'
    mixed = '!Software Version V800R023C00SPC500\nsysname LAB\nhostname CISCO\nreturn'
    assert identify(ambiguous) is None and candidate_families(ambiguous) == ()
    assert identify(mixed) is None and set(candidate_families(mixed)) == {'huawei_vrp8','ios'}
    assert normalize(ambiguous, os_family='huawei_vrp8', **META)['common']['interfaces']
    with pytest.raises(ValueError, match='HUAWEI_FOREIGN_CONFIGURATION_SIGNATURE'):
        normalize(mixed, os_family='huawei_vrp8', **META)
    with pytest.raises(ValueError, match='HUAWEI_FOREIGN_CONFIGURATION_SIGNATURE'):
        build(mixed)


def test_foreign_tokens_in_opaque_body_are_not_platform_signatures():
    payload = 'header login information %\nhostname OPAQUE\n%\nsysname EDGE\nreturn'
    result = normalize(payload, os_family='huawei_vrp8', **META)
    assert [(f['key'],f['value']) for f in result['facts']] == [('hostname','EDGE')]


def test_ipv4_primary_conflict_and_explicit_subaddress():
    prefix = 'interface GigabitEthernet0/1/0\n ip address 192.0.2.1 24\n'
    conflicting = build(prefix+' ip address 192.0.2.2 24\nreturn')
    primary = next(f for f in conflicting.facts if f.key=='ipv4')
    assert (primary.state,primary.value,primary.lines)==('conflict',None,(2,3))
    assert 'ipv4' not in conflicting.common['interfaces'][0]
    valid = build(prefix+' ip address 198.51.100.2 24 sub\nreturn')
    assert valid.common['interfaces'][0]['ipv4']['addresses'] == [
        {'address':'192.0.2.1','prefix_length':24},
        {'address':'198.51.100.2','prefix_length':24,'secondary':True},
    ]


def test_same_snmp_user_conflicting_group_targets():
    body = ('snmp-agent group v3 G1 privacy\nsnmp-agent group v3 G2 privacy\n'
            'snmp-agent usm-user v3 U\nsnmp-agent usm-user v3 U group G1\n'
            'snmp-agent usm-user v3 U group G2\nreturn')
    doc = build(body)
    assert [f.state for f in doc.facts if f.key=='snmp_v3_user_group'] == ['conflict','conflict']
    assert [f.state for f in doc.facts if f.key=='snmp_v3_user_group_reference'] == ['unresolved','unresolved']


@pytest.mark.parametrize(('command','issue'),[
    ('user-interface vty 20 21','INVALID_ARGUMENT:1'),
    ('user-interface maximum-vty 22','INVALID_ARGUMENT:1'),
    ('telnet server dscp 64','INVALID_ARGUMENT:1'),
    ('telnet server port 65536','INVALID_ARGUMENT:1'),
    ('user-interface con 0\n user privilege level 16','INVALID_ARGUMENT:2'),
    ('ip vpn-instance T\n ipv4-family\n  route-distinguisher 4294967295:65536','INVALID_ARGUMENT:3'),
    ('ip vpn-instance T\n ipv4-family\n  vpn-target 999.1.1.1:7 both','INVALID_ARGUMENT:3'),
])
def test_native_value_validation(command,issue):
    assert issue in build(command+'\nreturn').issues


@pytest.mark.parametrize(('edit','recognized','expected_state'), [
    (' ipv6 address 2001:db8:44::2/128',True,'declared'),
    (' ipv6 address 2001:db8:44::2/64 garbage',False,None),
    (' ipv6 address 2001:db8:44::2/129',False,None),
    ('ipv6 address 2001:db8:44::2/64',False,None),
    (' ~ipv6 address 2001:db8:44::2/64',True,'unresolved'),
    (' *ipv6 address 2001:db8:44::2/64',True,'unresolved'),
])
def test_h27_enterprise_ipv6_mutations(edit,recognized,expected_state):
    source=load_case('04_enterprise_edge.cfg')
    before=' ipv6 address 2001:db8:44::2/64'
    assert before in source
    d=build(source.replace(before,edit,1))
    facts=[f for f in d.facts if f.key=='ipv6' and f.lines==(30,)]
    assert bool(facts) is recognized
    if facts:
        assert facts[0].scope==(26,)
        assert facts[0].state==expected_state


def test_h27_provider_reference_and_truncation_mutations():
    text=load_case('05_provider_pe.cfg')
    good=build(text)
    reference=next(f for f in good.facts if f.key=='bgp_peer_source_reference')
    assert reference.state=='declared' and reference.lines[0]==68 and len(reference.lines)==3
    bad=build(text.replace('connect-interface LoopBack0','connect-interface LoopBack99'))
    assert next(f for f in bad.facts if f.key=='bgp_peer_source_reference').state=='unresolved'
    without_peer=build(text.replace('peer 192.0.2.52 as-number 64520','opaque missing peer'))
    assert next(f for f in without_peer.facts if f.key=='bgp_peer_source_reference').state=='unresolved'
    assert build(text.split('\nreturn',1)[0]).common is None


def test_indented_separator_and_block_move_keep_ancestry_explicit():
    text='bgp 64512\n ipv4-family vpn-instance LAB\n  import-route direct\n #\n ipv4-family unicast\n  undo synchronization\nreturn'
    d=build(text)
    assert [(f.key,f.scope,f.lines) for f in d.facts if f.key in ('bgp_import_direct','bgp_sync_disable')]==[
        ('bgp_import_direct',(1,2),(3,)),('bgp_sync_disable',(1,5),(6,)),
    ]
    without_separator = build(text.replace('\n #',''))
    assert without_separator.parsed.statements[-2].parents==(1,4)
    assert not any(f.key=='bgp_import_direct' for f in build(text.replace('  import-route direct',' import-route direct')).facts)


@pytest.mark.parametrize('role,kind',[('authentication-mode sha2-256','snmp_v3_auth_cipher'),
                                     ('privacy-mode aes256','snmp_v3_privacy_cipher')])
def test_new_snmp_credentials_are_removed_from_public_declarations(role,kind):
    token='H27_TEST_PRIVATE_SENTINEL_7C'
    text=(f'sysname prefix-{token}\n#\nsnmp-agent usm-user v3 U {role} cipher {token}\n'
          f'opaque {token}\nreturn')
    result=build(text)
    assert token not in result.model_dump_json() and token not in repr(result)
    assert result.parsed.statements[0].status=='protected'
    assert next(f for f in result.facts if f.key==kind).value['credential_directive_present'] is True


def test_h27_cipher_mutations_do_not_become_defaults_or_runtime_state():
    text=load_case('02_secure_management.cfg')
    result=build(text)
    assert not result.effective_facts and result.parsed.declared_complete is False
    for fact in result.facts:
        if fact.key in ('snmp_v3_auth_cipher','snmp_v3_privacy_cipher'):
            assert fact.state=='declared' and set(fact.value)=={'name','algorithm','credential_directive_present'}
    assert json.loads(result.model_dump_json())['common'] is not None


def test_trunk_vlan_list_uses_declared_target_ids_without_inventing_inventory():
    text='vlan 100\n#\nvlan 200\n#\ninterface Eth-Trunk1\n portswitch\n port link-type trunk\n port trunk allow-pass vlan 100 200\nreturn'
    doc=build(text)
    link=next(f for f in doc.facts if f.key=='trunk_vlan_list_reference')
    assert (link.lines,link.value,link.state)==((8,1,3),{'target_lines':[1,3]},'declared')
    assert doc.common['interfaces'][0]['switchport_mode']=='trunk'
    unknown=build(text.replace('100 200','100 201'))
    assert next(f for f in unknown.facts if f.key=='trunk_vlan_list_reference').state=='unresolved'
    invalid=build(text.replace('100 200','100 4095'))
    assert 'INVALID_ARGUMENT:8' in invalid.issues
