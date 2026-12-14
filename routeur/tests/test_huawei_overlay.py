import json
from pathlib import Path
import pytest
from huawei import parse_huawei,normalize_huawei
from huawei.projection import build_projection
from huawei.catalog import RULES

CFG=Path(__file__).parent/'huawei_fixtures/synthetic_basic.cfg'
KW={'platform':'NetEngine 8000 M8','release':'V800R023C00SPC500','export_kind':'include-default'}
def run(text): return normalize_huawei(parse_huawei(text,**KW),validate_common=False)
def fact(doc,key): return next(f for f in doc.facts if f.key==key)
def test_sample():
    d=run(CFG.read_text()); assert d.coverage['line_status'].get('unknown',0)==0
    assert fact(d,'hostname').value=='LAB-NE8K'; assert fact(d,'ssh_legacy').value is False
    assert fact(d,'ssh_dh_min').state=='unresolved'; assert fact(d,'vpn_binding_reference').state=='declared'
    assert fact(d,'vty_acl_reference').state=='declared'; assert d.coverage['effective_facts']==0
    assert d.common is None
    p=build_projection(d.parsed,d.facts); assert p['interfaces'][0]['ipv4']['addresses'][0]['prefix_length']==32
    assert p['routing']['static_routes'][0]['destination']=='203.0.113.0/24'
    assert p['interfaces'][1]['ipv6']['addresses'][0]['prefix_length']==64
@pytest.mark.parametrize('mask',['0.0.0.255','255.0.255.0','33','999.0.0.0'])
def test_invalid_mask(mask):
    d=run(f'interface LoopBack0\n ip address 192.0.2.1 {mask}\nreturn'); assert not any(f.key=='ipv4' for f in d.facts)
@pytest.mark.parametrize('suffix',[' extra',' secondary',' garbage'])
def test_no_prefix_match(suffix):
    d=run('interface LoopBack0\n ip address 192.0.2.1 32'+suffix+'\nreturn'); assert not any(f.key=='ipv4' for f in d.facts)
def test_opaque_context():
    d=run('interface LoopBack0\n unknown-block SECRET_SENTINEL\n  ip address 192.0.2.2 32\n ip address 192.0.2.1 32\nreturn'); assert [f.value['address'] for f in d.facts if f.key=='ipv4']==['192.0.2.1']; assert 'SECRET_SENTINEL' not in d.model_dump_json(); assert build_projection(d.parsed,d.facts)['interfaces'][0].get('ipv4') is None
@pytest.mark.parametrize('text',['aaa\n local-user example password irreversible-cipher SECRET_SENTINEL\nreturn','unknown SECRET_SENTINEL\nreturn','Error: SECRET_SENTINEL\nreturn','!Software Version SECRET_SENTINEL\nreturn'])
def test_secret_no_echo(text):
    d=run(text); assert 'SECRET_SENTINEL' not in d.model_dump_json();assert 'SECRET_SENTINEL' not in repr(d)
def test_marker_parent():
    d=run('~interface LoopBack0\n ip address 192.0.2.1 32\nreturn'); assert fact(d,'ipv4').state=='unresolved'
def test_conflict():
    d=run('sysname A\nsysname B\nreturn'); assert fact(d,'hostname').state=='conflict';assert fact(d,'hostname').value is None
@pytest.mark.parametrize('text',['sysname A','sysname A\nreturn\ncommit','sysname A\n---- More ----\nreturn'])
def test_incomplete_or_invalid(text):
    d=run(text); assert build_projection(d.parsed,d.facts) is None

def test_missing_ref():
    d=run('interface LoopBack0\n ip binding vpn-instance MISSING\nreturn'); assert fact(d,'vpn_binding_reference').state=='unresolved'
def test_other_release():
    d=normalize_huawei(parse_huawei('sysname A\nreturn',platform='NE40E',release='V800R023C00SPC500',export_kind='include-default')); assert d.common is None;assert fact(d,'hostname').state=='unresolved'
def test_bgp_peer_target_release_declaration():
    # R023 IP Services, BGP configuration files, pp. 437 and 601.
    d=run('bgp 65001\n peer 192.0.2.1 as-number 65002\nreturn');assert fact(d,'bgp_peer').state=='declared'
def test_vty_overlap():
    d=run('user-interface vty 0 4\n protocol inbound ssh\nuser-interface vty 3 8\n protocol inbound telnet\nreturn');assert any(x.startswith('VTY_OVERLAP') for x in d.issues)
def test_order():
    d=run('acl 2000\n rule 10 deny source any\n rule 5 permit source any\nreturn');assert [f.value['id'] for f in d.facts if f.key=='acl_any']==[10,5]
def test_crlf():
    t=CFG.read_text();assert run(t).model_dump()==run(t.replace('\n','\r\n')).model_dump()
def test_limits():
    with pytest.raises(ValueError,match='LINE_LENGTH_LIMIT'):parse_huawei('x'*8193,**KW)
def test_contract_when_present():
    import os
    if os.getenv('HUAWEI_REQUIRE_CONTRACT')=='1':
        from schemas.router_contract_v1 import RouterContractV1
    else:
        pytest.importorskip('schemas.router_contract_v1')
    d=normalize_huawei(parse_huawei(CFG.read_text(),**KW));assert d.projection_status=='validated_partial_declarations';assert d.common['device']['vendor']=='huawei'

def test_ntp_target_release():
    d=run('ntp-service authentication enable\nntp-service authentication-keyid 42 authentication-mode hmac-sha256 SECRET_SENTINEL\nntp-service trusted authentication-keyid 42\nntp-service unicast-server 192.0.2.1 authentication-keyid 42\nundo ntp-service server disable\nreturn')
    assert fact(d,'ntp_key').value=={'id':42,'algorithm':'hmac-sha256','credential_directive_present':True}
    assert fact(d,'ntp_server_enabled').value is True
    assert 'SECRET_SENTINEL' not in d.model_dump_json()
    assert fact(d,'ntp_trusted').state=='declared'

def test_marker_duplicate_object():
    d=run('interface LoopBack0\n ip address 192.0.2.1 32\n~interface LoopBack0\n ip address 192.0.2.2 32\nreturn');assert build_projection(d.parsed,d.facts)['interfaces'] is None

def test_marked_address_collection_not_projected():
    d=run('interface LoopBack0\n ip address 192.0.2.1 32\n ~ip address 192.0.2.2 32\nreturn');assert 'ipv4' not in build_projection(d.parsed,d.facts)['interfaces'][0]

def test_vertical_control_not_line_break():
    d=run('sysname A\x0bsysname B\nreturn');assert not any(f.key=='hostname' for f in d.facts)

def test_ntp_references():
    d=run('ntp-service authentication-keyid 42 authentication-mode hmac-sha256 SECRET_SENTINEL\nntp-service trusted authentication-keyid 42\nntp-service unicast-server 192.0.2.1 authentication-keyid 43\nreturn')
    assert fact(d,'ntp_trusted_reference').state=='declared';assert fact(d,'ntp_server_reference').state=='unresolved'

def test_invalid_parent_cannot_publish_child():
    d=run('user-interface vty 8 2\n protocol inbound ssh\nreturn')
    assert not any(f.key=='protocol' for f in d.facts)

def test_duplicate_acl_identifier_conflicts_across_forms():
    d=run('acl 2000\n rule 10 permit source any\n rule 10 deny source 192.0.2.0 0.0.0.255\nreturn')
    assert any(x.startswith('ACL_DUPLICATE_RULE:') for x in d.issues)
    assert all(f.state=='conflict' for f in d.facts if f.key in ('acl_rule','acl_any'))

def test_orphan_indent_blocks_projection():
    d=run('sysname A\n#\n description orphan\nreturn')
    assert build_projection(d.parsed,d.facts) is None

def test_export_acl_number_and_ssh_reference():
    d=run('acl number 2000\n rule 5 permit source any\n#\nssh server acl 2000\nreturn')
    assert fact(d,'ssh_acl_reference').state=='declared'
    assert fact(d,'acl').value=={'id':2000}

def test_vty_timeout_and_algorithms():
    d=run('user-interface vty 0 4\n idle-timeout 10 30\n#\nssh server cipher aes128_ctr aes256_gcm\nssh server hmac sha2_256 sha2_512\nreturn')
    assert fact(d,'vty_timeout').value['timeout_seconds']==630
    assert fact(d,'ssh_cipher').value['algorithms']==['aes128_ctr','aes256_gcm']
    assert fact(d,'ssh_hmac').state=='declared'

def test_ssh_source_contradiction():
    d=run('ssh server-source all-interface\nundo ssh server-source all-interface\nreturn')
    assert fact(d,'ssh_source_all').state=='conflict'

def test_ospf_target_release_context():
    d=run('ospf 1\n area 0\n  network 192.0.2.0 0.0.0.255\nreturn')
    assert fact(d,'ospf_area').value['area']=='0.0.0.0'
    # R023 IP Services documents the process/area/network hierarchy.
    assert fact(d,'ospf_network').state=='declared'

@pytest.mark.parametrize('line',['ssh server cipher aes128_ctr unknown','ssh server hmac sha2_256 sha2_256'])
def test_bad_algorithm_list(line):
    d=run(line+'\nreturn'); assert not any(f.key in ('ssh_cipher','ssh_hmac') for f in d.facts)
