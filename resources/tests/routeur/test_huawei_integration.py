"""Independent synthetic oracles for the integrated Huawei configuration pipeline."""
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from cli import convert_file, normalize
from huawei import normalize_configuration, parse_huawei
from huawei import ttp_engine
from platforms import identify
from schemas.router_contract_v1 import RouterContractV1


META = dict(platform='NetEngine 8000 M8', release='V800R023C00SPC500', export_kind='include-default')
ROOT = (Path(__file__).resolve().parents[3] / 'routeur')


@pytest.mark.parametrize(('body', 'signature', 'args', 'parents'), [
    ('sysname EDGE', 'hostname', {'name': 'EDGE'}, ()),
    ('aaa\n authentication-scheme S\n  authentication-mode local  radius', 'aaa_auth_modes', {'modes': ['local', 'radius']}, (1, 2)),
    ('user-interface vty 0 4\n idle-timeout 3 9', 'vty_timeout', {'minutes': 3, 'seconds': 9, 'timeout_seconds': 189}, (1,)),
    ('ntp-service unicast-server 192.0.2.25', 'ntp_server_plain', {'address': '192.0.2.25'}, ()),
    ('interface LoopBack0\n ipv6 address 2001:db8::1 128', 'ipv6', {'address': '2001:db8::1', 'prefix_length': 128}, (1,)),
    ('acl number 2000\n rule 9 deny source any', 'acl_any', {'id': 9, 'action': 'deny'}, (1,)),
    ('bgp 64512\n ipv4-family unicast\n  peer 192.0.2.3 enable', 'bgp_peer_enable', {'address': '192.0.2.3'}, (1, 2)),
    ('ip vpn-instance BLUE\n ipv4-family\n  route-distinguisher 64512:10', 'vpn_rd', {'rd': '64512:10'}, (1, 2)),
    ('mpls\n mpls te cspf', 'mpls_cspf', {}, (1,)),
    ('ip pool CLIENTS server\n gateway 192.0.2.1 24', 'dhcp_gateway', {'address': '192.0.2.1', 'prefix_length': 24}, (1,)),
    ('traffic behavior TEST\n remark dscp ef', 'traffic_remark', {'dscp': 'ef'}, (1,)),
])
def test_each_template_family(body, signature, args, parents):
    def last(text):
        return parse_huawei(text+'\nreturn', **META).statements[-2]

    statement = last(body)
    assert (statement.command,statement.args,statement.parents) == (signature,args,parents)
    assert statement.line == len(body.splitlines())
    assert last(body+' suffix').status == 'unknown'
    if parents:
        assert last(body.splitlines()[-1].lstrip()).status == 'unknown'


def test_configuration_boundaries_and_candidate_metadata():
    text = ('\ufeff<LAB>display current-configuration include-default\r\n'
            '#\r\nheader login information %\r\nreturn\r\nsysname HIDDEN\r\n%\r\n'
            'interface LoopBack1\r\n opaque\r\n  ip address 192.0.2.2 32\r\n'
            ' ip address 192.0.2.1 32\r\nreturn\r\n<LAB>\r\n')
    doc = normalize_configuration(text, **META)
    assert doc.parsed.capture_echo_seen and doc.parsed.terminator_seen
    assert [(f.lines, f.scope) for f in doc.facts if f.key == 'ipv4'] == [((10,), (7,))]
    assert 'HIDDEN' not in doc.model_dump_json()
    assert doc.common is None
    mismatch = normalize_configuration('<LAB>display current-configuration\nsysname EDGE\nreturn', **META)
    assert mismatch.common is None
    assert mismatch.parsed.export_kind == 'current-configuration'
    assert mismatch.facts[0].state == 'unresolved'


@pytest.mark.parametrize('kind,marker,state', [('include-default','*','unresolved'),
                                             ('include-default','~','unresolved'), ('inactive','*','offline')])
def test_marker_origin_is_qualified_by_export(kind, marker, state):
    doc = normalize_configuration(marker+'interface LoopBack0\n ip address 192.0.2.8 32\nreturn',
                                  **(META | {'export_kind':kind}))
    assert [fact.state for fact in doc.facts] == [state,state]
    assert not doc.effective_facts


def test_new_declared_types_and_projection_use_the_checked_in_schema():
    text = ('clock timezone TEST minus 03:30:00\ninterface GigabitEthernet0/1/0\n'
            ' description Link  to # LAB\n mtu 1540\n enable snmp trap updown\n'
            ' undo enable snmp trap updown\n#\ninterface GigabitEthernet0/2/0\n'
            ' mtu 1600\n ipv6 mtu 1550\n#\nundo snmp-agent trap enable\nreturn')
    doc = normalize_configuration(text, **META)
    by_key = {f.key:f for f in doc.facts}
    assert by_key['clock_timezone'].value == {'name':'TEST','offset_seconds':-12600}
    assert by_key['interface_ipv6_mtu'].value == 1550
    assert by_key['interface_trap_enable'].state == 'conflict'
    assert by_key['snmp_trap_reset'].value == {'setting':'enable'}
    assert by_key['interface_description'].value == 'Link  to # LAB'
    assert doc.common['interfaces'][0] == {'name':'GigabitEthernet0/1/0','kind':'unknown'}
    assert 'mtu' not in doc.common['interfaces'][1]
    positive = normalize_configuration('interface GigabitEthernet0/1/0\n description LAB uplink\n mtu 1540\nreturn', **META)
    result = positive.common
    assert result['interfaces'] == [{'name':'GigabitEthernet0/1/0','kind':'unknown','description':'LAB uplink','mtu':1540}]
    RouterContractV1.model_validate(result)
    schema = json.loads((ROOT/'schemas/router_contract_v1.schema.json').read_text(encoding='utf-8'))
    Draft202012Validator(schema).validate(json.loads(json.dumps(result)))


@pytest.mark.parametrize(('body','issue'), [
    ('clock timezone TEST add 26:00:00', 'INVALID_ARGUMENT:1'),
    ('interface LoopBack0\n mtu 1500','INVALID_CONTEXT:2'),
    ('interface GigabitEthernet0/1/0\n ipv6 mtu 0','INVALID_ARGUMENT:2'),
    ('acl number 4001\n rule 10 deny source any','INVALID_CONTEXT:2'),
])
def test_new_invalid_arguments(body, issue):
    assert issue in parse_huawei(body+'\nreturn', **META).issues


def test_snmp_and_routing_references_point_to_their_declarations():
    text = ('acl number 2001\n#\nsnmp-agent group v3 G privacy write-view WV read-view RV\n'
            'snmp-agent usm-user v3 U\nsnmp-agent usm-user v3 U group G\n'
            'snmp-agent usm-user v3 U acl 2001\n'
            'route-policy POL permit node 10\n#\nroute-policy POL deny node 20\n#\n'
            'bgp 64512\n ipv4-family unicast\n  peer 192.0.2.3 route-policy POL import\nreturn')
    doc = normalize_configuration(text, **META)
    facts = {f.key:f for f in doc.facts}
    assert facts['snmp_v3_group'].value == {'name':'G','security':'privacy','read_view':'RV','write_view':'WV'}
    assert facts['snmp_v3_user_group_reference'].lines == (5,3,4)
    assert facts['snmp_v3_user_acl_reference'].state == 'declared'
    assert facts['bgp_peer_policy_reference'].lines == (13,7,9)
    assert facts['bgp_peer_policy_reference'].state == 'unresolved'


def test_ntp_key_conflict_is_not_a_common_association():
    text = ('ntp-service authentication-keyid 42 authentication-mode hmac-sha256 TEST_KEY\n'
            'ntp-service unicast-server 192.0.2.9 authentication-keyid 42\n'
            'ntp-service unicast-server 192.0.2.9\nreturn')
    document = normalize_configuration(text, **META)
    assert [f.state for f in document.facts if f.key in ('ntp_server','ntp_server_plain')] == ['conflict','conflict']
    assert document.common['system'].get('ntp') is None


def test_exported_ntp_cipher_form_and_source_references():
    token = '%+%#LAB_TEST_NOT_A_KEY%+%#'
    text = ('ntp-service authentication-keyid 42 authentication-mode hmac-sha256 cipher '+token+'\n'
            'ntp-service unicast-server 192.0.2.10 authentication-keyid 42\n'
            'ntp-service server source-interface LoopBack0\n'
            'snmp-agent protocol source-interface LoopBack0\n'
            'interface LoopBack0\n ip address 192.0.2.20 32\nreturn')
    doc = normalize_configuration(text, **META)
    index = {f.key:f for f in doc.facts}
    assert index['ntp_server_reference'].lines == (2,1)
    assert index['ntp_source_interface_reference'].lines == (3,5)
    assert index['snmp_source_interface_reference'].lines == (4,5)
    assert doc.common['system']['ntp']['servers'] == [{'address':'192.0.2.10','key_id':42}]
    assert token not in doc.model_dump_json()


def test_wrapped_cipher_cannot_publish_a_directive_or_a_footer():
    body = ('ntp-service authentication-keyid 42 authentication-mode hmac-sha256 cipher %+%#TEST\n'
            'sysname SHOULD_NOT_PUBLISH\nreturn\nCONTINUED%+%#\nsysname OUTSIDE\nreturn')
    doc = normalize_configuration(body, **META)
    assert doc.parsed.terminator_seen
    assert [(f.key,f.value,f.lines) for f in doc.facts] == [('hostname','OUTSIDE',(5,))]
    assert 'SHOULD_NOT_PUBLISH' not in doc.model_dump_json()


@pytest.mark.parametrize('evidence', [
    'aaa\n local-user tester password irreversible-cipher VALUE',
    'radius-server group R\n radius-server shared-key cipher VALUE',
    'hwtacacs-server template T\n hwtacacs-server shared-key cipher VALUE',
    'snmp-agent community read cipher VALUE',
    'snmp-agent usm-user v3 U authentication-mode sha2-256 cipher VALUE',
    'ntp-service authentication-keyid 12 authentication-mode hmac-sha256 VALUE',
    'ike peer TEST\n pre-shared-key cipher VALUE',
    'opaque-key-store\n secret reference SLOT cipher "VALUE"',
    'bgp 64512\n peer 192.0.2.3 password cipher VALUE',
    '-----BEGIN PRIVATE KEY-----\nVALUE\n-----END PRIVATE KEY-----',
])
def test_credential_reuse_stays_private(evidence, tmp_path, caplog, capsys):
    token = 'HUAWEI_SECRET_SENTINEL_X80'
    text = ('!Software Version V800R023C00SPC500\nsysname prefix-'+token+'-suffix\n#\n'
            'interface GigabitEthernet0/1/0\n description reused '+token+'\n#\n'
            'opaque '+token+'\n#\n'+evidence.replace('VALUE',token)+'\nreturn')
    src = tmp_path/'test.cfg'
    src.write_text(text, encoding='utf-8')
    out = tmp_path/'out'
    parsed = parse_huawei(text, **META)
    private = [s for s in parsed.statements if s.status == 'protected']
    assert [s.line for s in private] == [2,5]
    doc = convert_file(src, out, os_family='huawei_vrp8', **META)
    assert all(token not in channel for channel in (
        repr(parsed), parsed.model_dump_json(), repr(doc), (out/'normalized.json').read_text(encoding='utf-8'),
        caplog.text, ''.join(capsys.readouterr()),
    ))


def test_credential_reuse_as_valid_metadata_is_suppressed():
    document = normalize_configuration('!Software Version V800R023C00SPC500\n'
                                       'aaa\n local-user U password cipher V800R023C00SPC500\nreturn', **META)
    assert document.common is None and 'PROTECTED_METADATA' in document.issues
    assert META['release'] not in document.model_dump_json()


def test_local_cli_surfaces_use_the_same_confidentiality_policy(tmp_path):
    import subprocess
    import sys

    token = 'HUAWEI_CIPHER_TEST_Z82'
    src = tmp_path/'input.cfg'
    src.write_text('sysname '+token+'\n#\nopaque-block\n password cipher "'+token+'"\nreturn', encoding='utf-8')
    metadata = ['--platform',META['platform'],'--release',META['release']]
    commands = [
        ([str(ROOT/'cli.py'),str(src),'--os-family','huawei_vrp8','--export-kind','include-default'], 'main', 0),
        (['-m','huawei',str(src),'--include-default'], 'diagnostic', 2),
    ]
    for invocation, name, code in commands:
        out = tmp_path/name
        result = subprocess.run([sys.executable,*invocation,*metadata,'--output',str(out)],
                                cwd=ROOT, capture_output=True, text=True, timeout=60)
        assert result.returncode == code
        assert token not in result.stdout + result.stderr
        exports = list(out.glob('*.json'))
        assert exports
        assert all(token not in file.read_text(encoding='utf-8') for file in exports)


def test_template_mutation_and_missing_file(monkeypatch, tmp_path):
    import shutil
    shutil.copytree(ttp_engine.TEMPLATE_DIR, tmp_path/'templates')
    directory = tmp_path/'templates'
    monkeypatch.setattr(ttp_engine, 'TEMPLATE_DIR', directory)
    ttp_engine.load_templates.cache_clear()
    try:
        assert parse_huawei('sysname EDGE\nreturn').statements[0].command == 'hostname'
        template = directory/'system.ttp'
        template.write_text(template.read_text(encoding='utf-8').replace('sysname {{ name','sysname MUTATED {{ name',1), encoding='utf-8')
        ttp_engine.load_templates.cache_clear()
        assert parse_huawei('sysname EDGE\nreturn').statements[0].status == 'unknown'
        assert parse_huawei('sysname MUTATED EDGE\nreturn').statements[0].command == 'hostname'
        template.unlink()
        ttp_engine.load_templates.cache_clear()
        with pytest.raises(ttp_engine.TTPError, match='^TTP_TEMPLATE_LOAD_FAILED$'):
            parse_huawei('sysname EDGE\nreturn')
    finally:
        ttp_engine.load_templates.cache_clear()


def test_chunk_boundary_retains_every_ordinal_and_template_results():
    lines = [f'interface LoopBack{i}' for i in range(1, 4102)]
    parsed = parse_huawei('\n'.join([*lines, 'return']), **META)
    assert [(s.line,s.args['name']) for s in parsed.statements[:-1]] == [(i,f'LoopBack{i}') for i in range(1,4102)]


def test_platform_protection_and_template_isolation():
    from parser.run_ttp import load_templates
    text = '!Software Version V800R023C00SPC500\nsysname EDGE\ninterface LoopBack0\nreturn'
    assert identify(text) == 'huawei_vrp8'
    assert identify('version 17.09\nhostname LAB') == 'iosxe'
    assert identify('version 15.2\nhostname LAB') == 'ios'
    assert identify('set system host-name LAB') == 'junos'
    assert identify('#\ninterface LoopBack0\n ip address 192.0.2.1 32\nreturn') is None
    assert identify('sysname LAB\nreturn') is None
    assert identify(text+'\nhostname IOS') is None
    assert normalize(text, os_family='auto', **META)['common']['device']['vendor'] == 'huawei'
    with pytest.raises(ValueError, match='Unsupported non-IOS'):
        normalize(text)
    _, templates = load_templates()
    cisco_root = ROOT/'templates/cisco_ios'
    for group in templates.values():
        for item in group:
            assert item.source == (cisco_root/item.path).read_text(encoding='utf-8')
            assert 'VRPROW' not in item.source
