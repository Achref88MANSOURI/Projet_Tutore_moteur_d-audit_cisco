"""AAA and NTP relation coverage across IOS families."""
from tests.original_fixtures import original_fixture
import pytest

from audit.rules.aaa_central import effective_tacacs_key
from schemas.router_contract_v1 import AAA
from web_analysis import analyze_request, validate_public_response


def run(config, platform='ios', completeness='complete'):
    return analyze_request({'configuration':'hostname TEST\n' + config + '\nend\n',
                            'os_family':platform, 'input_completeness':completeness}, official=False)


def status(result, control):
    return next(f.status.value for f in result.audit.findings if f.check_id == 'CIS-' + control)


PREFIX = '''aaa new-model
aaa authentication login default group AUTH local
aaa authentication enable default group AUTH enable
aaa accounting exec default start-stop group AUTH
aaa accounting commands 15 default start-stop group AUTH
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
tacacs-server host 198.51.100.10
aaa group server tacacs+ AUTH
 server 198.51.100.10
 ip tacacs source-interface Loopback0
line vty 0 4
 login authentication default'''


@pytest.mark.parametrize('platform', ['ios', 'iosxe'])
def test_address_group_reference_and_source_resolve(platform):
    result = run(PREFIX, platform)
    validate_public_response(result)
    aaa = result.normalized['system']['aaa']
    group = aaa['server_groups'][0]
    assert group['servers'] == [{'name':'198.51.100.10', 'reference_type':'address'}]
    for cid in ('1.1.2','1.1.3','1.1.6','1.1.7','2.4.2'):
        assert status(result,cid) == 'PASS'
    assert status(run(PREFIX, platform, 'partial'), '2.4.2') == 'NEEDS_REVIEW'


@pytest.mark.parametrize('platform', ['ios', 'iosxe'])
def test_named_members_missing_members_removal_and_unknown_syntax(platform):
    named = PREFIX.replace('tacacs-server host 198.51.100.10',
        'tacacs server PRIMARY\n address ipv4 198.51.100.10')
    named = named.replace(' server 198.51.100.10', ' server name PRIMARY')
    result = run(named, platform)
    assert status(result, '1.1.2') == status(result, '2.4.2') == 'PASS'
    missing = named.replace(' server name PRIMARY', ' server name ABSENT')
    assert status(run(missing, platform), '1.1.2') == 'NEEDS_REVIEW'
    no_address = named.replace(' address ipv4 198.51.100.10\n', '')
    assert status(run(no_address, platform), '2.4.2') == 'NEEDS_REVIEW'
    extra = named.replace(' server name PRIMARY', ' server name PRIMARY\n server name ABSENT')
    assert status(run(extra, platform), '1.1.2') == 'NEEDS_REVIEW'
    unknown = PREFIX.replace(' server 198.51.100.10',
        ' server 198.51.100.10\n no server 198.51.100.10 future')
    assert status(run(unknown, platform), '1.1.2') == 'NEEDS_REVIEW'
    assert status(run(unknown, platform), '2.4.2') == 'NEEDS_REVIEW'
    unknown_group = PREFIX + '\nno aaa group server tacacs+ AUTH future-option'
    assert status(run(unknown_group, platform), '1.1.2') == 'NEEDS_REVIEW'
    assert status(run(unknown_group, platform), '2.4.2') == 'NEEDS_REVIEW'
    removed = PREFIX.replace(' server 198.51.100.10',
        ' server 198.51.100.10\n no server 198.51.100.10')
    assert status(run(removed, platform), '1.1.2') == 'NEEDS_REVIEW'


def test_group_named_tacacs_is_not_the_tacacs_plus_builtin_pool():
    config = PREFIX.replace('group AUTH', 'group tacacs').replace('tacacs+ AUTH', 'tacacs tacacs')
    result = run(config)
    method = result.normalized['system']['aaa']['authentication_method_lists'][0]['methods'][0]
    assert method['group_reference'] == 'tacacs' and method['group_protocol'] is None
    assert status(result, '1.1.2') == 'PASS'
    missing_group = config.replace('aaa group server tacacs tacacs', 'aaa group server tacacs DIFFERENT')
    assert status(run(missing_group), '1.1.2') == 'NEEDS_REVIEW'


@pytest.mark.parametrize('platform', ['ios', 'iosxe'])
def test_global_key_and_host_override_never_export_key_material(platform):
    config = '''tacacs-server key 0 synthetic-global-secret
tacacs-server host 198.51.100.10
tacacs-server host 198.51.100.11 key 0 synthetic-specific-secret
aaa group server tacacs+ AUTH
 server 198.51.100.10
 server 198.51.100.11'''
    result = run(config, platform)
    validate_public_response(result)
    exported = result.model_dump_json()
    assert 'synthetic-global-secret' not in exported and 'synthetic-specific-secret' not in exported
    aaa = AAA.model_validate(result.normalized['system']['aaa'])
    assert aaa.tacacs_global_key_setting == 'configured'
    assert effective_tacacs_key(aaa, aaa.servers[0], coverage_complete=True) == (True,'global')
    assert effective_tacacs_key(aaa, aaa.servers[1], coverage_complete=True) == (True,'server')
    assert effective_tacacs_key(aaa, aaa.servers[0]) == (None,'coverage_unknown')
    uncertain = run('tacacs-server key 837562910', platform)
    assert '837562910' not in uncertain.model_dump_json()
    assert uncertain.normalized['system']['aaa'].get('tacacs_global_key_configured') is None
    removed = run('tacacs-server key 0 synthetic-global-secret\nno tacacs-server key', platform)
    assert removed.normalized['system']['aaa']['tacacs_global_key_setting'] == 'removed'
    local = run('tacacs server NODE\n address ipv4 198.51.100.10\n key 0 synthetic-server-key\n no key', platform)
    server = local.normalized['system']['aaa']['servers'][0]
    assert server['key_setting'] == 'removed' and server['key_configured'] is False
    assert 'synthetic-server-key' not in local.model_dump_json()


@pytest.mark.parametrize('platform', ['ios', 'iosxe'])
def test_group_source_overrides_global_and_missing_interface_fails(platform):
    global_source = 'ip tacacs source-interface Loopback99\n' + PREFIX
    assert status(run(global_source, platform), '2.4.2') == 'PASS'
    invalid_group = ('ip tacacs source-interface Loopback0\n' + PREFIX).replace(
        ' ip tacacs source-interface Loopback0', ' ip tacacs source-interface Loopback99')
    assert status(run(invalid_group, platform), '2.4.2') == 'FAIL'
    assert status(run(invalid_group, platform, 'partial'), '2.4.2') == 'NEEDS_REVIEW'
    unaddressed = PREFIX.replace(' ip address 192.0.2.1 255.255.255.255\n', '')
    assert status(run(unaddressed, platform), '2.4.2') == 'FAIL'
    assert status(run(unaddressed, platform, 'partial'), '2.4.2') == 'NEEDS_REVIEW'
    secondary = PREFIX.replace('ip address 192.0.2.1 255.255.255.255',
                               'ip address 192.0.2.1 255.255.255.255 secondary')
    assert status(run(secondary, platform), '2.4.2') == 'FAIL'
    unresolved = PREFIX.replace(' ip address 192.0.2.1 255.255.255.255',
        ' ip address 192.0.2.1 255.255.255.255\n ip address 192.0.2.2 future-option')
    assert status(run(unresolved, platform), '2.4.2') == 'NEEDS_REVIEW'
    vrf = PREFIX.replace(' server 198.51.100.10', ' ip vrf forwarding MGMT\n server 198.51.100.10')
    assert status(run(vrf, platform), '2.4.2') == 'NEEDS_REVIEW'
    ipv6 = PREFIX.replace('198.51.100.10', '2001:db8::1')
    assert status(run(ipv6, platform), '2.4.2') == 'NEEDS_REVIEW'


@pytest.mark.parametrize('platform', ['ios', 'iosxe'])
@pytest.mark.parametrize('suffix', [
    'key 1 prefer', 'version 4 key 1 source Loopback0 prefer',
    'source Loopback 0 key 1 version 4 prefer',
])
def test_ntp_combined_options(platform, suffix):
    result = run('ntp server vrf MGMT 198.51.100.20 ' + suffix, platform)
    server, = result.normalized['system']['ntp']['servers']
    assert server['association_type'] == 'server' and server['network_instance'] == 'MGMT'
    assert server['key_id'] == 1 and server['prefer'] is True
    assert status(result,'2.3.1.4') == status(result,'2.3.2') == 'PASS'


@pytest.mark.parametrize('platform', ['ios', 'iosxe'])
def test_ntp_peer_remove_reset_and_invalid_options(platform):
    peer = run('ntp peer 198.51.100.20 key 1 prefer', platform)
    assert peer.normalized['system']['ntp']['servers'][0]['association_type'] == 'peer'
    assert status(peer,'2.3.2') == 'FAIL'
    prior = 'ntp server 198.51.100.20 key 1 prefer'
    removed = run(prior + '\nno ntp server 198.51.100.20', platform)
    assert not removed.normalized['system']['ntp']['servers']
    assert status(removed,'2.3.2') == 'FAIL'
    retained = run(prior + '\nntp peer 198.51.100.20 key 2 prefer\nno ntp peer 198.51.100.20', platform)
    assert [item['association_type'] for item in retained.normalized['system']['ntp']['servers']] == ['server']
    assert status(retained, '2.3.1.4') == status(retained, '2.3.2') == 'PASS'
    for extra in ('no ntp server 198.51.100.20 future-option',
                  'no ntp server 198.51.100.20 key 1 prefer',
                  'default ntp server 198.51.100.20',
                  'ntp server 198.51.100.20 key 1 key 2 prefer'):
        result = run(prior + '\n' + extra, platform)
        assert status(result,'2.3.1.4') == status(result,'2.3.2') == 'NEEDS_REVIEW'
    assert status(run(prior, platform, 'partial'), '2.3.1.4') == 'NEEDS_REVIEW'


def test_lab_a_reproduction_if_available():
    path = original_fixture('LAB-A-CIS-HARDENED.cfg')
    if not path.is_file():
        pytest.skip('Optional local LAB-A fixture unavailable')
    result = analyze_request({'configuration':path.read_text(encoding='utf8'),
                              'os_family':'ios','input_completeness':'complete'},official=False)
    validate_public_response(result)
    for cid in ('1.1.2','1.1.3','1.1.4','1.1.6','1.1.7','1.1.8','1.1.9','1.1.10','1.1.11','2.3.1.4','2.3.2','2.4.2'):
        assert status(result,cid) == 'PASS'
    assert status(result,'1.2.4') == status(result,'1.2.5') == 'NEEDS_REVIEW'
    assert next(item.status for item in result.diagnostics if item.diagnostic_id=='NTP-REL-01') == 'CONSISTENT'
