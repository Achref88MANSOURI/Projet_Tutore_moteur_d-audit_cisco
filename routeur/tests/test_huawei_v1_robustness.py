"""Structural V1 witnesses. Synthetic text never qualifies the public capture."""
from itertools import product

import pytest

from huawei.audit_v1 import aggregate_statuses, analyze_configuration, evaluate_control
from huawei.audit_v1.catalogue import load_catalogue
from huawei.audit_v1.policy import parameter, read_policy
from huawei.audit_v1.qualification import qualify
from huawei.catalog import typed
from huawei.normalize import normalize_huawei
from huawei.parser import parse_huawei
from huawei.ttp_engine import extract_candidates
from huawei.v1_facts import FactIndex, Unresolved
from huawei.v1_syntax import FORMS, SECRET_FIELDS, TOKEN, audit_template

MODEL, RELEASE = 'NetEngine 8000 M8', 'V800R023C00SPC500'
CONTROLS, POLICIES, _ = load_catalogue()
CONTROL = {c['control_id']: c for c in CONTROLS}
RAW_VALUES = {'address': '192.0.2.27', 'wildcard': '0.0.0.255',
              'destination4': '198.51.100.7', 'destination_mask': '0.0.0.0',
              'source6': '2001:db8:77::3', 'discard_secret': 'LAB_SECRET_ALPHA',
              'discard_privacy': 'LAB_SECRET_BETA'}
DOMAIN_VALUES = {'n': '27', 'interface': 'GigabitEthernet 0/2/7', 'code': '255',
                 'usm_auth': 'sha2-256', 'usm_privacy': 'aes128',
                 'vlan_list': '107 to 109 210', 'log_options': 'port 5514 channel loghost'}


def captured(text):
    return normalize_huawei(parse_huawei(text, platform=MODEL, release=RELEASE,
                          export_kind='include-default', audit_v1=True), audit_v1=True)


def only(candidates, line, key):
    return [a for (physical, _), matches in candidates.items() if physical == line
            for rule, a in matches if rule.id == key]


def test_every_generated_form_through_ttp_and_typer():
    witnesses = []
    for row in FORMS.strip().splitlines():
        key, context, template = row.split(' ', 2)
        expected = {}
        def capture(match):
            field, domain = match.groups()
            value = (DOMAIN_VALUES.get(domain, domain.split('|')[0]) if domain
                     else RAW_VALUES.get(field, 'lab_ref'))
            if field not in SECRET_FIELDS:
                expected[field] = value
            return value
        command = TOKEN.sub(capture, template)
        witnesses.append(('v1_' + key, context, command, expected))
    rows = [(i, w[2]) for i, w in enumerate(witnesses, 1)]
    root = {i for i, w in enumerate(witnesses, 1) if w[1] == 'root'}
    result = extract_candidates(rows, root_lines=root, audit_v1=True)
    suffixed = extract_candidates([(i, cmd + ' unsupported-tail') for i, cmd in rows],
                                  root_lines=root, audit_v1=True)
    wrong_view = extract_candidates(rows, root_lines={i for i, _ in rows} - root, audit_v1=True)
    rules, _, _ = audit_template()
    for i, (key, _, command, expected) in enumerate(witnesses, 1):
        assert only(result, i, key) == [expected], (key, command)
        assert not only(suffixed, i, key), (key, command)
        assert not only(wrong_view, i, key), (key, command)
        typed(rules[key], expected)


@pytest.mark.parametrize('command,key,root', [
    ('stp shutdown', 'v1_stp_guard', False),
    ('stp root-protection extra', 'v1_stp_guard', False),
    ('stp', 'v1_stp_guard', False),
    ('ipv6 nd miss anti-attack rate-limit 100', 'v1_nd_rate_global', True),
    ('ipv4 nd na anti-attack rate-limit 100', 'v1_nd_rate_global', True),
    ('ipv6 nd na anti-attack rate-limit 01234567890', 'v1_nd_rate_global', True),
    ('protocol inbound ssh port 831', 'v1_netconf_port', False),
    ('acl ipv4 number 2000', 'v1_acl6', True),
    ('snmp-agent group v4 trial privacy', 'snmp_v3_group', True),
    ('ipv4-family unicast', 'v1_bgp_multicast', False),
    ('ipv6-family unicast', 'bgp_family', False),
    ('undo telnet ipv4 server enable', 'telnet_v6_disable', True),
])
def test_negative_forms(command, key, root):
    assert not only(extract_candidates([(1, command)], root_lines={1} if root else set(), audit_v1=True), 1, key)


@pytest.mark.parametrize('key,args', [
    ('v1_stp_guard', {'guard': 'disable'}),
    ('v1_nd_rate_global', {'kind': 'miss', 'count': '1'}),
    ('v1_netconf_port', {'family': 'ipv4', 'unexpected': '831'}),
    ('v1_route_header', {'code': '256', 'action': 'deny'}),
    ('v1_acl6_rule', {'action': 'deny', 'source6': '2001:db8::1', 'length': '129'}),
    ('v1_mbgp_limit', {'address': '192.0.2.5', 'count': '12', 'percent': '101'}),
    ('v1_vlan_batch', {'vlans': '4089 to 4095'}),
    ('v1_vlan_batch', {'vlans': '410 to 401'}),
    ('v1_vlan_batch', {'vlans': '401 to 410 408'}),
    ('v1_loghost_options', {'address': '192.0.2.5', 'options': 'port 0'}),
    ('v1_loghost_options', {'address': '192.0.2.5', 'options': 'port 7 port 8'}),
    ('v1_loghost_options', {'address': '192.0.2.5', 'options': 'ssl-policy a'}),
])
def test_domain_rejects_mutated_captures(key, args):
    with pytest.raises(ValueError):
        typed(audit_template()[0][key], args)


def test_ancestry_separates_unicast_and_multicast():
    config = captured('bgp 65017\n ipv4-family unicast\n  peer 192.0.2.27 route-limit 91\n'
                      ' ipv4-family multicast\n  filter-policy acl 2071 export\nreturn\n')
    assert [s.status for s in config.parsed.statements if s.command in ('v1_mbgp_limit', 'v1_bgp_export')] == ['invalid', 'invalid']


@pytest.mark.parametrize('first', [107, 501, 4080])
def test_vlan_range_and_view_identity(first):
    source = f'vlan batch {first} to {first+2}\n#\nvlan {first+1}\n#\n'
    port = f'interface GigabitEthernet0/2/7\n portswitch\n port default vlan {first+1}\n#\n'
    for text in (source+port, port+source, source.replace(' batch ', ' batch   ')+port):
        config = captured(text + 'return\n')
        relation, = [f for f in config.facts if f.key == 'access_vlan_reference']
        assert relation.state == 'declared' and len(relation.lines) == 2
    duplicated = captured(source+f'vlan batch {first+1}\n#\n'+port+'return\n')
    assert any(f.key == 'access_vlan_reference' and f.state == 'unresolved' for f in duplicated.facts)


def test_acl_renaming_empty_opaque_and_duplicate():
    for ident in (2007, 2173, 2999):
        for rules, accepted in (
            (' rule 5 permit source 192.0.2.0 0.0.0.255\n', True),
            ('', False),
            (' rule 5 permit source 192.0.2.0 0.0.0.255\n rule 5 permit source any\n', False),
            (' rule 5 permit source 192.0.2.0 0.0.0.255\n rule 10 deny destination 192.0.2.35\n', False),
            (' rule 5 permit source any\n rule 10 deny\n', False),
        ):
            index = FactIndex(captured(f'acl number {ident}\n{rules}#\nreturn\n'))
            if accepted:
                assert index.acl(ident, 'basic') == ident
            else:
                with pytest.raises(Unresolved):
                    index.acl(ident, 'basic')


@pytest.mark.parametrize('mode', ['inline', 'child', 'absent', 'duplicate'])
def test_traffic_policy_definition_and_mode(mode):
    definition = 'traffic policy Suite'
    if mode == 'inline': definition += ' share-mode'
    if mode == 'child': definition += '\n share-mode'
    if mode == 'duplicate': definition += ' share-mode\n#\ntraffic policy Suite'
    config = captured('acl number 3171\n rule 7 permit ip source 192.0.2.0 0.0.0.255\n#\n'
                      'traffic classifier Match operator or\n if-match acl 3171\n#\n'
                      'traffic behavior Mark\n#\n'+definition+'\n classifier Match behavior Mark\n#\n'
                      'interface GigabitEthernet0/2/7\n traffic-policy Suite inbound\n#\nreturn\n')
    index = FactIndex(config)
    scope = index.interface('gigabitethernet0/2/7')
    if mode in ('inline', 'child'):
        assert index.traffic_path(scope) == dict(policy_name='Suite', classifier='Match', behavior='Mark', acl_id=3171)
    else:
        with pytest.raises(Unresolved):
            index.traffic_path(scope)


def test_collector_identity_keeps_ports_channels_and_vpn_distinct():
    config = captured('info-center loghost 192.0.2.7 port 5514 channel A transport udp\n'
                      'info-center loghost 192.0.2.7 channel B port 5515 transport tcp ssl-policy Site\n'
                      'info-center loghost 192.0.2.7 vpn-instance Private transport udp\n'
                      'ssl policy Site\nreturn\n')
    objects = evaluate_control(FactIndex(config), CONTROL['MP-20'], None, 'sample', None, None)
    assert {o.object['port_si_précisé']: o.status for o in objects} == {5514: 'FAIL', 5515: 'PASS'}
    assert all(o.lines for o in objects)


def test_namespace_localization_does_not_promote_a_synthetic_capture():
    text = 'undo telnet server enable\ninfo-center unfamiliar-option\nreturn\n'
    operation = analyze_configuration(text, platform=MODEL, release=RELEASE, declared_complete=True)
    assert operation.audit.counts['NOT_VERIFIABLE'] == 69
    assert 'CAPTURE_SOURCE_OR_COMPLETENESS_UNPROVEN' in operation.audit.source['qualification_issues']

    # Unit test of the dependency gate with injected metadata, not an
    # authenticated capture or a call to the public configuration operation.
    config = captured(text)
    hypothetical = config.model_copy(update={'parsed': config.parsed.model_copy(
        update={'capture_echo_seen': True, 'declared_complete': True})})
    qualification = qualify(hypothetical)
    assert qualification.for_control(CONTROL['MP-02']) == ((), ())
    assert qualification.for_control(CONTROL['MP-20']) == (('CAPTURE_CONTAINS_UNQUALIFIED_LINES',), (2,))
    for unknown in ('feature not-qualified', 'info-center unknown\n sysname child', '~info-center unknown'):
        config = captured('undo telnet server enable\n'+unknown+'\nreturn\n')
        isolated = config.model_copy(update={'parsed': config.parsed.model_copy(
            update={'capture_echo_seen': True, 'declared_complete': True})})
        assert qualification_rejects_telnet(isolated)


def qualification_rejects_telnet(config):
    return 'CAPTURE_CONTAINS_UNQUALIFIED_LINES' in qualify(config).for_control(CONTROL['MP-02'])[0]


@pytest.mark.parametrize('left,right', list(product(('PASS','FAIL','NOT_APPLICABLE','NOT_VERIFIABLE'), repeat=2)))
def test_aggregation_precedence(left, right):
    expected = ('FAIL' if 'FAIL' in (left, right) else
                'NOT_VERIFIABLE' if 'NOT_VERIFIABLE' in (left, right) else
                'PASS' if 'PASS' in (left, right) else 'NOT_APPLICABLE')
    assert aggregate_statuses({left,right}) == expected
    assert aggregate_statuses(set()) == 'NOT_VERIFIABLE'


def test_policy_missing_target_does_not_mask_a_proven_fail():
    index = FactIndex(captured('ntp-service unicast-server 192.0.2.28\nntp-service unicast-server 192.0.2.29\nreturn\n'))
    target = {'device_id':'sample','instance_publique':'public','ipv4_serveur':'192.0.2.28'}
    row = {'target':target,'scope':'applies','parameters':{'approved_servers':['192.0.2.28']}}
    def statuses(rows):
        policy = {'profile_version':'1.0','controls':{'MP-30':rows}}
        res = evaluate_control(index, CONTROL['MP-30'], POLICIES['MP-30'], 'sample', policy, None)
        return {o.status for o in res}, aggregate_statuses({o.status for o in res})
    assert statuses([row]) == ({'PASS','NOT_VERIFIABLE'}, 'NOT_VERIFIABLE')
    excluded = {'target': target | {'ipv4_serveur': '192.0.2.29'},'scope':'excluded',
                'exemption': {'approved':True,'reference':'approved-7'}}
    assert statuses([row,excluded]) == ({'PASS','NOT_APPLICABLE'}, 'PASS')
    fail = row | {'parameters': {'approved_servers':['192.0.2.30']}}
    assert statuses([fail]) == ({'FAIL','NOT_VERIFIABLE'}, 'FAIL')
    assert statuses([row,row,excluded]) == ({'NOT_VERIFIABLE','NOT_APPLICABLE'}, 'NOT_VERIFIABLE')


def test_malformed_policy_json(tmp_path):
    for payload in ('{"profile_version": "1.0", "profile_version": "1.0"}',
                    '{"profile_version": "1.0", "x": NaN}', '{'):
        file = tmp_path / 'policy.json'
        file.write_text(payload)
        assert read_policy(file) is None


def policy_witness(spec):
    kind, bounds, name = spec['type'], spec['constraints'], spec['name']
    if isinstance(bounds, list):
        return bounds[0]
    if kind.startswith('array<'):
        item = bounds.get('items')
        return [item[0] if isinstance(item, list) else
                '192.0.2.7' if kind == 'array<IPv4>' else 'GigabitEthernet0/2/7']
    if kind == 'boolean':
        return bounds['const']
    if kind == 'object':
        return {'policy_name':'Suite','classifier':'Filter','behavior':'Mark','acl_id':3171}
    if kind == 'integer':
        if isinstance(bounds, dict):
            return bounds.get('minimum', 1)
        if 'ACL' in bounds:
            return 3007 if 'avancée' in bounds else 2007
        return 7
    return '65017:7' if name == 'expected_rd' else 'lab-7'


@pytest.mark.parametrize('control', sorted(POLICIES))
def test_policy_schema_domains(control):
    for spec in POLICIES[control]:
        if spec['name'] in ('scope','targets'):
            continue
        value = policy_witness(spec)
        assert parameter(spec, value) is not None
        with pytest.raises(ValueError):
            parameter(spec, None)
        if spec['type'] == 'integer':
            with pytest.raises(ValueError):
                parameter(spec, str(value))
        elif spec['type'].startswith('array<'):
            with pytest.raises(ValueError):
                parameter(spec, [])


def test_deliberate_loose_ttp_mutation_is_detected_after_extraction():
    from ttp import ttp

    rules, _, source = audit_template()
    needle = next(line for line in source.splitlines() if 'root' in line and 'loop' in line
                  and line.startswith('V1_PATTERN_'))
    corrupted = source.replace(needle, needle.split('=', 1)[0] + "= '[^ ]+'")
    engine = ttp(data='\nVRPROW interface 1 stp disable VRPEND\n', template=corrupted)
    engine.parse(one=True)
    args, = engine.result()[0][0]['v1_stp_guard']
    assert args.pop('row_id') == '1'
    with pytest.raises(ValueError, match='CAPTURE_DOMAIN'):
        typed(rules['v1_stp_guard'], args)
