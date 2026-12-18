"""Routing gaps must block only predicates they can change."""
from tests.original_fixtures import original_fixture

import pytest

from audit.resolvers.routing import resolve_routing
from audit.rules.cis_routing import RoutingContext, evaluate
from cli import normalize
from web_analysis import analyze_request


CONFIG = '''hostname EXAMPLE
key chain TEST_KEYS
 key 1
  key-string synthetic-test-value
interface Ethernet0/0
 ip address 10.0.0.1 255.255.255.0
 ip rip authentication mode md5
 ip rip authentication key-chain TEST_KEYS
 ip ospf message-digest-key 1 md5 synthetic-test-value
 ip unreachables
 load-interval 300
 carrier-delay 2
router eigrp CORE
 address-family ipv4 unicast autonomous-system 100
  af-interface default
   authentication mode md5
   authentication key-chain TEST_KEYS
  exit-af-interface
  network 10.0.0.0 0.0.0.255
 exit-address-family
router ospf 1
 area 0 authentication message-digest
 network 10.0.0.0 0.0.0.255 area 0
router rip
 version 2
 network 10.0.0.0
end
'''

CONTROLS = ([f'3.3.1.{i}' for i in range(1, 8)] +
            [f'3.3.2.{i}' for i in range(1, 3)] +
            [f'3.3.3.{i}' for i in range(1, 6)])


def resolved(config=CONFIG, platform='ios', completeness='complete'):
    raw = normalize(config, os_family=platform, official=False)
    graph = resolve_routing(raw, input_completeness=completeness, platform_family=platform)
    return raw, graph


def status(raw, graph, cid):
    return evaluate(raw, {'id': cid}, RoutingContext(graph))[0].value


@pytest.mark.parametrize('platform', ['ios', 'iosxe'])
def test_independent_interface_gaps_remain_visible_without_blocking(platform):
    raw, graph = resolved(platform=platform)
    assert [status(raw, graph, cid) for cid in CONTROLS] == ['PASS'] * 14
    issues = raw['routing']['integrity_issues']
    assert len(issues) == 3
    assert all(i['protocol'] == 'interface' and i['reason'] == 'UNRECOGNIZED'
               and i['routing_auth_independent'] is True for i in issues)
    for scope in graph.scopes:
        if scope.protocol == 'eigrp':
            assert scope.relations[0].authentication.mode.origin == 'inherited'
            assert scope.relations[0].authentication.key_chain.origin == 'inherited'
        elif scope.protocol == 'ospf':
            assert scope.relations[0].authentication.mode.origin == 'inherited'
        elif scope.protocol == 'rip':
            assert scope.relations[0].authentication.key_chain.status == 'RESOLVED'


@pytest.mark.parametrize('platform', ['ios', 'iosxe'])
def test_partial_input_never_becomes_a_positive_inventory_claim(platform):
    raw, graph = resolved(platform=platform, completeness='partial')
    assert all(status(raw, graph, cid) == 'NEEDS_REVIEW' for cid in CONTROLS)


@pytest.mark.parametrize(('extra', 'affected'), [
    (' ip ospf authentication future-extension', '3.3.2.2'),
    (' ip rip authentication future-extension', '3.3.3.5'),
    (' ip authentication future eigrp 100', '3.3.1.7'),
    (' ip unreachables future-extension', '3.3.2.2'),
    (' carrier-delay 2 future-extension', '3.3.3.5'),
    (' address-family invented', '3.3.1.6'),
])
def test_unknown_potential_rewrites_block_affected_control(extra, affected):
    if extra.startswith(' address-family'):
        config = CONFIG.replace('router eigrp CORE\n', 'router eigrp CORE\n' + extra + '\n')
    else:
        config = CONFIG.replace(' ip unreachables\n', extra + '\n ip unreachables\n')
    raw, graph = resolved(config)
    assert status(raw, graph, affected) == 'NEEDS_REVIEW'
    assert any(not i.get('routing_auth_independent') for i in raw['routing']['integrity_issues'])


def test_key_chain_gaps_are_control_specific_and_diagnostics_keep_original_pointers():
    config = CONFIG.replace('  key-string synthetic-test-value\n',
                            '  key-string synthetic-test-value\n  future-key-feature 1\n')
    raw, graph = resolved(config)
    assert status(raw, graph, '3.3.1.3') == 'NEEDS_REVIEW'
    assert status(raw, graph, '3.3.3.3') == 'NEEDS_REVIEW'
    for cid in ('3.3.1.4', '3.3.1.5', '3.3.1.7', '3.3.2.1', '3.3.2.2', '3.3.3.5'):
        assert status(raw, graph, cid) == 'PASS'
    _, pointers, _ = evaluate(raw, {'id': '3.3.1.3'}, RoutingContext(graph))
    assert any(path[:2] == ['routing', 'integrity_issues'] and
               raw['routing']['integrity_issues'][int(path[2])]['protocol'] == 'key_chain'
               for path in pointers)


@pytest.mark.parametrize('platform', ['ios', 'iosxe'])
def test_key_chain_gaps_are_scoped_to_referenced_chain(platform):
    extra = '''key chain OTHER_KEYS
 key 3
  key-string synthetic-other-value
  future-key-feature 1
'''
    config = CONFIG.replace('end\n', extra + 'end\n')
    raw, graph = resolved(config, platform)
    assert any(i.get('key_chain_owner') == 'OTHER_KEYS' for i in raw['routing']['integrity_issues'])
    assert status(raw, graph, '3.3.1.3') == 'PASS'
    assert status(raw, graph, '3.3.3.3') == 'PASS'
    config = config.replace('ip rip authentication key-chain TEST_KEYS',
                            'ip rip authentication key-chain OTHER_KEYS')
    raw, graph = resolved(config, platform)
    assert status(raw, graph, '3.3.1.3') == 'PASS'
    assert status(raw, graph, '3.3.3.3') == 'NEEDS_REVIEW'


def test_distinct_issues_sharing_a_source_line_do_not_mask_each_other():
    config = CONFIG.replace('end\n',
        'key chain OTHER_KEYS\n key 3\n  future-key-feature 1\nend\n')
    raw, _ = resolved(config)
    chain_gap = next(i for i in raw['routing']['integrity_issues'] if i.get('key_chain_owner') == 'OTHER_KEYS')
    raw['routing']['integrity_issues'].append({
        'protocol': 'rip', 'source_line': chain_gap['source_line'], 'reason': 'UNRECOGNIZED',
    })
    graph = resolve_routing(raw, input_completeness='complete', platform_family='ios')
    verdict, pointers, _ = evaluate(raw, {'id': '3.3.3.3'}, RoutingContext(graph))
    assert verdict.value == 'NEEDS_REVIEW'
    assert any(path[:2] == ['routing', 'integrity_issues'] and
               raw['routing']['integrity_issues'][int(path[2])]['protocol'] == 'rip'
               for path in pointers)


def test_missing_ospf_key_and_missing_rip_reference_are_not_passes():
    no_ospf_key = CONFIG.replace(' ip ospf message-digest-key 1 md5 synthetic-test-value\n', '')
    raw, graph = resolved(no_ospf_key)
    assert status(raw, graph, '3.3.2.1') == 'PASS'
    assert status(raw, graph, '3.3.2.2') == 'FAIL'
    missing_chain = CONFIG.replace('ip rip authentication key-chain TEST_KEYS',
                                   'ip rip authentication key-chain MISSING_KEYS')
    raw, graph = resolved(missing_chain)
    assert status(raw, graph, '3.3.3.1') == 'FAIL'
    assert status(raw, graph, '3.3.3.5') == 'PASS'
    raw, graph = resolved(missing_chain, completeness='partial')
    assert status(raw, graph, '3.3.3.1') == 'NEEDS_REVIEW'


@pytest.mark.parametrize('platform', ['ios', 'iosxe'])
def test_local_removals_do_not_inherit_the_removed_association(platform):
    eigrp = CONFIG.replace('  exit-af-interface\n',
        '  exit-af-interface\n  af-interface Ethernet0/0\n'
        '   no authentication key-chain\n  exit-af-interface\n')
    raw, graph = resolved(eigrp, platform)
    assert status(raw, graph, '3.3.1.6') == 'FAIL'
    assert status(raw, graph, '3.3.1.7') == 'PASS'
    rip = CONFIG.replace(' ip rip authentication key-chain TEST_KEYS',
                         ' ip rip authentication key-chain TEST_KEYS\n no ip rip authentication key-chain')
    raw, graph = resolved(rip, platform)
    assert status(raw, graph, '3.3.3.1') == 'FAIL'
    assert status(raw, graph, '3.3.3.5') == 'PASS'


def test_unrecognized_area_rewrite_cannot_confirm_a_stale_failure():
    config = CONFIG.replace(' area 0 authentication message-digest',
                            ' area 0 authentication null\n area 0 authentication future-mode')
    raw, graph = resolved(config)
    assert status(raw, graph, '3.3.2.1') == 'NEEDS_REVIEW'


def test_legacy_issue_without_classifier_remains_conservative():
    raw, _ = resolved()
    for issue in raw['routing']['integrity_issues']:
        issue.pop('routing_auth_independent', None)
    graph = resolve_routing(raw, input_completeness='complete', platform_family='ios')
    assert status(raw, graph, '3.3.2.2') == 'NEEDS_REVIEW'
    assert status(raw, graph, '3.3.3.5') == 'NEEDS_REVIEW'
    # EIGRP structure does not depend on interface authentication or membership.
    assert status(raw, graph, '3.3.1.4') == 'PASS'


def test_supplied_lab_c_reproduction_when_available():
    fixture = original_fixture('LAB-C-CIS-MIXED.cfg')
    if not fixture.is_file():
        pytest.skip('Optional local reproduction is unavailable')
    result = analyze_request({'configuration': fixture.read_text(encoding='utf-8'),
                              'os_family': 'ios', 'input_completeness': 'complete'}, official=False)
    findings = {f.check_id.removeprefix('CIS-'): f.status.value for f in result.audit.findings}
    assert [findings[cid] for cid in CONTROLS] == ['PASS'] * 8 + ['FAIL'] + ['PASS'] * 5
