"""Independent examples for contract-driven omission and applicability."""
from test_nokia_resolution_v12 import audit, router


def test_defaults_do_not_fabricate_paths_or_mask_invalid_input():
    findings = audit({})
    assert findings[760]['status'] == 'FAIL'
    assert [check['observed'] for check in findings[760]['checks']] == [5, 5]
    assert all(check['resolution']['origin'] == 'YANG_DEFAULT' and not check['evidence']
               for check in findings[760]['checks'])
    assert findings[764]['checks'][0]['resolution']['resolution_status'] == 'ABSENT_CONFIRMED'
    assert findings[825]['status'] == 'NOT_APPLICABLE'
    invalid = audit({'system': {'login-control': {'ssh': {'inbound-max-sessions': False,
                                                         'outbound-max-sessions': 3}}}})
    assert invalid[760]['status'] == 'NEEDS_REVIEW'
    assert invalid[760]['technical_issue']


def test_explicit_fdb_limit_and_required_ntp():
    cfg = {'service': {'vpls': [{'service-name': 'x'}]}}
    assert audit(cfg)[825]['status'] == 'FAIL'
    cfg['service']['vpls'][0]['fdb'] = {'table': {'size': 500}}
    assert audit(cfg)[825]['status'] == 'PASS'
    assert audit({'system': {'time': {'ntp': {}}}})[794]['status'] == 'FAIL'


def test_no_effective_limiter_on_ebgp_fails_and_disabled_peer_is_inapplicable():
    scope = router(4)
    group = scope['bgp']['group'][0]
    group['peer-as'] = 64513
    result = audit({'router': [scope]})
    assert [result[key]['status'] for key in (827, 856, 890)] == ['FAIL'] * 3
    assert result[827]['checks'][0]['resolution']['origin'] == 'YANG_DEFAULT'
    scope['bgp']['neighbor'][0]['admin-state'] = 'disable'
    assert all(audit({'router': [scope]})[key]['status'] == 'NOT_APPLICABLE' for key in (827,856,890))


def test_group_selector_and_lower_branch_precedence():
    scope = router(4)
    group = scope['bgp']['group'][0]
    group['peer-as'] = 64513
    global_group = {'name': 'root', 'router': [{'router-name': '<.*>', 'bgp': {
        'group': [{'group-name': 'internal', 'enforce-first-as': False}],
    }}]}
    local_group = {'name': 'near', 'router': [{'router-name': 'Base', 'bgp': {
        'group': [{'group-name': '<int.*>', 'enforce-first-as': True}],
    }}]}
    config = {'router': [scope], 'groups': {'group': [global_group, local_group]}, 'apply-groups': ['root']}
    scope['bgp']['apply-groups'] = ['near']
    finding = audit(config)[827]
    assert finding['status'] == 'PASS'
    assert finding['checks'][0]['resolution']['origin'] == 'GROUP_INHERITED'
    scope['bgp']['group'][0]['enforce-first-as'] = False
    assert audit(config)[827]['status'] == 'FAIL'


def test_invalid_protocol_container_is_not_na():
    findings = audit({'router': [{'router-name': 'Base', 'bgp': []}]})
    assert all(findings[key]['technical_issue'] for key in (827,830,856,890))
    assert all(findings[key]['status'] == 'NEEDS_REVIEW' for key in (827,830,856,890))
    assert findings[764]['status'] == 'FAIL'


def test_ldp_uses_system_default_then_link_override():
    scope = router(4)
    scope['interface'].append({'interface-name': 'wan', 'port': '1/1/1',
                               'ipv4': {'primary': {'address': '192.0.2.8', 'prefix-length': 24}}})
    link = {'ip-int-name': 'wan', 'ipv4': {'admin-state': 'enable'}}
    scope['ldp'] = {'interface-parameters': {'interface': [link]}}
    finding = audit({'router': [scope]})[832]
    assert finding['status'] == 'PASS'
    assert finding['checks'][0]['resolution']['source_origin'] == 'YANG_DEFAULT'
    link['ipv4']['transport-address'] = 'interface'
    assert audit({'router': [scope]})[832]['status'] == 'FAIL'


def test_cpm_order_and_default_are_effective():
    rules = [{'entry-id': 1, 'match': {'protocol': 'tcp'}, 'action': {'accept': [None]}},
             {'entry-id': 2, 'match': {'protocol': 'icmp', 'fragment': 'true'}, 'action': {'drop': [None]}}]
    cpm = {'ip-filter': {'admin-state': 'enable', 'entry': rules}}
    cfg = {'system': {'security': {'cpm-filter': cpm}}}
    assert audit(cfg)[891]['status'] == 'PASS'
    rules.pop()
    assert audit(cfg)[891]['status'] == 'FAIL'
    cpm['default-action'] = 'drop'
    assert audit(cfg)[891]['status'] == 'PASS'
