"""Adversarial Junos parser/normalizer checks; all configurations are synthetic."""

import pytest

from juniper.normalize import normalize
from juniper.parser import JunosParseError, parse


def active_paths(result):
    return {fact.path for fact in result.facts if fact.active}


def test_hierarchical_set_and_xml_have_same_simple_facts():
    brace = 'system { host-name edge-1; services { ssh; } }'
    flat = 'set system host-name edge-1\nset system services ssh\n'
    xml = '<configuration><system><host-name>edge-1</host-name><services><ssh/></services></system></configuration>'
    normalized = [normalize(text, format=fmt) for text, fmt in (
        (brace, 'hierarchical'), (flat, 'set'), (xml, 'xml'))]
    assert [active_paths(item) for item in normalized] == [
        {('system', 'host-name', 'edge-1'), ('system', 'services', 'ssh')}
    ] * 3
    assert [item.common['system']['identity']['hostname'] for item in normalized] == ['edge-1'] * 3


def test_quotes_comments_and_multiline_lists_keep_values_and_lines():
    text = '''/* opening
       comment */
system {
  host-name "edge # west"; # comment
}
policy-options {
  prefix-list approved [
    "192.0.2.0/24"
    2001:db8::/32
  ];
}
'''
    facts = {fact.path: fact for fact in parse(text).facts}
    assert ('system', 'host-name', 'edge # west') in facts
    assert ('policy-options', 'prefix-list', 'approved', '192.0.2.0/24') in facts
    assert ('policy-options', 'prefix-list', 'approved', '2001:db8::/32') in facts
    assert facts[('policy-options', 'prefix-list', 'approved', '2001:db8::/32')].source.source_lines == (7, 9)


def test_inactive_parent_and_later_set_deactivate_are_inactive():
    brace = parse('inactive: system { services { ssh; } }')
    flat = parse('set system services ssh\ndeactivate system\n')
    assert not any(f.active for f in brace.facts)
    assert not any(f.active for f in flat.facts)


def test_supported_group_application_is_inherited_and_local_leaf_wins():
    config = normalize('''
groups {
  baseline { system { services { ssh; netconf { ssh; } } } }
}
system {
  apply-groups baseline;
  services { ssh { root-login deny; } }
}
''', input_completeness='complete', source_kind='committed')
    paths = {f.path: f for f in config.facts}
    assert paths[('system', 'services', 'netconf', 'ssh')].source.source_kind == 'inherited'
    assert ('system', 'services', 'ssh', 'root-login', 'deny') in paths
    assert not any(i.code == 'UNRESOLVED_GROUP' for i in config.issues)


def test_direct_local_value_overrides_group_value():
    config = normalize('''
groups { defaults { system { host-name inherited-name; } } }
system { apply-groups defaults; host-name explicit-name; }
''')
    assert ('system', 'host-name', 'explicit-name') in active_paths(config)
    assert ('system', 'host-name', 'inherited-name') not in active_paths(config)
    assert config.common['system']['identity']['hostname'] == 'explicit-name'


def test_inherited_and_local_services_with_distinct_names_coexist():
    config = normalize('''
groups { remote-access { system { services { telnet; } } } }
system { apply-groups remote-access; services { ssh; } }
''')
    paths = active_paths(config)
    assert ('system', 'services', 'ssh') in paths
    assert ('system', 'services', 'telnet') in paths
    assert next(f for f in config.facts if f.path == ('system', 'services', 'telnet')).source.source_kind == 'inherited'


def test_group_list_values_coexist_while_first_group_has_scalar_priority():
    config = normalize('''
groups {
  first { policy-options { prefix-list approved [ 192.0.2.0/24 198.51.100.0/24 ]; } system { host-name first-name; } }
  second { policy-options { prefix-list approved [ 203.0.113.0/24 ]; } system { host-name second-name; } }
}
system { apply-groups [ first second ]; }
policy-options { apply-groups [ first second ]; }
''')
    paths = active_paths(config)
    assert ('policy-options', 'prefix-list', 'approved', '192.0.2.0/24') in paths
    assert ('policy-options', 'prefix-list', 'approved', '198.51.100.0/24') in paths
    assert ('policy-options', 'prefix-list', 'approved', '203.0.113.0/24') in paths
    assert ('system', 'host-name', 'first-name') in paths
    assert ('system', 'host-name', 'second-name') not in paths


def test_local_list_values_override_duplicates_and_merge_with_other_inherited_values():
    config = normalize('''
groups { list-defaults { policy-options { prefix-list approved [ 192.0.2.0/24 198.51.100.0/24 ]; } } }
policy-options {
  apply-groups list-defaults;
  prefix-list approved [ 198.51.100.0/24 203.0.113.0/24 ];
}
''')
    paths = active_paths(config)
    assert ('policy-options', 'prefix-list', 'approved', '192.0.2.0/24') in paths
    assert ('policy-options', 'prefix-list', 'approved', '198.51.100.0/24') in paths
    assert ('policy-options', 'prefix-list', 'approved', '203.0.113.0/24') in paths


@pytest.mark.parametrize('text', [
    'groups { g { system { host-name x; } } }\nsystem { apply-groups missing; }',
    'groups { a { system { apply-groups b; } } b { system { apply-groups a; } } }\nsystem { apply-groups a; }',
])
def test_missing_or_cyclic_group_is_scoped_and_never_appears_resolved(text):
    config = normalize(text, input_completeness='complete', source_kind='committed')
    assert any(issue.code == 'UNRESOLVED_GROUP' and issue.scope == ('system',) for issue in config.issues)
    assert not config.covered('system')


def test_a_copied_and_tampered_normalized_document_is_not_trusted():
    from juniper.evaluation import View

    source = normalize('system { host-name edge-1; }', input_completeness='complete', source_kind='committed')
    tampered = source.model_copy(update={'facts': ()})
    assert View(tampered).has('system', 'host-name') is None


def test_universal_predicate_fails_when_any_applicable_object_fails():
    from juniper.evaluation import Decision, universal

    result = universal((Decision('PASS', 'ok'), Decision('FAIL', 'bad')), complete=True)
    assert result.status == 'FAIL'


def test_condition_wildcard_and_apply_groups_except_are_reported_conservatively():
    conditional = normalize('''groups {
  g { interfaces { <*> { when { product mx; } unit 0 { family inet; } } } }
}
interfaces { apply-groups g; }
''')
    assert any(i.code == 'CONDITIONAL_OR_WILDCARD_GROUP' and i.scope == ('interfaces',) for i in conditional.issues)
    assert not conditional.covered('interfaces')

    excluded = normalize('groups { g { system { services { ssh; } } } } system { apply-groups g; apply-groups-except g; }', input_completeness='complete', source_kind='committed')
    assert ('system', 'services', 'ssh') not in active_paths(excluded)


def test_interface_units_and_routing_instance_paths_are_preserved():
    config = normalize('''
interfaces { ge-0/0/0 { unit 0 { family inet { address 192.0.2.1/24; } } } }
routing-instances { blue { instance-type virtual-router; interface ge-0/0/0.0; } }
logical-systems { branch { interfaces { lo0 { unit 0 { family inet { address 198.51.100.1/32; } } } } } }
''')
    paths = active_paths(config)
    assert ('interfaces', 'ge-0/0/0', 'unit', '0', 'family', 'inet', 'address', '192.0.2.1/24') in paths
    assert ('routing-instances', 'blue', 'instance-type', 'virtual-router') in paths
    assert ('logical-systems', 'branch', 'interfaces', 'lo0', 'unit', '0', 'family', 'inet', 'address', '198.51.100.1/32') in paths
    assert 'ge-0/0/0.0' in {item['name'] for item in config.common['interfaces']}


def test_xml_routing_instance_and_logical_system_wrappers_match_hierarchical_paths():
    xml = '''<configuration>
  <routing-instances><instance><name>blue</name><instance-type>virtual-router</instance-type></instance></routing-instances>
  <logical-systems><logical-system><name>branch</name><interfaces><interface><name>lo0</name><unit><name>0</name><family><inet><address><name>192.0.2.1/24</name></address></inet></family></unit></interface></interfaces></logical-system></logical-systems>
</configuration>'''
    paths = active_paths(normalize(xml, format='xml'))
    assert ('routing-instances', 'blue', 'instance-type', 'virtual-router') in paths
    assert ('logical-systems', 'branch', 'interfaces', 'lo0', 'unit', '0', 'family', 'inet', 'address', '192.0.2.1/24') in paths


def test_firewall_term_order_is_preserved_in_brace_set_and_xml():
    brace = '''firewall { family inet { filter edge {
  term first { from { protocol tcp; } then accept; }
  term second { then discard; }
} } }'''
    flat = '''set firewall family inet filter edge term first from protocol tcp
set firewall family inet filter edge term first then accept
set firewall family inet filter edge term second then discard
'''
    xml = '''<configuration><firewall><family><inet><filter><name>edge</name>
<term><name>first</name><from><protocol>tcp</protocol></from><then><accept/></then></term>
<term><name>second</name><then><discard/></then></term>
</filter></inet></family></firewall></configuration>'''
    expected = [('firewall', 'family', 'inet', 'filter', 'edge', 'term', 'first'),
                ('firewall', 'family', 'inet', 'filter', 'edge', 'term', 'second')]
    observed = []
    for text, fmt in ((brace, 'hierarchical'), (flat, 'set'), (xml, 'xml')):
        facts = parse(text, format=fmt).facts
        terms = list(dict.fromkeys(f.path[:f.path.index('term') + 2] for f in facts if 'term' in f.path))
        observed.append(terms)
    assert observed == [expected, expected, expected]


def test_set_terminal_list_and_quoted_inactive_are_parsed_as_values():
    text = '''set policy-options prefix-list approved [ 192.0.2.0/24 198.51.100.0/24 ]
set system message "inactive:"
'''
    facts = parse(text, format='set').facts
    assert {f.path for f in facts} >= {
        ('policy-options', 'prefix-list', 'approved', '192.0.2.0/24'),
        ('policy-options', 'prefix-list', 'approved', '198.51.100.0/24'),
        ('system', 'message', 'inactive:'),
    }
    assert all(f.active for f in facts)


def test_set_multiline_terminal_list_is_parsed_without_treating_members_as_commands():
    text = '''set policy-options prefix-list approved [
  192.0.2.0/24
  198.51.100.0/24
]
set system host-name edge-2
'''
    facts = parse(text, format='set').facts
    assert ('policy-options', 'prefix-list', 'approved', '192.0.2.0/24') in {f.path for f in facts}
    assert ('policy-options', 'prefix-list', 'approved', '198.51.100.0/24') in {f.path for f in facts}
    assert ('system', 'host-name', 'edge-2') in {f.path for f in facts}


def test_parser_rejects_size_and_nesting_over_limits():
    from juniper.parser import MAX_BYTES, MAX_DEPTH

    with pytest.raises(JunosParseError):
        parse(' ' * (MAX_BYTES + 1))
    deeply_nested = 'x {' * (MAX_DEPTH + 1) + ' y; ' + '}' * (MAX_DEPTH + 1)
    with pytest.raises(JunosParseError):
        parse(deeply_nested, format='hierarchical')


@pytest.mark.parametrize('text,fmt', [
    ('system { host-name edge;', 'hierarchical'),
    ('set', 'set'),
    ('<configuration><system>', 'xml'),
    ('<!DOCTYPE configuration [<!ENTITY x "y">]><configuration/>', 'xml'),
])
def test_malformed_truncated_or_entity_xml_is_rejected(text, fmt):
    with pytest.raises(JunosParseError):
        parse(text, format=fmt)


def test_parser_rejects_capture_markers_and_script_commands():
    with pytest.raises(JunosParseError):
        parse('set system host-name edge\n[truncated]')
    with pytest.raises(JunosParseError):
        parse('delete system services ssh', format='set')


def test_xml_fact_source_lines_are_physical_document_lines():
    xml = '''<configuration>
  <system>
    <host-name>edge-1</host-name>
  </system>
</configuration>'''
    fact = next(f for f in parse(xml, format='xml').facts if f.path == ('system', 'host-name', 'edge-1'))
    assert fact.source.source_lines == (3,)


def test_secret_values_do_not_escape_normalized_facts():
    secret = 'very-secret-value-9281'
    result = normalize(f'system {{ root-authentication {{ encrypted-password "{secret}"; }} }}')
    rendered = repr(result.model_dump(mode='json'))
    assert secret not in rendered
    assert any(f.secret_kind == 'configured' for f in result.facts)
