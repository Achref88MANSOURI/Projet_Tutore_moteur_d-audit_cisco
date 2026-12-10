"""Independent Junos rule checks against synthetic, explicitly committed input.

Benchmark PDF page references below are PDF folios (printed page number is one
lower in the extracted copy). Tests exercise behavior through normalize, View,
and AUTOMATED_RULES; they do not call rule helpers directly.
"""

from juniper.evaluation import View
from juniper.models import Fact, JunosConfiguration, Source
from juniper.normalize import normalize
from juniper.rules import AUTOMATED_RULES


def evaluate(rule_id, config, *, completeness='complete', source_kind='committed', context=None, platform=None):
    document = normalize(config, input_completeness=completeness, source_kind=source_kind,
                         platform=platform, format=None)
    return AUTOMATED_RULES[rule_id](View(document, context=context))


def test_bgp_authentication_is_universal_across_effective_neighbors():
    # CIS Juniper OS Benchmark 2.1.0, PDF pp. 103-104: every configured neighbor,
    # with keys inherited from global, group, or neighbor hierarchy.
    config = '''system { host-name edge-1; }
protocols { bgp { group upstream {
  neighbor 192.0.2.1 { authentication-key "synthetic-key-one"; }
  neighbor 192.0.2.2 { peer-as 64502; }
} } }'''
    assert evaluate('4.1.1', config).status == 'FAIL'


def test_partial_bgp_neighbor_inventory_cannot_pass_by_omission():
    # PDF pp. 103-104 compares authentication coverage to all configured peers.
    config = '''system { host-name edge-1; }
protocols { bgp { group upstream { neighbor 192.0.2.1; } } }'''
    assert evaluate('4.1.1', config, completeness='partial').status == 'NEEDS_REVIEW'


def test_bgp_hidden_unapplied_group_does_not_create_an_effective_peer():
    # PDF p. 103 says the check counts configured operational neighbors; an
    # unapplied group is not an effective BGP peer.
    config = '''system { host-name edge-1; }
groups { unused { protocols { bgp { group dormant {
  neighbor 192.0.2.9 { authentication-key "synthetic-key"; }
} } } } }'''
    assert evaluate('4.1.1', config).status == 'NOT_APPLICABLE'


def test_bgp_authentication_applies_to_all_routing_instance_scopes():
    # PDF pp. 103-104 requires authentication for each configured BGP neighbor.
    config = '''system { host-name edge-1; }
routing-instances {
  blue { protocols { bgp { group uplink { neighbor 192.0.2.1 { authentication-key "synthetic-key"; } } } } }
  red { protocols { bgp { group uplink { neighbor 198.51.100.1 { peer-as 64512; } } } } }
}'''
    assert evaluate('4.1.1', config).status == 'FAIL'


def test_ospf_authentication_checks_active_interfaces_but_skips_passive():
    # PDF pp. 139-140: OSPF authentication is per interface and the audit count
    # is the number of interfaces on which OSPF is configured.
    config = '''system { host-name edge-1; }
protocols { ospf { area 0.0.0.0 {
  interface ge-0/0/0.0 { authentication { md5 1 { key "synthetic-md5"; } } }
  interface ge-0/0/1.0 { passive; }
} } }'''
    assert evaluate('4.3.1', config).status == 'PASS'


def test_disabled_ospf_protocol_has_no_active_interface_authentication_target():
    # The PDF audit (pp. 139-140) counts operational OSPF interfaces; a
    # protocol-level disable makes configured interface stanzas inactive.
    config = '''system { host-name edge-1; }
protocols { ospf { disable; area 0.0.0.0 { interface ge-0/0/0.0; } } }'''
    assert evaluate('4.3.1', config).status == 'NOT_APPLICABLE'


def test_ntp_loopback_is_not_an_external_time_source():
    # CIS PDF pp. 288-289 explicitly requires an NTP server external to the
    # device; the audit excludes boot-server and counts configured servers.
    config = 'system { host-name edge-1; ntp { server 127.0.0.1; } }'
    assert evaluate('6.7.1', config).status == 'FAIL'


def test_ntp_multiple_server_requirement_counts_distinct_sources():
    # CIS PDF pp. 291-292 requires at least three distinct external servers.
    config = '''system { host-name edge-1; ntp {
  server 192.0.2.10;
  server 192.0.2.11;
  server 192.0.2.12;
} }'''
    assert evaluate('6.7.2', config).status == 'PASS'


def test_ntp_boot_server_and_unresolved_hostname_do_not_satisfy_external_server_count():
    # PDF pp. 288-294 excludes boot-server and counts actual external servers.
    boot_only = 'system { host-name edge-1; ntp { boot-server 192.0.2.12; } }'
    unresolved = 'system { host-name edge-1; ntp { server time.example.invalid; } }'
    assert evaluate('6.7.1', boot_only).status == 'FAIL'
    assert evaluate('6.7.1', unresolved).status == 'NEEDS_REVIEW'


def test_partial_source_does_not_turn_absence_into_a_service_pass():
    # PDF pp. 427-428 requires Telnet disabled; incomplete evidence cannot prove
    # that an omitted service stanza is absent from the committed device config.
    config = 'system { host-name edge-1; }'
    assert evaluate('6.10.6', config, completeness='partial').status == 'NEEDS_REVIEW'


def test_external_aaa_allows_implicit_local_fallback_but_not_explicit_password_order():
    # CIS PDF pp. 222-226: use external AAA; local-only password in the order
    # is prohibited, while local accounts can be reserved for external AAA loss.
    assert evaluate('6.3.1', 'system { authentication-order tacplus; }').status == 'PASS'
    assert evaluate('6.3.2', 'system { authentication-order tacplus; }').status == 'PASS'
    explicit_local = 'system { authentication-order [ tacplus password ]; }'
    assert evaluate('6.3.1', explicit_local).status == 'PASS'
    assert evaluate('6.3.2', explicit_local).status == 'FAIL'
    assert evaluate('6.3.1', 'system { authentication-order password; }').status == 'FAIL'


def test_unqualified_defaults_stay_unknown_and_qualified_defaults_are_applied():
    # CIS PDF p. 298 states NTP v4 is default when a server is explicitly set;
    # matrix requires historical platform/release qualification before using it.
    ntp = 'system { host-name edge-1; ntp { server 192.0.2.11; } }'
    assert evaluate('6.7.4', ntp).status == 'NEEDS_REVIEW'
    qualified_ntp = 'version 15.1R7; system { host-name edge-1; ntp { server 192.0.2.11; } }'
    assert evaluate('6.7.4', qualified_ntp, platform='mx240').status == 'PASS'
    assert evaluate('6.7.4', qualified_ntp, platform='mx204').status == 'NEEDS_REVIEW'


def test_candidate_source_is_not_complete_committed_evidence():
    # Complete candidate data still does not represent the committed device state.
    config = 'system { host-name edge-1; }'
    assert evaluate('6.10.6', config, source_kind='candidate').status == 'NEEDS_REVIEW'
    assert evaluate('6.10.6', config, source_kind='unknown').status == 'NEEDS_REVIEW'
    assert evaluate('6.10.6', config, completeness='unknown').status == 'NEEDS_REVIEW'


def test_ssh_absence_on_unqualified_platform_is_not_proven_not_applicable():
    # CIS PDF pp. 342-343 says SSH is enabled by default on most platforms;
    # without a qualified platform/release, absent config cannot prove absence.
    config = 'system { host-name edge-1; }'
    assert evaluate('6.10.1.2', config).status == 'NEEDS_REVIEW'


def test_unqualified_absent_ssh_protocol_version_is_not_a_proven_failure():
    # CIS PDF pp. 334-335 documents v2 as the default on current platforms;
    # an omitted value without platform/release proof cannot establish v1.
    config = 'system { host-name edge-1; services { ssh; } }'
    assert evaluate('6.10.1.2', config).status == 'NEEDS_REVIEW'


def test_explicitly_disabled_ssh_is_not_applicable():
    # PDF pp. 334-335 applies the version check when SSH is enabled.
    config = 'system { services { ssh { disable; } } }'
    assert evaluate('6.10.1.2', config).status == 'NOT_APPLICABLE'


def test_telnet_static_procedure_requires_no_active_directive():
    # J13.2 normative_review.md, CIS printed pp. 427-428: the static audit
    # requires no active directive; it does not certify a runtime listener.
    absent = 'system { host-name edge-1; }'
    disabled = 'system { services { telnet { disable; } } }'
    assert evaluate('6.10.6', absent).status == 'PASS'
    assert evaluate('6.10.6', disabled).status == 'FAIL'


def test_explicitly_disabled_ftp_and_ssh_have_distinct_applicability():
    # FTP is prohibited (PDF pp. 431-432); disabled SSH makes SSH-specific
    # controls inapplicable (PDF pp. 334-335).
    ftp = 'system { services { ftp { disable; } } }'
    ssh = 'system { services { ssh { disable; } } }'
    # An active synthetic ftp/disable stanza is not removal of the directive.
    assert evaluate('6.10.8', ftp).status == 'FAIL'
    assert evaluate('6.10.1.2', ssh).status == 'NOT_APPLICABLE'


def test_ssh_server_rule_does_not_treat_a_user_public_key_as_server_setting():
    # PDF pp. 334-335 audits the SSH server's protocol-version at system/services/ssh.
    config = '''system { host-name edge-1; login { user admin {
  authentication { ssh-ed25519 "synthetic-public-key"; }
} } }'''
    assert evaluate('6.10.1.2', config).status == 'NEEDS_REVIEW'


def test_ftp_and_dhcp_defaults_are_not_inferred_from_missing_configuration():
    # CIS static FTP audit pp. 431-432 tests absence of an active directive.
    # The default conflict is not used as evidence; DHCP pp. 436-438 is separate.
    config = 'system { host-name edge-1; }'
    assert evaluate('6.10.8', config).status == 'PASS'
    assert evaluate('6.10.10', config).status == 'NEEDS_REVIEW'


def test_snmp_common_string_and_oob_rules_review_unclassified_or_unqualified_facts():
    # CIS PDF pp. 185-187 classifies common community names; pp. 200-205 require
    # interface binding and qualified OOB interface roles.
    community = 'snmp { community public { authorization read-only; } }'
    assert evaluate('5.1', community).status == 'FAIL'
    safe_community = 'snmp { community site-read-only { authorization read-only; } }'
    assert evaluate('5.1', safe_community).status == 'PASS'
    snmp = 'snmp { interface ge-0/0/0; }'
    assert evaluate('5.9', snmp).status == 'NEEDS_REVIEW'


def test_oob_snmp_binding_requires_every_interface_to_match_qualified_oob_role():
    # CIS PDF pp. 200-205: configured SNMP interfaces must be OOB-only.
    config = '''system { host-name edge-1; }
interfaces { fxp0 { unit 0 { family inet { address 192.0.2.1/24; } } }
ge-0/0/0 { unit 0 { family inet { address 198.51.100.1/24; } } } }
snmp { interface fxp0.0; }'''
    context = {'oob_management_interfaces': ('fxp0',)}
    assert evaluate('5.9', config, context=context).status == 'PASS'
    non_oob = config.replace('interface fxp0.0;', 'interface ge-0/0/0.0;')
    assert evaluate('5.9', non_oob, context=context).status == 'FAIL'


def test_missing_snmp_classification_annotation_stays_reviewable():
    # PDF p. 186 enumerates five common strings. If classification metadata is
    # absent, a safe verdict must not be inferred from the redacted identifier.
    from juniper.normalize import _seal

    source = normalize('snmp { community site-read { authorization read-only; } }',
                       input_completeness='complete', source_kind='committed')
    facts = tuple(fact.model_copy(update={'annotations': {}}) for fact in source.facts)
    missing_classification = source.model_copy(update={'facts': facts})
    missing_classification._producer_seal = _seal(missing_classification)
    assert AUTOMATED_RULES['5.1'](View(missing_classification)).status == 'NEEDS_REVIEW'


def test_archive_uri_credentials_are_redacted_while_transport_stays_auditable():
    # CIS PDF pp. 207-210 audits archive destinations; the URI scheme is needed
    # for the transport rule, while username/password/path values must not leak.
    secret = 'synthetic-uri-password-934'
    config = f'system {{ archival {{ configuration {{ archive-sites {{ "scp://backup:{secret}@192.0.2.9/config"; }} }} }} }}'
    document = normalize(config, input_completeness='complete', source_kind='committed')
    view = View(document)
    assert AUTOMATED_RULES['6.2.2'](view).status == 'PASS'
    assert secret not in repr(document.model_dump(mode='json'))
    assert any(f.annotations.get('uri_scheme') == 'scp' for f in document.facts)


def test_root_ssh_key_material_is_redacted_but_still_detected():
    # CIS PDF pp. 328-332 prohibits root SSH key authentication.
    secret = 'synthetic-ssh-key-material-221'
    config = f'system {{ root-authentication {{ ssh-ed25519 "{secret}"; }} }}'
    document = normalize(config, input_completeness='complete', source_kind='committed')
    assert AUTOMATED_RULES['6.9.3'](View(document)).status == 'FAIL'
    assert secret not in repr(document.model_dump(mode='json'))


def test_no_audit_rule_accepts_untrusted_api_or_tampered_normalized_facts():
    # A client-created JunosConfiguration and a model_copy retaining a stale
    # producer seal are not parser-produced effective evidence.
    untrusted = JunosConfiguration(
        source_format='hierarchical', source_kind='committed', input_completeness='complete',
        document_id='client-supplied', common={},
        facts=(Fact(path=('system', 'services', 'telnet'), source=Source()),),
    )
    assert AUTOMATED_RULES['6.10.6'](View(untrusted)).status != 'PASS'

    genuine = normalize('system { host-name edge-1; }', input_completeness='complete', source_kind='committed')
    tampered = genuine.model_copy(update={'facts': (
        Fact(path=('system', 'services', 'telnet', 'disable'), source=Source()),
    )})
    assert AUTOMATED_RULES['6.10.6'](View(tampered)).status != 'PASS'
