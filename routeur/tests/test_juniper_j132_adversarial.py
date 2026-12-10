"""Independent adversarial checks for the J13.2 Junos corrections.

Expected results follow the documented static CIS scope and the Junos
inheritance model; tests do not snapshot implementation-produced outputs.
"""
import pytest

from juniper.evaluation import View
from juniper.normalize import normalize
from juniper.parser import JunosParseError
from juniper.rules import AUTOMATED_RULES


def doc(text, *, fmt=None, source="committed", completeness="complete"):
    return normalize(text, format=fmt, source_kind=source,
                     input_completeness=completeness)


def status(control, text, **kwargs):
    return AUTOMATED_RULES[control](View(doc(text, **kwargs))).status


def test_unsupported_xml_sibling_cannot_leave_a_positive_syslog_result():
    xml = """<configuration><system><host-name>edge</host-name><syslog>
    <host><name>192.0.2.20</name><contents><name>any</name><info/></contents>
    <mystery><authorization><none/></authorization></mystery></host>
    </syslog></system></configuration>"""
    normalized = doc(xml, fmt="xml")
    assert any(issue.code == "UNSUPPORTED_XML_SHAPE" for issue in normalized.issues)
    # The recognized selector cannot prove full facility coverage when the
    # same host has an unrecognized native restriction.
    assert AUTOMATED_RULES["6.12.1"](View(normalized)).status == "NEEDS_REVIEW"


def test_rpc_error_cannot_be_hidden_by_a_valid_configuration_element():
    xml = """<rpc-reply><rpc-error><error-message>truncated response</error-message></rpc-error>
    <configuration><system><host-name>edge</host-name></system></configuration></rpc-reply>"""
    with pytest.raises(JunosParseError):
        doc(xml, fmt="xml")


def test_syslog_any_any_qualifies_but_duplicate_positive_selectors_do_not():
    any_any = "set system syslog host 192.0.2.20 any any"
    duplicate = ("set system syslog host 192.0.2.20 any info\n"
                 "set system syslog host 192.0.2.20 any any")
    assert status("6.12.1", any_any) == "PASS"
    # The benchmark accepts either threshold. With both active, effective
    # precedence is release-sensitive, so neither positive selector is chosen.
    assert status("6.12.1", duplicate) == "NEEDS_REVIEW"


def test_syslog_quorum_excludes_one_filtered_host_and_canonicalizes_ip_identity():
    config = """set system syslog host 192.0.2.20 any info
set system syslog host 192.0.2.21 any any
set system syslog host 192.0.2.21 authorization none
set system syslog host 192.0.2.22 any warning
"""
    assert status("6.12.1", config) == "PASS"
    assert status("6.12.2", config) == "FAIL"
    aliases = ("set system syslog host 2001:db8::20 any info\n"
               "set system syslog host 2001:0db8:0:0:0:0:0:20 any any")
    assert status("6.12.2", aliases) == "FAIL"


def test_bgp_neighbor_overrides_group_without_losing_provenance_or_secret_masking():
    config = """set routing-options autonomous-system 64512
set protocols bgp group EDGE type external
set protocols bgp group EDGE peer-as 64513
set protocols bgp group EDGE authentication-key GROUP-SECRET
set protocols bgp group EDGE multihop ttl 4
set protocols bgp group EDGE neighbor 192.0.2.20 peer-as 64514
set protocols bgp group EDGE neighbor 192.0.2.20 authentication-key NEIGHBOR-SECRET
set protocols bgp group EDGE neighbor 192.0.2.20 multihop ttl 1
"""
    peer = doc(config).effective_bgp[0]
    assert peer["remote_as"] == "64514" and peer["remote_as_source"] == "neighbor"
    assert peer["authentication_key_present"] is True
    assert peer["authentication_key_source"] == "neighbor"
    assert peer["ttl"] == "1" and peer["ttl_source"] == "neighbor"
    exported = doc(config).model_dump_json()
    assert "GROUP-SECRET" not in exported and "NEIGHBOR-SECRET" not in exported


def test_bgp_same_group_name_does_not_inherit_between_global_and_vrf_scopes():
    config = """set routing-options autonomous-system 64512
set protocols bgp group EDGE peer-as 64513
set protocols bgp group EDGE authentication-key GLOBAL-ONLY
set protocols bgp group EDGE neighbor 192.0.2.20
set routing-instances BLUE instance-type vrf
set routing-instances BLUE routing-options autonomous-system 64520
set routing-instances BLUE protocols bgp group EDGE peer-as 64521
set routing-instances BLUE protocols bgp group EDGE neighbor 192.0.2.20
"""
    peers = doc(config).effective_bgp
    global_peer = next(p for p in peers if p["scope"] == [])
    vrf_peer = next(p for p in peers if p["scope"] == ["routing-instances", "BLUE"])
    assert global_peer["authentication_key_present"] is True
    assert vrf_peer["authentication_key_present"] is False
    assert vrf_peer["local_as"] == "64520"
    assert status("4.1.1", config) == "FAIL"


@pytest.mark.parametrize("control,service", [("6.10.6", "telnet"), ("6.10.8", "ftp")])
@pytest.mark.parametrize("source,completeness", [("candidate", "complete"), ("committed", "partial")])
def test_absent_service_is_not_passed_without_committed_complete_scope(
        control, service, source, completeness):
    config = "set system host-name edge"
    assert status(control, config, source=source, completeness=completeness) == "NEEDS_REVIEW"

