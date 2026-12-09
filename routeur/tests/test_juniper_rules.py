"""Focused evidence and relational regressions for Junos rules."""

from datetime import datetime, timezone

import pytest

from juniper.catalog import controls
from juniper.evaluation import View
from juniper.models import JunosConfiguration
from juniper.normalize import normalize
from juniper.operational import collect
from juniper.rules import AUTOMATED_RULES


def audit(control, config, *, complete=True, context=None):
    document = normalize(
        config,
        input_completeness="complete" if complete else "partial",
        source_kind="committed",
        platform="mx240",
    )
    return AUTOMATED_RULES[control](View(document, context))


def test_exact_automated_control_mapping_and_sparse_dispatch():
    catalogue = {row["id"] for row in controls() if row["cis_assessment_type"] == "Automated"}
    assert set(AUTOMATED_RULES) == catalogue
    for control in catalogue:
        assert audit(control, "set system host-name edge-router", complete=False).status in {
            "PASS", "FAIL", "NEEDS_REVIEW", "NOT_APPLICABLE",
        }


@pytest.mark.parametrize(
    ("control", "configuration", "status"),
    [
        ("3.1.3", "set system host-name edge-router", "PASS"),
        ("3.1.3", "set interfaces dl0 unit 0 dialer-options incoming-map caller 0100", "FAIL"),
        ("3.4", "set interfaces ge-0/0/0 unit 0 description Uplink\n"
                "set interfaces ge-0/0/0 unit 1 family inet address 192.0.2.1/24", "FAIL"),
        ("4.1.1", "set protocols bgp group edges authentication-key sample\n"
                  "set protocols bgp group edges neighbor 192.0.2.1 peer-as 64512", "PASS"),
        ("4.1.1", "set protocols bgp group edges neighbor 192.0.2.1 authentication-key sample\n"
                  "set protocols bgp group edges neighbor 192.0.2.2 peer-as 64512", "FAIL"),
        ("4.2.2", "set protocols isis level 1 authentication-key-chain c\n"
                  "set security authentication-key-chains key-chain c key 1 algorithm hmac-sha-1\n"
                  "set security authentication-key-chains key-chain c key 1 secret sample", "PASS"),
        ("4.6.1", "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 bfd-liveness-detection authentication algorithm keyed-sha-1\n"
                  "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 bfd-liveness-detection authentication key-chain missing", "FAIL"),
        ("5.1", "set snmp community Monitor authorization read-only", "FAIL"),
        ("5.3", "set snmp community sample client-list-name missing", "FAIL"),
        ("6.2.2", "set system archival configuration archive-sites scp://user:sample@example.invalid/cfg", "PASS"),
        ("6.3.2", "set system authentication-order [ radius password ]", "FAIL"),
        ("6.3.2", "set system authentication-order tacplus", "PASS"),
        ("6.6.11", "set system login password minimum-length 9", "FAIL"),
        ("6.6.11", "set system login password minimum-length 10", "PASS"),
        ("6.9.1", "set system root-authentication encrypted-password sample", "PASS"),
        ("6.10.1.6", "set system services ssh ciphers [ aes128-ctr arcfour ]", "FAIL"),
        ("6.10.2.1", "set system services web-management https system-generated-certificate", "PASS"),
        ("6.10.2.3", "set system services web-management https pki-local-certificate sample", "PASS"),
        ("6.10.3.2", "set system host-name edge-router", "NOT_APPLICABLE"),
        ("6.10.5.5", "set system services rest https server-certificate example", "FAIL"),
        ("6.12.2", "set system syslog host 192.0.2.1 any info\n"
                   "set system syslog host 192.0.2.1 any any", "FAIL"),
        ("6.12.6", "set system syslog file messages any critical\n"
                   "set system syslog file messages authorization info", "PASS"),
        ("6.22", "set system host-name edge-router", "NOT_APPLICABLE"),
        ("6.22", "set logical-systems edge interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::1/64", "FAIL"),
        ("6.23", "set system host-name edge-router", "FAIL"),
    ],
)
def test_configured_facts_and_applicability(control, configuration, status):
    assert audit(control, configuration).status == status


def test_ntp_key_references_independence_and_masking():
    config = (
        "set system ntp server 192.0.2.1 key 7\n"
        "set system ntp server 192.0.2.2 key 7\n"
        "set system ntp authentication-key 7 type sha2-256 value sample-secret\n"
        "set system ntp trusted-key 7"
    )
    assert audit("6.7.5", config).status == "PASS"
    assert audit("6.7.6", config).status == "FAIL"
    assert audit("6.7.7", config).status == "PASS"
    assert "sample-secret" not in normalize(config).model_dump_json()


def test_distinct_loopback_units_do_not_imply_distinct_routing_instances():
    config = (
        "set interfaces lo0 unit 0 family inet address 192.0.2.1/32\n"
        "set interfaces lo0 unit 1 family inet address 198.51.100.1/32"
    )
    assert audit("3.9", config).status == "FAIL"
    assert audit("3.9", config + "\nset routing-instances edge interface lo0.1").status == "PASS"


def test_missing_bgp_key_material_does_not_establish_authentication():
    config = "set protocols bgp group peers authentication-key\nset protocols bgp group peers neighbor 192.0.2.2"
    assert audit("4.1.1", config).status in {"FAIL", "NEEDS_REVIEW"}


def test_rest_oob_is_an_address_to_interface_relation():
    config = (
        "set system services rest https addresses 192.0.2.1\n"
        "set interfaces fxp0 unit 0 family inet address 192.0.2.1/24\n"
        "set interfaces ge-0/0/0 unit 0 family inet address 198.51.100.1/24"
    )
    assert audit("6.10.5.11", config).status == "NEEDS_REVIEW"
    assert audit("6.10.5.11", config, context={"oob_management_interfaces": ["fxp0"]}).status == "PASS"
    assert audit("6.10.5.11", config, context={"oob_management_interfaces": ["ge-0/0/0"]}).status == "FAIL"


def test_partial_absence_and_client_supplied_document_cannot_establish_pass():
    config = "set system host-name edge-router"
    assert audit("6.10.3.1", config, complete=False).status == "NEEDS_REVIEW"
    assert audit("6.10.3.1", config).status == "PASS"
    document = normalize(config, source_kind="committed", input_completeness="complete")
    unsealed = JunosConfiguration.model_validate_json(document.model_dump_json())
    assert AUTOMATED_RULES["6.10.3.1"](View(unsealed)).status == "NEEDS_REVIEW"


def test_ssh_service_settings_use_explicit_or_release_qualified_evidence():
    explicit_service = "set system services ssh"
    source = "\n" + explicit_service
    for control in ("6.10.1.2", "6.10.1.3", "6.10.1.4", "6.10.1.5"):
        assert audit(control, explicit_service).status == "NEEDS_REVIEW"
    assert audit("6.10.1.2", "set version 15.1R7" + source).status == "PASS"
    assert audit("6.10.1.5", "set version 15.1R7" + source).status == "FAIL"
    assert audit("6.10.1.5", "set version 17.4R1" + source).status == "PASS"


@pytest.mark.parametrize(("control", "keyword"), [
    ("6.4.1", "diag-port-authentication"),
    ("6.23", "pic-console-authentication"),
])
def test_hardware_password_applicability_requires_qualified_platform(control, keyword):
    config = "set system host-name edge-router"
    for platform, expected in ((None, "NEEDS_REVIEW"), ("vmx", "NOT_APPLICABLE"), ("mx240", "FAIL")):
        document = normalize(config, input_completeness="complete", source_kind="committed", platform=platform)
        assert AUTOMATED_RULES[control](View(document)).status == expected

    with_password = config + f"\nset system {keyword} encrypted-password sample"
    unidentified = normalize(with_password, input_completeness="complete", source_kind="committed")
    assert AUTOMATED_RULES[control](View(unidentified)).status == "NEEDS_REVIEW"
    assert audit(control, with_password).status == "PASS"


def scenario(control, expected, *paths, context=None):
    """Build compact synthetic set fixtures while keeping each asserted ID searchable."""
    config = "\n".join("set " + path for path in paths)
    return pytest.param(control, config, expected, context, id=control)


DIALER = "interfaces dl0 unit 0"
VRRP = "interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24 vrrp-group 1"
BGP = "protocols bgp group peers"
ISIS = "protocols isis level 1"
CHAIN = "security authentication-key-chains key-chain kc key 1"
OSPF = "protocols ospf area 0.0.0.0 interface ge-0/0/0.0"
OSPF3 = "protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0"
SA = "security ipsec security-association sample manual direction bidirectional authentication"
SA_MODE = "security ipsec security-association sample mode transport"
SA_PROTO = "security ipsec security-association sample manual direction bidirectional protocol ah"
RIP = "protocols rip group routers"
BFD = "protocols ospf area 0.0.0.0 interface ge-0/0/0.0 bfd-liveness-detection"
USM = "snmp v3 usm local-engine user monitoring"
IP4 = "interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24"
IP6 = "interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::1/64"
LOGIN = "system login"
SSH = "system services ssh"
JWEB = "system services web-management"
REST = "system services rest"
XNM = "system services xnm-ssl"
NETCONF = "system services netconf ssh"
NTP = "system ntp"


NORMATIVE_CASES = [
    scenario("3.1.1", "PASS", f"{DIALER} dialer-options incoming-map caller 0100"),
    scenario("3.1.2", "PASS", f"{DIALER} dialer-options incoming-map caller 0100",
             f"{DIALER} ppp-options chap access-profile dial", "access profile dial client synthetic chap-secret sample"),
    scenario("3.1.3", "FAIL", f"{DIALER} dialer-options incoming-map caller 0100"),
    scenario("3.2.1", "PASS", f"{VRRP} authentication-key sample"),
    scenario("3.2.2", "PASS", f"{VRRP} authentication-type md5"),
    scenario("3.4", "PASS", "interfaces ge-0/0/0 unit 0 description Uplink"),
    scenario("3.5", "FAIL", "interfaces ge-0/0/0 unit 0 proxy-arp restricted"),
    scenario("3.8", "PASS", "interfaces lo0 unit 0 family inet address 192.0.2.2/32"),
    scenario("3.9", "PASS", "interfaces lo0 unit 0 family inet address 192.0.2.2/32",
             "interfaces lo0 unit 0 family inet6 address 2001:db8::2/128"),
    scenario("3.10", "PASS", "interfaces lo0 unit 0 family inet filter input protectRE",
             "firewall family inet filter protectRE term final then discard"),
    scenario("4.1.1", "PASS", f"{BGP} authentication-key sample", f"{BGP} neighbor 192.0.2.2"),
    scenario("4.1.3", "PASS", f"{BGP} type external", f"{BGP} neighbor 192.0.2.2 multihop ttl 2",
             context={"bgp_peer_hop_limits": {"192.0.2.2": 2}}),
    scenario("4.2.1", "PASS", f"{ISIS} authentication-type md5", f"{ISIS} authentication-key sample"),
    scenario("4.2.2", "PASS", f"{ISIS} authentication-key-chain kc", f"{CHAIN} algorithm hmac-sha-1", f"{CHAIN} secret sample"),
    scenario("4.2.3", "FAIL", f"{ISIS} no-authentication-check"),
    scenario("4.2.4", "FAIL", "protocols isis loose-authentication-check"),
    scenario("4.2.5", "FAIL", f"{ISIS} no-hello-authentication"),
    scenario("4.2.6", "FAIL", f"{ISIS} no-psnp-authentication"),
    scenario("4.2.7", "FAIL", f"{ISIS} no-csnp-authentication"),
    scenario("4.3.1", "PASS", f"{OSPF} authentication md5 1 key sample"),
    scenario("4.3.2", "PASS", f"{OSPF} ipsec-sa sample", SA_MODE, SA_PROTO, f"{SA} algorithm hmac-sha1-96", f"{SA} key sample"),
    scenario("4.4.1", "PASS", f"{OSPF3} ipsec-sa sample", SA_MODE, SA_PROTO, f"{SA} algorithm hmac-sha1-96", f"{SA} key sample"),
    scenario("4.5.1", "PASS", f"{RIP} neighbor ge-0/0/0.0", "protocols rip authentication-type md5",
             "protocols rip authentication-key sample"),
    scenario("4.5.2", "PASS", f"{RIP} neighbor ge-0/0/0.0", "protocols rip check-zero"),
    scenario("4.6.1", "PASS", f"{BFD} authentication algorithm keyed-sha-1", f"{BFD} authentication key-chain kc", f"{CHAIN} secret sample"),
    scenario("4.6.2", "FAIL", f"{BFD} authentication loose-check"),
    scenario("4.7.1", "PASS", "protocols ldp session-group 192.0.2.2 authentication-key sample"),
    scenario("4.7.2", "PASS", "protocols ldp session-group 192.0.2.2 authentication-algorithm aes-128-cmac-96",
             "protocols ldp session-group 192.0.2.2 authentication-key-chain kc", f"{CHAIN} secret sample"),
    scenario("4.8.1", "PASS", "protocols msdp peer 192.0.2.2 authentication-key sample"),
    scenario("4.9.1", "PASS", IP6, "protocols neighbor-discovery secure cryptographic-address key-pair key-id",
             "protocols neighbor-discovery secure cryptographic-address key-length 2048"),
    scenario("4.10.1", "PASS", "protocols router-discovery disable"),
    scenario("4.11.1", "PASS", "protocols rsvp interface ge-0/0/0.0 authentication-key sample"),
    scenario("5.1", "FAIL", "snmp community admin authorization read-only"),
    scenario("5.2", "FAIL", "snmp community synthetic authorization read-write"),
    scenario("5.3", "PASS", "snmp community synthetic client-list-name management", "snmp client-list management default restrict"),
    scenario("5.4", "FAIL", "snmp client-list management 192.0.2.3/32"),
    scenario("5.5", "FAIL", "snmp v3 vacm access group ops default-context-prefix security-model usm security-level privacy write-view all"),
    scenario("5.6", "PASS", f"{USM} privacy-aes128 privacy-password sample"),
    scenario("5.7", "PASS", f"{USM} authentication-sha authentication-password sample"),
    scenario("5.8", "PASS", "snmp interface fxp0.0"),
    scenario("5.9", "PASS", "snmp interface fxp0.0", context={"oob_management_interfaces": ["fxp0"]}),
    scenario("6.1.1", "PASS", "system authentication-order radius", "system accounting destination radius server 192.0.2.2 secret sample"),
    scenario("6.1.2", "PASS", "system authentication-order radius", "system accounting destination radius server 192.0.2.2 secret sample",
             "system accounting events login"),
    scenario("6.1.3", "PASS", "system authentication-order radius", "system accounting destination radius server 192.0.2.2 secret sample",
             "system accounting events change-log"),
    scenario("6.1.4", "PASS", "system authentication-order radius", "system accounting destination radius server 192.0.2.2 secret sample",
             "system accounting events interactive-commands"),
    scenario("6.2.1", "PASS", "system archival configuration transfer-on-commit"),
    scenario("6.2.2", "PASS", "system archival configuration archive-sites scp://example.invalid/config"),
    scenario("6.2.3", "FAIL", "system archival configuration archive-sites ftp://example.invalid/config"),
    scenario("6.3.1", "PASS", "system authentication-order radius"),
    scenario("6.3.2", "FAIL", "system authentication-order [ radius password ]"),
    scenario("6.4.1", "PASS", "system diag-port-authentication encrypted-password sample"),
    scenario("6.5.1", "PASS", "system internet-options icmpv4-rate-limit packet-limit 1000"),
    scenario("6.5.2", "PASS", IP6, "system internet-options icmpv6-rate-limit packet-limit 1000"),
    scenario("6.5.3", "PASS", "system internet-options no-source-quench"),
    scenario("6.5.4", "PASS", "system internet-options tcp-drop-synfin-set"),
    scenario("6.5.5", "PASS", "system internet-options no-tcp-reset drop-all-tcp"),
    scenario("6.6.1.1", "PASS", f"{LOGIN} retry-options tries-before-disconnect 3"),
    scenario("6.6.1.2", "FAIL", f"{LOGIN} retry-options backoff-threshold 3"),
    scenario("6.6.1.3", "PASS", f"{LOGIN} retry-options backoff-factor 5"),
    scenario("6.6.1.4", "FAIL", f"{LOGIN} retry-options minimum-time 19"),
    scenario("6.6.1.5", "PASS", f"{LOGIN} retry-options lockout-period 30"),
    scenario("6.6.2", "PASS", f"{LOGIN} user support class restricted", f"{LOGIN} class restricted permissions view"),
    scenario("6.6.3", "FAIL", f"{LOGIN} class restricted idle-timeout 16"),
    scenario("6.6.4", "PASS", f"{LOGIN} class restricted permissions [ view network ]"),
    scenario("6.6.5", "PASS", f'{LOGIN} class restricted deny-commands "start shell"'),
    scenario("6.6.6", "PASS", f"{LOGIN} user support class restricted", f"{LOGIN} class restricted permissions view"),
    scenario("6.6.7", "PASS", "system authentication-order tacplus", f"{LOGIN} user remote class restricted",
             f"{LOGIN} user remote uid 2001", f"{LOGIN} class restricted permissions view"),
    scenario("6.6.8", "PASS", f'{LOGIN} message "Authorized access only"'),
    scenario("6.6.9", "PASS", f"{LOGIN} password change-type character-sets"),
    scenario("6.6.10", "FAIL", f"{LOGIN} password minimum-changes 3"),
    scenario("6.6.11", "PASS", f"{LOGIN} password minimum-length 10"),
    scenario("6.6.12", "PASS", f"{LOGIN} password format sha512"),
    scenario("6.6.13", "FAIL", f"{LOGIN} user support authentication ssh-rsa sample", context={"automation_accounts": []}),
    scenario("6.7.1", "FAIL", f"{NTP} boot-server 192.0.2.2"),
    scenario("6.7.2", "PASS", f"{NTP} server 192.0.2.2", f"{NTP} server 192.0.2.3", f"{NTP} server 192.0.2.4"),
    scenario("6.7.3", "FAIL", f"{NTP} server 192.0.2.2"),
    scenario("6.7.4", "FAIL", f"{NTP} server 192.0.2.2 version 3"),
    scenario("6.7.5", "PASS", f"{NTP} server 192.0.2.2 key 7",
             f"{NTP} authentication-key 7 type sha2-256 value sample", f"{NTP} trusted-key 7"),
    scenario("6.7.6", "FAIL", f"{NTP} server 192.0.2.2 key 7", f"{NTP} server 192.0.2.3 key 7",
             f"{NTP} authentication-key 7 type sha2-256 value sample", f"{NTP} trusted-key 7"),
    scenario("6.7.7", "FAIL", f"{NTP} authentication-key 7 type md5 value sample"),
    scenario("6.8.1", "PASS", "system tacplus-server 192.0.2.2 secret sample"),
    scenario("6.8.2", "PASS", "system radius-server 192.0.2.2 secret sample source-address 192.0.2.1"),
    scenario("6.8.4", "PASS", "system radius-server 192.0.2.2 secret sample", "system radius-options password-protocol mschap-v2"),
    scenario("6.8.5", "PASS", "system radius-server 192.0.2.2 secret sample source-address 192.0.2.1"),
    scenario("6.9.1", "PASS", "system root-authentication encrypted-password sample"),
    scenario("6.9.3", "FAIL", "system root-authentication ssh-ed25519 sample"),
    scenario("6.10.1.2", "FAIL", f"{SSH} protocol-version [ v1 v2 ]"),
    scenario("6.10.1.3", "PASS", f"{SSH} connection-limit 10"),
    scenario("6.10.1.4", "FAIL", f"{SSH} rate-limit 5"),
    scenario("6.10.1.5", "FAIL", f"{SSH} root-login deny-password"),
    scenario("6.10.1.6", "PASS", f"{SSH} ciphers [ aes128-ctr 3des-cbc ]"),
    scenario("6.10.1.7", "FAIL", f"{SSH} ciphers [ aes128-ctr aes128-gcm@openssh.com ]"),
    scenario("6.10.1.8", "PASS", f"{SSH} macs hmac-sha2-256"),
    scenario("6.10.1.9", "PASS", f"{SSH} key-exchange curve25519-sha256"),
    scenario("6.10.1.10", "FAIL", f"{SSH} key-exchange [ curve25519-sha256 ecdh-sha2-nistp256 ]"),
    scenario("6.10.1.11", "PASS", f"{SSH} hostkey-algorithm no-ssh-dss"),
    scenario("6.10.1.12", "PASS", f"{SSH} hostkey-algorithm [ no-ssh-dss no-ssh-rsa no-ssh-ed25519 ]"),
    scenario("6.10.2.1", "PASS", f"{JWEB} https system-generated-certificate"),
    scenario("6.10.2.2", "PASS", f"{JWEB} https system-generated-certificate"),
    scenario("6.10.2.3", "PASS", f"{JWEB} https pki-local-certificate sample"),
    scenario("6.10.2.4", "FAIL", f"{JWEB} https system-generated-certificate", f"{JWEB} session idle-timeout 16"),
    scenario("6.10.2.5", "PASS", f"{JWEB} https system-generated-certificate", f"{JWEB} session session-limit 5"),
    scenario("6.10.2.6", "PASS", f"{JWEB} https interface fxp0.0"),
    scenario("6.10.2.7", "FAIL", f"{JWEB} https interface ge-0/0/0.0", context={"oob_management_interfaces": ["fxp0"]}),
    scenario("6.10.3.1", "FAIL", "system services xnm-clear-text"),
    scenario("6.10.3.2", "PASS", f"{XNM} connection-limit 10"),
    scenario("6.10.3.3", "PASS", f"{XNM} rate-limit 60"),
    scenario("6.10.3.4", "FAIL", f"{XNM} sslv3-support"),
    scenario("6.10.4.1", "PASS", f"{NETCONF} rate-limit 60"),
    scenario("6.10.4.2", "FAIL", f"{NETCONF} rate-limit 60"),
    scenario("6.10.5.1", "FAIL", f"{REST} http port 3000"),
    scenario("6.10.5.2", "PASS", f"{REST} https server-certificate sample"),
    scenario("6.10.5.3", "FAIL", f"{REST} https port 3443"),
    scenario("6.10.5.4", "FAIL", f"{REST} https mutual-authentication sample"),
    scenario("6.10.5.5", "FAIL", f"{REST} https cipher-list rsa-with-3des-cbc-sha"),
    scenario("6.10.5.6", "PASS", f"{REST} https cipher-list ecdhe-rsa-with-aes-256-gcm-SHA384"),
    scenario("6.10.5.7", "FAIL", f"{REST} enable-explorer"),
    scenario("6.10.5.8", "PASS", f"{REST} control allowed-sources 192.0.2.1/32"),
    scenario("6.10.5.9", "PASS", f"{REST} control connection-limit 10"),
    scenario("6.10.5.10", "PASS", IP4, f"{REST} https addresses 192.0.2.1"),
    scenario("6.10.5.11", "PASS", "interfaces fxp0 unit 0 family inet address 192.0.2.1/24",
             f"{REST} https addresses 192.0.2.1", context={"oob_management_interfaces": ["fxp0"]}),
    scenario("6.10.6", "FAIL", "system services telnet"),
    scenario("6.10.7", "FAIL", "system services reverse telnet"),
    scenario("6.10.8", "FAIL", "system services ftp"),
    scenario("6.10.9", "FAIL", "system services finger"),
    scenario("6.10.10", "FAIL", "system services dhcp-local-server group lab interface ge-0/0/0.0"),
    scenario("6.11.1", "PASS", "system ports auxiliary disable"),
    scenario("6.11.2", "PASS", "system ports auxiliary insecure"),
    scenario("6.11.3", "PASS", "system ports console disabled"),
    scenario("6.11.4", "PASS", "system ports console insecure"),
    scenario("6.11.5", "PASS", "system ports console log-out-on-disconnect"),
    scenario("6.12.1", "PASS", "system syslog host 192.0.2.2 any info"),
    scenario("6.12.2", "PASS", "system syslog host 192.0.2.2 any info", "system syslog host 192.0.2.3 any any"),
    scenario("6.12.3", "PASS", "system syslog file firewall-events firewall any"),
    scenario("6.12.4", "PASS", "system syslog file auth-events authorization any"),
    scenario("6.12.5", "PASS", "system syslog file terminal-events interactive-commands any"),
    scenario("6.12.6", "PASS", "system syslog file messages any critical", "system syslog file messages authorization info"),
    scenario("6.13", "FAIL", "system autoinstallation interfaces ge-0/0/0 bootp"),
    scenario("6.14", "PASS", "system encrypt-configuration-files"),
    scenario("6.15", "PASS", "system no-multicast-echo"),
    scenario("6.16", "PASS", "system no-ping-record-route"),
    scenario("6.17", "PASS", "system no-ping-time-stamp"),
    scenario("6.18", "FAIL", "system time-zone Europe/Paris"),
    scenario("6.19", "FAIL", "system host-name mx240-core"),
    scenario("6.20", "PASS", "system default-address-selection", "interfaces lo0 unit 0 family inet address 192.0.2.2/32"),
    scenario("6.21", "PASS", "system no-redirects"),
    scenario("6.22", "PASS", IP6, "system no-redirects-ipv6"),
    scenario("6.23", "PASS", "system pic-console-authentication encrypted-password sample"),
]


@pytest.mark.parametrize(("control", "config", "expected", "context"), NORMATIVE_CASES)
def test_normative_case(control, config, expected, context):
    assert audit(control, config, context=context).status == expected


def test_each_automated_control_has_a_distinct_normative_case():
    tested = [case.values[0] for case in NORMATIVE_CASES]
    assert len(tested) == len(set(tested)) == 148
    assert set(tested) == set(AUTOMATED_RULES)


def test_documented_protocol_authentication_alternatives_stay_evidence_conditioned():
    ospf = "\n".join("set " + path for path in (
        f"{OSPF} ipsec-sa sample", SA_MODE, SA_PROTO, f"{SA} algorithm hmac-sha1-96", f"{SA} key sample",
    ))
    assert audit("4.3.1", ospf).status == "PASS"
    assert audit("4.3.1", ospf.replace("hmac-sha1-96", "hmac-md5-96")).status == "FAIL"
    assert audit("4.1.1", f"set {BGP} neighbor 192.0.2.2 ipsec-sa sample").status == "NEEDS_REVIEW"
    unauthenticated_vrrp = f"set {VRRP} virtual-address 192.0.2.254"
    assert audit("3.2.1", unauthenticated_vrrp, context={"non_auth_vrrp_protected": True}).status == "NOT_APPLICABLE"
    assert audit("3.2.1", unauthenticated_vrrp, context={"non_auth_vrrp_protected": False}).status == "FAIL"


@pytest.fixture(scope="module")
def synthetic_pki():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    issued = datetime(2025, 1, 1, tzinfo=timezone.utc)
    expires = datetime(2030, 1, 1, tzinfo=timezone.utc)
    root_key = ec.generate_private_key(ec.SECP256R1())
    server_key = ec.generate_private_key(ec.SECP256R1())
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic CA")])
    server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "edge-router")])

    def certificate(subject, issuer, public_key, *, ca):
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
                .public_key(public_key).serial_number(x509.random_serial_number())
                .not_valid_before(issued).not_valid_after(expires)
                .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
                .sign(root_key, hashes.SHA256()))

    root = certificate(root_name, root_name, root_key.public_key(), ca=True)
    server = certificate(server_name, root_name, server_key.public_key(), ca=False)
    return {
        "root_pem": root.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        "server_pem": server.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        "root_fingerprint": root.fingerprint(hashes.SHA256()).hex(),
        "server_fingerprint": server.fingerprint(hashes.SHA256()).hex(),
    }


def pki_capture(command, output, *, certificate_id=None, timestamp="2026-12-08T08:00:00Z"):
    capture = {
        "command": command, "output": output, "captured_at": timestamp, "device_hostname": "edge-router",
    }
    if certificate_id is not None:
        capture["certificate_id"] = certificate_id
    return capture


def pki_store_text(certificate_id, fingerprint):
    return f"Certificate identifier: {certificate_id}\n  Fingerprint:\n    {fingerprint} (sha256)\n"


def pki_decision(control, config, fingerprints, captures):
    document = normalize(
        "set system host-name edge-router\n" + config,
        input_completeness="complete",
        source_kind="committed",
        platform="mx240",
    )
    evidence = collect(captures, document, operation_id="sample-operation")
    view = View(document, {"approved_ca_fingerprints": fingerprints}, evidence.captures)
    decision = AUTOMATED_RULES[control](view)
    return decision, view.used_observations


def test_rest_tls_chain_requires_matching_installed_certificate_and_approved_ca(synthetic_pki):
    config = "set system services rest https server-certificate configured-cert"
    root = synthetic_pki["root_fingerprint"]
    chain = pki_capture("certificate-chain-pem", synthetic_pki["server_pem"] + synthetic_pki["root_pem"],
                        certificate_id="configured-cert")
    store = pki_capture("show security pki local-certificate detail",
                        pki_store_text("configured-cert", synthetic_pki["server_fingerprint"]))
    mismatched = pki_capture("show security pki local-certificate detail", pki_store_text("configured-cert", root))
    status, sources = pki_decision("6.10.5.3", config, (root,), (chain, store))
    assert status.status == "PASS"
    assert len(sources) == 2
    assert pki_decision("6.10.5.3", config, ("a" * 64,), (chain, store))[0].status == "FAIL"
    assert pki_decision("6.10.5.3", config, (root,), (chain,))[0].status == "NEEDS_REVIEW"
    assert pki_decision("6.10.5.3", config, (root,), (chain, mismatched))[0].status == "NEEDS_REVIEW"
    assert pki_decision("6.10.5.3", config, (root,), (chain, {**store, "captured_at": "2026-12-09T08:00:00Z"}))[0].status == "NEEDS_REVIEW"


def test_rest_mutual_tls_requires_approved_ca_bound_to_configured_profile(synthetic_pki):
    config = (
        "set system services rest https mutual-authentication trusted-client-ca\n"
        "set security pki ca-profile trusted-client-ca ca-identity client-ca"
    )
    root = synthetic_pki["root_fingerprint"]
    chain = pki_capture("certificate-chain-pem", synthetic_pki["root_pem"], certificate_id="client-ca")
    store_output = pki_store_text("client-ca", root)
    store = pki_capture("show security pki ca-certificate ca-profile trusted-client-ca detail", store_output)
    other = pki_capture("show security pki ca-certificate ca-profile other-ca detail", store_output)
    status, sources = pki_decision("6.10.5.4", config, (root,), (chain, store))
    assert status.status == "PASS"
    assert len(sources) == 2
    assert pki_decision("6.10.5.4", config, ("b" * 64,), (chain, store))[0].status == "FAIL"
    assert pki_decision("6.10.5.4", config, (root,), (chain, other))[0].status == "NEEDS_REVIEW"
