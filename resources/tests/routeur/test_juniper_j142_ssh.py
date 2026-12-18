"""SSH declaration evidence must stay separate from runtime service state."""
import pytest

from juniper.evaluation import View
from juniper.normalize import normalize
from juniper.operation import analyze_request, validate_response
from juniper.rules import AUTOMATED_RULES


ROOT_LOGIN = "set system services ssh root-login"


def evaluate(configuration, control="6.10.1.5", *, source="unknown", completeness="unknown"):
    document = normalize(configuration, source_kind=source, input_completeness=completeness)
    view = View(document)
    return AUTOMATED_RULES[control](view), view


@pytest.mark.parametrize(
    ("source", "completeness", "value", "expected"),
    [
        ("unknown", "unknown", "allow", "FAIL"),
        ("unknown", "unknown", "deny-password", "FAIL"),
        ("unknown", "unknown", "deny", "NEEDS_REVIEW"),
        ("committed", "partial", "allow", "FAIL"),
        ("committed", "partial", "deny", "NEEDS_REVIEW"),
        ("committed", "complete", "allow", "FAIL"),
        ("committed", "complete", "deny-password", "FAIL"),
        ("committed", "complete", "deny", "PASS"),
        ("candidate", "complete", "allow", "NEEDS_REVIEW"),
        ("candidate", "complete", "deny", "NEEDS_REVIEW"),
    ],
)
def test_root_login_static_evidence(source, completeness, value, expected):
    decision, view = evaluate(f"{ROOT_LOGIN} {value}", source=source, completeness=completeness)
    assert decision.status == expected
    if expected == "FAIL":
        assert "CIS static configuration" in decision.reason
        assert "Runtime access is unverified" in decision.reason
        assert decision.applicability == "APPLICABLE"
        assert not view.used_observations
        assert any(e.observed_value.endswith(f"root-login {value}") for e in view.evidence)


@pytest.mark.parametrize(
    ("configuration", "expected"),
    [
        ("set system services ssh", "NEEDS_REVIEW"),
        (f"{ROOT_LOGIN} allow\ndeactivate system services ssh root-login", "NEEDS_REVIEW"),
        (f"{ROOT_LOGIN} allow\ndeactivate system services ssh", "NEEDS_REVIEW"),
        (f"{ROOT_LOGIN} allow\nset system services ssh disable", "NOT_APPLICABLE"),
        (f"{ROOT_LOGIN} allow\n{ROOT_LOGIN} deny", "NEEDS_REVIEW"),
        (f"{ROOT_LOGIN} allow\n{ROOT_LOGIN} deny malformed", "NEEDS_REVIEW"),
        (f"{ROOT_LOGIN} ambiguous", "NEEDS_REVIEW"),
        (f"{ROOT_LOGIN} allow\nset apply-groups missing", "NEEDS_REVIEW"),
        ("set logical-systems tenant system services ssh root-login allow", "NEEDS_REVIEW"),
        (
            f"{ROOT_LOGIN} deny\nset logical-systems tenant system services ssh root-login allow",
            "PASS",
        ),
    ],
)
def test_root_login_requires_qualified_local_scope(configuration, expected):
    decision, _ = evaluate(configuration, source="committed", completeness="complete")
    assert decision.status == expected


def test_resolved_inheritance_and_local_precedence():
    inherited = "set groups SSH-POLICY system services ssh root-login allow\nset apply-groups SSH-POLICY"
    decision, _ = evaluate(inherited)
    assert decision.status == "NEEDS_REVIEW"
    decision, _ = evaluate(inherited, source="committed", completeness="complete")
    assert decision.status == "FAIL"
    decision, _ = evaluate(f"{inherited}\n{ROOT_LOGIN} deny", source="committed", completeness="complete")
    assert decision.status == "PASS"


@pytest.mark.parametrize(("source", "completeness"), [("unknown", "unknown"), ("committed", "partial"), ("candidate", "complete")])
def test_v2_declaration_alone_does_not_prove_exclusivity(source, completeness):
    decision, _ = evaluate(
        "set system services ssh protocol-version v2",
        "6.10.1.2",
        source=source,
        completeness=completeness,
    )
    assert decision.status == "NEEDS_REVIEW"


def test_public_root_login_finding_is_tied_to_its_configuration_fact():
    declaration = f"{ROOT_LOGIN} allow"
    response = analyze_request(
        {
            "configuration": f"set system host-name edge\n{declaration}",
            "platform": "vmx",
            "audit_mode": "enriched",
            "show_outputs": [
                {"command": "show version", "output": "Hostname: edge\nModel: vmx\nJunos: 18.3R1.9"}
            ],
        }
    )
    validate_response(response, audit_mode="enriched")
    finding = next(x for x in response.audit.findings if x.check_id == "CIS-6.10.1.5")
    assert finding.status.value == "FAIL"
    assert not finding.operational_sources
    witness = next(e for e in finding.evidence if e.observed_value == declaration.removeprefix("set "))
    fact = response.normalized["facts"][int(witness.json_pointer.split("/")[2])]
    assert fact["source"]["source_lines"] == [2]


@pytest.mark.parametrize(
    ("control", "path"),
    [
        ("6.10.1.2", "system services ssh protocol-version v1"),
        ("6.10.1.3", "system services ssh connection-limit 11"),
        ("6.10.1.4", "system services ssh rate-limit 5"),
        ("6.10.1.6", "system services ssh ciphers arcfour"),
        ("6.10.2.1", "system services web-management http interface fxp0.0"),
        ("6.10.2.4", "system services web-management session idle-timeout 16"),
        ("6.10.2.5", "system services web-management session session-limit 6"),
        ("6.10.3.1", "system services xnm-clear-text"),
        ("6.10.5.1", "system services rest http port 3000"),
        ("6.10.5.7", "system services rest enable-explorer"),
    ],
)
def test_management_static_violation_requires_a_direct_unambiguous_witness(control, path):
    declaration = f"set {path}"
    decision, _ = evaluate(declaration, control)
    assert decision.status == "FAIL"
    assert "CIS static configuration" in decision.reason
    assert decision.applicability == "APPLICABLE"
    for unqualified in (
        declaration + "\nset apply-groups missing",
        f"set groups policy {path}\nset apply-groups policy",
        f"{declaration}\ndeactivate {path}",
    ):
        assert evaluate(unqualified, control)[0].status == "NEEDS_REVIEW"
    assert evaluate(declaration, control, source="candidate", completeness="complete")[0].status == "NEEDS_REVIEW"


@pytest.mark.parametrize(
    ("control", "setting", "off"),
    [
        ("6.10.1.2", "ssh protocol-version v1", "ssh"),
        ("6.10.1.3", "ssh connection-limit 11", "ssh"),
        ("6.10.1.4", "ssh rate-limit 5", "ssh"),
        ("6.10.1.6", "ssh ciphers arcfour", "ssh"),
        ("6.10.2.1", "web-management http interface fxp0.0", "web-management"),
        ("6.10.2.4", "web-management session idle-timeout 16", "web-management"),
        ("6.10.2.5", "web-management session session-limit 6", "web-management"),
        ("6.10.3.1", "xnm-clear-text", "xnm-clear-text"),
        ("6.10.5.1", "rest http port 3000", "rest"),
        ("6.10.5.7", "rest enable-explorer", "rest"),
    ],
)
def test_explicit_disabled_service_blocks_static_failure(control, setting, off):
    config = f"set system services {setting}\nset system services {off} disable"
    for source, completeness in (("unknown", "unknown"), ("committed", "complete")):
        decision, _ = evaluate(config, control, source=source, completeness=completeness)
        assert decision.status in {"NOT_APPLICABLE", "NEEDS_REVIEW", "PASS"}


@pytest.mark.parametrize(
    ("control", "path", "safe_value", "unsafe_value"),
    [
        ("6.10.1.3", "ssh connection-limit", 10, 11),
        ("6.10.1.4", "ssh rate-limit", 4, 5),
        ("6.10.2.4", "web-management session idle-timeout", 15, 16),
        ("6.10.2.5", "web-management session session-limit", 5, 6),
    ],
)
def test_static_numeric_witness_needs_one_supported_value(control, path, safe_value, unsafe_value):
    safe = f"set system services {path} {safe_value}"
    unsafe = f"set system services {path} {unsafe_value}"
    for config in (safe, f"{safe}\n{unsafe}", f"{unsafe}\n{safe} malformed"):
        assert evaluate(config, control)[0].status == "NEEDS_REVIEW"
