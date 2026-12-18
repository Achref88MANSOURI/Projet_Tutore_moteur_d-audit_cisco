"""Regression checks at the public operation / reporting boundary."""
from collections import Counter
from copy import deepcopy
from html import escape
import json
from pathlib import Path

from jsonschema import Draft202012Validator
import pytest

from reporting import exports, render
from nokia.operation import analyze_file

ROOT = (Path(__file__).resolve().parents[3] / 'routeur')
DOCS = ROOT.parent / "resources/documentation/routeur/reporting"
SCHEMA = json.loads((DOCS / "REPORT_JSON_CONTRACT.schema.json").read_text("utf8"))
VALIDATE = Draft202012Validator(SCHEMA).validate


@pytest.mark.parametrize("vendor", ["juniper", "huawei", "nokia"])
def test_standalone_examples_reproduce_html(vendor):
    root = DOCS / "examples" / vendor
    model = json.loads((root / "report.json").read_text("utf8"))
    VALIDATE(model)
    html = (root / "report.html").read_text("utf8")
    assert html == render(model)
    assert "<pre>" not in html and "script-src 'sha256-" in html
    assert len(model["findings"]) == html.count('class="control"')
    for item in model["findings"]:
        assert f'data-check-id="{item["check_id"]}" data-status="{item["status"]}"' in html
    if vendor == "juniper":
        assert sum(f["execution_status"] == "MANUAL" for f in model["findings"]) == 30
        assert all(ref in model["evidence"] for f in model["findings"] for ref in f["evidence"])
        assert "Héritée de HARDENING" in html
    if vendor == "huawei":
        assert "VTY 0–14" in html and "Preuves individuelles" in html
        assert "Défaut documenté" in html and "UNKNOWN" in html


def test_nokia_native_is_unchanged_and_scope_is_exact():
    op = analyze_file(ROOT / "../resources/tests/routeur/nokia_fixtures/audit_input.json")
    before = deepcopy(op.audit)
    docs = exports(op.audit, op.normalized)
    model = docs["report"]
    VALIDATE(model)
    assert op.audit == before
    excluded = {"CFG-782", "CFG-842", "CFG-869", "CFG-912", "NOK-HARD-BGP-DEFAULT-REJECT"}
    assert {x["id"] for x in model["scope"]["excluded"]} == excluded
    assert model["scope"]["native_total"] == 63
    assert model["scope"]["total"] == len(model["findings"]) == 58
    selected = [x for x in before["results"] if x["id"] not in excluded]
    assert Counter(x["status"] for x in selected) == model["summary"]["counts"]
    for x, y in zip(selected, model["findings"], strict=True):
        assert x["id"] == y["check_id"]
        assert x["checks"] == y["objects"]
        for key in ("status", "applicability", "remediation_reference", "criterion", "stig_status"):
            assert x[key] == y[key]
    assert model["summary"]["coverage"] == {"numerator": 50, "denominator": 132}
    assert "Valeur YANG par défaut" in docs["html"]
    assert "test-only-" not in json.dumps(docs)


@pytest.mark.parametrize("status,ratio", [("PASS", "100,0 %"), ("FAIL", "0,0 %"), ("UNKNOWN", "Indéterminé")])
def test_zero_cases_technical_error_and_injection(status, ratio):
    hostile = '</summary><script>alert("test")</script><img src=x onerror=alert(1)>'
    audit = dict(engine_version="2.0.1", profile=dict(name="Huawei", benchmark="huawei-netengine-v2.0"),
                 source={}, execution=dict(controls_examined=2), counts={status: 1},
                 technical_errors=[dict(check_id="MP-02", cause="Résolution", lines=[4])],
                 findings=[dict(check_id="MP-01", status=status, applicability="APPLICABLE",
                                requirement="critère", title=hostile, reason="motif", evidence=[],
                                objects=[dict(object=f"vty {i}", observed=hostile, expected=False,
                                              status=status, lines=[i+1]) for i in range(100)])])
    docs = exports(audit, {"parsed": {"declared_complete": False}})
    VALIDATE(docs["report"])
    assert hostile not in docs["html"] and escape(hostile) in docs["html"]
    assert "VTY 0–99" in docs["html"] and ratio in docs["html"]
    assert len(docs["report"]["findings"][0]["objects"]) == 100
    summary = docs["report"]["summary"]
    assert summary["errors"] == summary["without_verdict"] == 1
    assert summary["counts"]["FAIL"] == int(status == "FAIL")
    assert summary["compliance"]["denominator"] == int(status != "UNKNOWN")
    assert ("(0/0)" in docs["html"]) == (status == "UNKNOWN")
