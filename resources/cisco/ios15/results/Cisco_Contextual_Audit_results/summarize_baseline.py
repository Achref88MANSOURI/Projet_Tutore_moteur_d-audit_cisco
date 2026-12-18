"""Summarize baseline runs without copying configurations, captures or report text."""

import argparse
from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
import xml.etree.ElementTree as ET


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def fingerprint(value):
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode()).hexdigest()


def summarize_pytest(directory):
    result = {}
    for path in sorted(directory.glob("baseline*.xml")):
        suite = ET.parse(path).find("testsuite")
        counts = {key: int(suite.attrib[key]) for key in ("tests", "failures", "errors", "skipped")}
        result[path.name] = {
            **counts,
            "passed": counts["tests"] - counts["failures"] - counts["errors"] - counts["skipped"],
            "seconds": float(suite.attrib["time"]),
            "failures_or_errors": [
                f"{case.attrib['classname']}::{case.attrib['name']}"
                for case in suite.findall("testcase")
                if case.find("failure") is not None or case.find("error") is not None
            ],
        }
    return result


def summarize_ios15(directory):
    with (directory / "baseline_ios15_labs.csv").open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    pairs = {(row["LAB"], row["control_id"]) for row in rows}
    if len(pairs) != len(rows) or Counter(row["LAB"] for row in rows) != dict.fromkeys("ABCDEF", 88):
        raise ValueError("Expected 88 unique comparison rows for each of LAB A–F")
    return {
        "findings": len(rows),
        "differences": sum(
            (row["reference_status"], row["reference_applicability"])
            != (row["observed_status"], row["observed_applicability"])
            for row in rows
        ),
        "verdicts": dict(Counter(row["observed_status"] for row in rows)),
    }


def findings(path):
    if not path.is_file():
        return None
    report = read_json(path)
    return {
        "counts": report["counts"],
        "findings": {
            item["check_id"]: {
                "status": item["status"],
                "applicability": item["applicability"],
                "evidence_sha256": fingerprint(item.get("evidence", [])),
                "technical_result_sha256": fingerprint(item.get("technical_result")),
            }
            for item in report["findings"]
        },
    }


def summarize_campaigns(directory):
    result = {}
    for path in sorted(directory.glob("XE17_Campagne_Lot*/RUN_*/summary.json")):
        summary = read_json(path)
        name = path.parent.parent.name
        if name in result:
            raise ValueError(f"Multiple run summaries for {name}")
        cases = {}
        for case in summary["cases"]:
            folder = path.parent / case["id"]
            cases[case["id"]] = {
                "status": case["status"],
                "checks_passed": sum(check["ok"] for check in case["checks"]),
                "checks_total": len(case["checks"]),
                "configured": findings(folder / "audit_configured.json"),
                "enriched": findings(folder / "audit.json"),
                "artifact_sha256": {
                    artifact.name: fingerprint(read_json(artifact))
                    for pattern in ("normalized*.json", "diagnostics*.json", "coverage_diagnostics*.json")
                    for artifact in sorted(folder.glob(pattern))
                },
            }
        result[name] = {"totals": summary["totals"], "cases": cases}
    return result


def summarize_normalization(directory):
    run = directory / "IOS_XE17_Corpus_V2_Automatisation"
    if not (run / "report.json").is_file():
        return None
    report = read_json(run / "report.json")
    return {
        "statuses": dict(Counter(case["status"] for case in report["cases"])),
        "cases": {
            case["id"]: {
                "status": case["status"],
                "stage": case["stage"],
                "normalized_sha256": fingerprint(read_json(run / "normalized" / f"{case['id']}.json"))
                if (run / "normalized" / f"{case['id']}.json").is_file() else None,
            }
            for case in report["cases"]
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_directory", type=Path)
    args = parser.parse_args()
    output = Path(__file__).resolve().parent
    campaigns = summarize_campaigns(args.run_directory)
    details = output / "baseline_xe_findings.json"
    details.write_text(json.dumps(campaigns, indent=2) + "\n", encoding="utf-8")
    summary = {
        "python_tests": summarize_pytest(output),
        "ios15_labs": summarize_ios15(output),
        "xe17_campaigns": {name: run["totals"] for name, run in campaigns.items()},
        "xe17_normalization": summarize_normalization(args.run_directory),
    }
    (output / "baseline_metrics.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
