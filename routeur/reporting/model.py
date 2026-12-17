"""Read-only projections. Only public operation outputs enter this module."""
from collections import Counter, defaultdict
from datetime import datetime, timezone
import re

PLANES = {"MP": "Management Plane", "CP": "Control Plane", "DP": "Data Plane"}
NOKIA_PLANES = dict(zip(("management", "control", "data"), PLANES.values()))
EXCLUDED = {"CFG-782", "CFG-842", "CFG-869", "CFG-912", "NOK-HARD-BGP-DEFAULT-REJECT"}
REVIEW = {"UNKNOWN", "NEEDS_REVIEW", "NOT_VERIFIABLE"}


def pick(row, *keys):
    return {key: row[key] for key in keys if key in row}


def ratio(n, d):
    return {"numerator": n, "denominator": d}


def groups(rows, key, statuses):
    result = defaultdict(lambda: dict.fromkeys(statuses, 0))
    for row in rows:
        result[row[key]][row["status"]] += 1
    return [{key: name, "counts": counts, "total": sum(counts.values())}
            for name, counts in result.items()]


def standard(row, family):
    return dict(pick(row, "check_id", "title", "status", "applicability", "reason", "severity", "review_reason",
                     "execution_status", "references", "recommendation", "limitations"), family=family)


def junos_proof(item, facts):
    match = re.fullmatch(r"/facts/(\d+)/path", item["json_pointer"])
    if match and int(match[1]) < len(facts):
        fact = facts[int(match[1])]
        path = fact["path"]
        if " ".join(path) == item["observed_value"]:
            label = path[0]
            for token, name in (("routing-instances", "Instance"), ("interfaces", "Interface"),
                                ("groups", "Groupe"), ("user", "Utilisateur"), ("filter", "Filtre"),
                                ("protocols", "Protocole"), ("policy-statement", "Politique")):
                if token in path[:-1]:
                    label = name + " " + path[path.index(token) + 1]
                    break
            source = fact["source"]
            return dict(object=label, path=path, active=fact["active"], lines=source["source_lines"],
                        **pick(source, "inherited_from", "source_kind", "device_scope"))
    return {"observed_value": item["observed_value"]}


def junos(report, audit, normalized, observations):
    from juniper.catalog import controls
    profile = audit["profile"]
    catalog = {"CIS-" + c["id"]: c for c in controls()}
    level = profile["profile_level"]
    report["benchmark"] = pick(profile, "benchmark_id", "name", "benchmark_version")
    report["metadata"].update(
        vendor="Juniper", os="Junos OS", profile="Level 1 + 2" if level == 2 and profile["include_lower"] else f"Level {level}",
        mode=profile.get("audit_mode"), format=normalized.get("source_format"),
        source=profile.get("configuration_source"), completeness=profile.get("source_completeness"),
        qualification=profile.get("source_origin"), declared_release=profile.get("software_version"),
        document_id=normalized.get("document_id"))
    report["limitations"].extend(filter(None, [profile.get("modern_security_notice"), audit.get("compliance_notice"),
        "Chemins reconstruits depuis les faits Junos. Les numéros de ligne renvoient à la source fournie."]))
    total = audit["scope"]["catalog_controls"]
    report["scope"].update(catalog_total=total, execution=audit["execution_counts"])
    report["evidence"] = evidence = {}
    needs = {n["control_id"]: n for n in observations.get("needs", [])}
    if observations:
        report["observations"] = [pick(c, "capture_id", "command", "captured_at", "status", "identity",
                                       "exhaustive", "fields", "diagnostics") for c in observations["captures"]]
    for row in audit["findings"]:
        cid = row["check_id"]
        spec = catalog[cid]
        finding = standard(row, "CIS " + spec["id"].split(".")[0])
        finding.update(criterion=spec["pass_conditions"], assessment=spec["cis_assessment_type"],
                       references=[*row.get("references", []), *spec["technical_references"]],
                       limitations=spec["limitations"], evidence=[], **pick(row, "operational_sources"))
        if cid in needs:
            finding["required_evidence"] = pick(needs[cid], "required_fields", "suggested_command")
        for item in row["evidence"]:
            pointer = item["json_pointer"]
            if pointer not in evidence:
                evidence[pointer] = junos_proof(item, normalized["facts"])
            finding["evidence"].append(pointer)
        report["findings"].append(finding)
    selected = {f["check_id"] for f in report["findings"]}
    report["scope"]["excluded"] = [{"check_id": k, "title": v["title"]} for k, v in catalog.items() if k not in selected]
    report["summary"].update(coverage=ratio(len(selected), total),
                             coverage_basis="Profil / recommandations CIS, manuels inclus")
    report["diagnostics"].extend(normalized.get("issues", []))
    if observations:
        report["limitations"].extend(filter(None, [observations.get("limitation")]))


def huawei(report, audit, normalized):
    profile = audit["profile"]
    source = audit["source"]
    parsed = normalized.get("parsed", {})
    report["metadata"].update(
        vendor="Huawei", os="NetEngine VRP", profile=profile["name"], mode=source.get("mode", "configuration_only"),
        declared_release=parsed.get("release"), observed_release=parsed.get("observed_release"),
        source=parsed.get("export_kind"), declared_complete=parsed.get("declared_complete"),
        qualification=source.get("qualification_issues"), platform=parsed.get("platform"))
    report["benchmark"] = {"benchmark_id": profile["benchmark"], "name": profile["name"]}
    report["scope"].update(total=audit["execution"]["controls_examined"], execution=audit["execution"])
    if "metrics" in audit:
        report["summary"].update(audit["metrics"])
        report["summary"]["coverage_basis"] = "Verdicts conclusifs / contrôles examinés"
    report["limitations"].append("Analyse statique des déclarations VRP. L’état opérationnel et le contexte externe restent à confirmer.")
    for error in audit.get("technical_errors", []):
        report["diagnostics"].append({"category": "technical_error", **error})
    for row in audit["findings"]:
        family = row.get("security_plane") or PLANES[row["check_id"][:2]]
        finding = standard(row, family)
        finding.update(pick(row, "aggregation_logic", "objects", "expected_comparison", "remediation_precautions",
                            "evaluation_unit", "priority"))
        finding["criterion"] = row["requirement"]
        finding["evidence"] = []
        for proof in row["evidence"]:
            value = proof["observed_value"]
            if proof["json_pointer"].startswith("/findings/") and value in row["objects"]:
                finding["evidence"].append({"json_pointer": proof["json_pointer"]})
                continue
            if isinstance(value, dict) and "syntax_key" in value:
                value = pick(value, "line", "origin", "resolved_value", "fact_pointer")
            finding["evidence"].append({"json_pointer": proof["json_pointer"], "observed_value": value})
        report["findings"].append(finding)


def nokia(report, audit, catalog):
    if catalog is None:
        from nokia.catalogue import catalogue
        catalog = catalogue()
    rows = audit["results"]
    report["benchmark"] = pick(catalog["metadata"], "benchmark_id", "name", "sources")
    report["metadata"].update(vendor="Nokia", os="SR OS", profile=audit["profile"], mode="configuration_only",
                              **pick(audit["source"], "format", "target_release", "observed_release", "assumed_release",
                                     "completeness", "completeness_basis", "datastore", "sha256"))
    excluded = [pick(row, "id", "stig_id", "title") for row in rows if row["id"] in EXCLUDED]
    missing = [pick(c, "stig_id", "title", "severity") for c in catalog["controls"] if "id" not in c]
    report["scope"].update(selection="Périmètre académique", native_total=len(rows), excluded=excluded,
                           without_predicate=missing)
    report["limitations"].extend([audit["disclaimer"], audit["limitations"],
        "Le bilan académique exclut les contrôles listés ci-dessous. audit.json conserve tous les prédicats natifs."])
    for item in audit.get("resolution_diagnostics", []) + audit.get("diagnostics", []):
        if item not in report["diagnostics"]:
            report["diagnostics"].append(item)
    for row in rows:
        if row["id"] in EXCLUDED:
            continue
        finding = standard(row, NOKIA_PLANES[row["plane"]])
        finding.update(pick(row, "control_source", "plane", "stig_id", "stig_status", "stig_title", "criterion",
                            "scope", "technical_issue", "remediation_reference"))
        finding.update(check_id=row["id"], objects=row["checks"])
        if finding.get("technical_issue"):
            report["diagnostics"].append(dict(category="technical_error", check_id=row["id"], cause=row.get("review_reason")))
        reasons = list(dict.fromkeys(c["reason"] for c in row["checks"] if c.get("reason") and c.get("status") == row["status"]))
        if reasons:
            finding["reason"] = reasons[0] if len(reasons) == 1 else reasons
        report["findings"].append(finding)
    total = sum(s["requirements"] for s in report["benchmark"]["sources"])
    selected = sum(f["control_source"] == "DISA_STIG" for f in report["findings"])
    report["summary"].update(coverage=ratio(selected, total),
                             coverage_basis="Sous-critères DISA retenus / exigences sources, hors politiques locales")


def review_categories(finding):
    categories = []
    if finding.get("technical_issue"):
        categories.append("Erreur technique")
    if finding.get("applicability") == "APPLICABILITY_UNKNOWN":
        categories.append("Applicabilité indéterminée")
    if finding.get("execution_status") == "MANUAL":
        categories.append("Contrôle manuel")
    if finding.get("required_evidence") or "éléments externes absents" in str(finding.get("reason")):
        categories.append("Information externe manquante")
    for obj in finding.get("objects", []):
        if obj.get("missing_external"):
            categories.append("Information externe manquante")
        resolution = obj.get("resolution")
        if (isinstance(resolution, dict) and obj.get("status") in REVIEW
                and resolution.get("resolution_status") in ("UNKNOWN", "UNRESOLVED", "PARTIAL")):
            categories.append("Résolution incomplète")
    return list(dict.fromkeys(categories)) or ["Preuve insuffisante"]


def project(audit, normalized, observations=None, *, catalog=None):
    common = normalized.get("common") or {}
    hostname = common.get("system", {}).get("identity", {}).get("hostname")
    if "results" in audit:
        hostname = common.get("management", {}).get("identity", {}).get("hostname", {}).get("value")
    metadata = dict(generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    engine_version=audit.get("engine_version") or audit.get("audit_version"))
    if isinstance(hostname, str) and hostname:
        metadata["hostname"] = hostname
    report = dict(report_version="1.0.0", metadata=metadata, scope={}, summary={}, findings=[], diagnostics=[],
                  limitations=["Les verdicts conclusifs portent sur les critères évalués. Le ratio ne vaut pas certification."])
    if "results" in audit:
        nokia(report, audit, catalog)
    elif audit["profile"].get("os_family") == "junos":
        junos(report, audit, normalized, observations or {})
    else:
        huawei(report, audit, normalized)
    rows = report["findings"]
    for row in rows:
        if row["status"] in REVIEW:
            row["review_categories"] = review_categories(row)
    total = report["scope"].setdefault("total", len(rows))
    native_counts = audit.get("counts", audit.get("summary"))
    order = ("PASS", "FAIL", "NOT_APPLICABLE", "UNKNOWN", "NEEDS_REVIEW", "NOT_VERIFIABLE")
    counts = {key: 0 for key in order if key in native_counts or key in ("PASS", "FAIL", "NOT_APPLICABLE")}
    if "results" in audit:
        counts["NEEDS_REVIEW"] = 0
    counts.update(Counter(row["status"] for row in rows))
    summary = report["summary"]
    summary.update(counts=counts, total=total, without_verdict=total-len(rows),
                   compliance=ratio(counts["PASS"], counts["PASS"] + counts["FAIL"]))
    summary.setdefault("errors", sum(d.get("category") == "technical_error" for d in report["diagnostics"]))
    report["families"] = groups(rows, "family", counts)
    if metadata["vendor"] == "Juniper":
        report["families"].sort(key=lambda group: group["family"])
    if "results" in audit:
        report["sources"] = groups(rows, "control_source", counts)
        order = list(NOKIA_PLANES.values())
        report["families"].sort(key=lambda group: order.index(group["family"]))
    return report
