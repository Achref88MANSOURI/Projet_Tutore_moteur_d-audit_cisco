"""Static, escaped markup. The only executable content is a fixed, hashed script."""
from base64 import b64encode
from collections import defaultdict
from hashlib import sha256
from html import escape
import json
from pathlib import Path
import re

from .model import REVIEW

ROOT = Path(__file__).parent
LABELS = {
    "applicability": "Applicabilité", "execution_status": "Exécution", "assessment": "Évaluation CIS",
    "aggregation_logic": "Agrégation", "criterion": "Critère évalué", "reason": "Justification",
    "observed": "Observé", "expected": "Attendu", "scope": "Portée", "source_paths": "Chemins sources",
    "required_evidence": "Éléments requis", "normative_reference": "Référence normative",
    "decision_category": "Catégorie de décision", "missing_external": "Contexte requis",
    "origin": "Origine", "lines": "Lignes", "object": "Objet", "status": "Verdict", "property": "Propriété",
    "resolution": "Résolution", "control_source": "Source", "stig_status": "Statut STIG",
    "stig_title": "Exigence STIG", "evidence": "Preuves", "references": "Références",
    "severity": "Sévérité", "comparison_executed": "Comparaison exécutée", "cause": "Motif",
    "qualification_reasons": "Qualification", "resolution_status": "État de résolution", "review_reason": "Motif de revue",
    "required_fields": "Champs requis", "suggested_command": "Commande suggérée", "value": "Valeur",
    "default": "Défaut", "check_id": "Contrôle", "paths": "Chemins", "explanation": "Explication",
    "observed_value": "Valeur observée", "json_pointer": "Pointeur", "technical_issue": "Incident technique",
    "category": "Catégorie", "title": "Intitulé", "line": "Ligne", "remediation_precautions": "Précautions",
    "operational_state_verified": "État opérationnel vérifié", "inheritance_resolved": "Héritage résolu",
    "yang_full_validation": "Validation YANG complète", "secret_redaction_guaranteed": "Masquage garanti",
    "declared_complete": "Déclarée complète", "format": "Format", "qualification": "Qualification",
    "source": "Source", "target_release": "Version cible", "declared_release": "Version déclarée",
    "observed_release": "Version observée", "assumed_release": "Version supposée", "platform": "Plateforme",
    "completeness": "Complétude", "completeness_basis": "Base de complétude", "generated_at": "Généré le",
    "engine_version": "Moteur", "mode": "Analyse", "profile": "Profil", "datastore": "Datastore",
}
ORIGINS = {"explicit": "Explicite", "inherited": "Héritée", "derived": "Dérivée", "unknown": "Indéterminée",
           "yang_default": "Valeur YANG par défaut", "default": "Défaut documenté",
           "documented_default": "Défaut documenté", "absence": "Absence", "reference": "Référence"}
MODES = {"configuration_only": "Configuration seule", "enriched": "Audit enrichi",
         "committed": "Configuration validée (committed)", "candidate": "Configuration candidate",
         "input_contract": "Contrat d’entrée", "nokia-sros-native-json": "JSON natif Nokia",
         "assumed_complete": "Complète par hypothèse", "unknown": "Inconnu", "partial": "Partielle",
         "manually_supplied_unverified": "Fournie manuellement, non vérifiée", "complete": "Complète"}


def esc(text):
    return escape(str(text))


def value(data):
    if data is None:
        return '<span class="muted">Non renseigné</span>'
    if isinstance(data, bool):
        return "Oui" if data else "Non"
    if isinstance(data, dict):
        return properties(data) or "Objet vide"
    if isinstance(data, list):
        if not data:
            return "Liste vide"
        if all(isinstance(v, int) and not isinstance(v, bool) for v in data):
            return ", ".join(map(str, data))
        return "<ul>" + "".join(f"<li>{value(v)}</li>" for v in data) + "</ul>"
    return esc(data).replace(chr(10), "<br>") if data != "" else "Chaîne vide"


def origin(raw):
    if raw is None or raw == "":
        return "—"
    return esc(ORIGINS.get(str(raw).lower(), raw))


def properties(data):
    parts = []
    for key, v in data.items():
        name = LABELS.get(key, key.replace("_", " "))
        content = origin(v) if key == "origin" else value(v)
        parts.append(f"<div><dt>{esc(name)}</dt><dd>{content}</dd></div>")
    return '<dl>' + "".join(parts) + '</dl>' if parts else ""


def fields(row, *keys):
    return properties({k: row[k] for k in keys if row.get(k) not in (None, "", [], {})})


def fold(label, body):
    return f'<details><summary>{esc(label)}</summary>{body}</details>' if body else ""


def block(title, body):
    return f"<h4>{esc(title)}</h4>{body}" if body else ""


def table(headers, rows):
    head = "".join(f'<th scope="col">{esc(h)}</th>' for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{v}</td>" for v in row) + "</tr>" for row in rows)
    return f'<div class="scroll"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>' if body else ""


def badge(status):
    return f'<span class="badge" data-verdict="{esc(status)}">{esc(status)}</span>'


def header(report):
    meta = report["metadata"]
    benchmark = report["benchmark"]["name"]
    name = meta.get("hostname") or "Rapport d’audit"
    info = {"Référentiel": benchmark}
    for key in ("profile", "mode", "platform", "target_release", "declared_release", "observed_release",
                "assumed_release", "format", "source", "datastore", "completeness", "declared_complete",
                "completeness_basis", "qualification", "engine_version", "generated_at"):
        v = meta.get(key)
        if v not in (None, "", [], benchmark):
            info[key] = MODES.get(v, v) if isinstance(v, str) else v
    info["generated_at"] = meta["generated_at"].replace("T", " ").replace("+00:00", " UTC")
    return (f'<header><div class="brand">CONFIG STUDIO · AUDIT DE CONFIGURATION</div>'
            f'<h1>{esc(name)}</h1><p>{esc(meta["vendor"])} · {esc(meta["os"])}</p>{properties(info)}</header>')


def executive(report):
    s, scope = report["summary"], report["scope"]
    counts = s["counts"]
    note = ""
    if report["metadata"]["vendor"] == "Juniper":
        note = ('<p class="notice">Référentiel CIS de 2020. Vérifier séparément les politiques cryptographiques '
                'actuelles, notamment MD5, SHA-1 et Suite B.</p>')
    if "native_total" in scope:
        note = (f'<p class="notice">Périmètre académique · {s["total"]} contrôles sur {scope["native_total"]} prédicats natifs. '
                'La conformité STIG intégrale reste NOT_EVALUATED. <a href="#limites">Voir les exclusions</a></p>')
    cards = "".join(f'<div data-verdict="{esc(k)}"><span>{esc(k)}</span><b>{v}</b></div>'
                    for k, v in {"Contrôles": s["total"], **counts}.items())
    bars = "".join(f'<span data-verdict="{esc(k)}" style="flex:{v}"></span>'
                   for k, v in {**counts, "Sans verdict": s["without_verdict"]}.items() if v)
    metrics = []
    for key, label, hint in (("compliance", "Conformité", "PASS / (PASS + FAIL)"),
                             ("coverage", "Couverture", s.get("coverage_basis"))):
        if key in s:
            n, d = s[key]["numerator"], s[key]["denominator"]
            percent = f"{100*n/d:.1f} %".replace(".", ",") if d else "Indéterminé"
            metrics.append(f'<div><strong>{label} · {percent}</strong> ({n}/{d})<small>{esc(hint)}</small></div>')
    errors = f'Erreurs techniques · {s["errors"]} &nbsp; / &nbsp; Sans verdict · {s["without_verdict"]}'
    if "MANUAL" in scope.get("execution", {}):
        errors += f' &nbsp; / &nbsp; Manuels · {scope["execution"]["MANUAL"]}'
    return (note + f'<div class="cards">{cards}</div><div class="bar" aria-hidden="true">{bars}</div>'
            + '<div class="metrics">' + "".join(metrics) + '</div>'
            + f'<p>{errors}</p><p class="muted">{esc(report["limitations"][0])}</p>')


def families(report):
    keys = list(report["summary"]["counts"])
    result = ""
    for collection, field, title in (("families", "family", "Famille"), ("sources", "control_source", "Source")):
        rows = [[esc(g[field]), g["total"], *[g["counts"][key] for key in keys]] for g in report.get(collection, [])]
        result += table([title, "Total", *keys], rows)
    return result


def display_reason(finding):
    reason = finding.get("reason") or finding.get("review_reason")
    if not finding.get("assessment") or not isinstance(reason, str):
        return reason
    text, _, missing = reason.partition(" Missing evidence: ")
    text = text.removeprefix("CIS Manual: ").replace(".; ", ". ")
    additions = [item for item in missing.split("; ") if item and item not in text]
    return [text, *additions] if additions else text


def index(findings, review):
    rows = []
    for i, f in enumerate(findings):
        if not (f["status"] in REVIEW if review else f["status"] == "FAIL"):
            continue
        reason = display_reason(f)
        extra = ""
        if review:
            extra = "<strong>" + esc(" · ".join(f["review_categories"])) + "</strong>"
            if reason:
                extra += "<br>" + value(reason)
        elif f.get("severity") and f["severity"] != "local":
            extra = esc(f["severity"])
        rows.append([f'<a href="#control-{i}">{esc(f["check_id"])}</a>', esc(f["title"]), extra])
    columns = ["Identifiant", "Intitulé", "Motif et éléments requis" if review else "Sévérité"]
    if not any(row[-1] for row in rows):
        columns.pop()
        rows = [row[:-1] for row in rows]
    body = table(columns, rows)
    return fold(f"{len(rows)} contrôles à examiner", body) if review and len(rows) > 6 else body


def object_name(items):
    names = [item.get("object") for item in items]
    if len(names) == 1:
        return value(names[0])
    matches = [re.fullmatch(r"vty (\d+)", str(n), re.I) for n in names]
    if all(matches):
        numbers = [int(m[1]) for m in matches]
        if numbers == list(range(numbers[0], numbers[-1]+1)):
            return f"VTY {numbers[0]}–{numbers[-1]}"
    return value(names)


def object_table(finding):
    grouped = defaultdict(list)
    for i, obj in enumerate(finding.get("objects", [])):
        # Preserve each native check. Combine only equivalent object comparisons.
        signature = {k: v for k, v in obj.items() if k not in ("object", "lines", "resolution")}
        key = json.dumps(signature, sort_keys=True) if "object" in obj else i
        grouped[key].append(obj)
    rows = []
    for items in grouped.values():
        obj = items[0]
        resolution = obj.get("resolution")
        resolved = resolution if isinstance(resolution, dict) else {}
        name = object_name(items) if "object" in obj else value(resolved.get("property") or obj.get("scope") or "Vérification")
        details = []
        for item in items:
            info = {k: v for k, v in item.items() if k not in ("observed", "expected", "origin", "status")
                    and v not in (None, "", [], {}) and (k != "object" or len(items) > 1)}
            for key in ("explanation", "reason"):
                if info.get(key) == finding.get("reason"):
                    info.pop(key, None)
            if isinstance(info.get("resolution"), dict):
                resolution_details = dict(info["resolution"])
                for key in ("origin", "property"):
                    resolution_details.pop(key, None)
                if resolution_details.get("reason") in (info.get("reason"), finding.get("reason")):
                    resolution_details.pop("reason", None)
                if resolution_details.get("source_paths") == info.get("evidence"):
                    resolution_details.pop("source_paths", None)
                info["resolution"] = resolution_details
            details.append(properties(info))
        name += fold("Preuves individuelles" if len(items) > 1 else "Preuves et motifs", "".join(details))
        rows.append([name, value(obj.get("observed")), value(obj.get("expected")),
                     origin(obj.get("origin") or resolved.get("origin")), badge(obj["status"])])
    return table(["Objet ou propriété", "Observé", "Attendu", "Origine", "Verdict"], rows)


def proofs(f, report):
    evidence = f.get("evidence", [])
    if not evidence:
        return ""
    if "evidence" not in report:
        return fold(f"Traçabilité technique · {len(evidence)} preuves", value(evidence))
    groups = defaultdict(list)
    for pointer in evidence:
        proof = report["evidence"][pointer]
        path = " › ".join(proof.get("path", [])) or proof.get("observed_value")
        state = []
        if "active" in proof:
            state.append("Active" if proof["active"] else "Inactive")
        if proof.get("inherited_from"):
            state.append("Héritée de " + str(proof["inherited_from"]))
        elif proof.get("source_kind") == "configuration":
            state.append("Explicite")
        groups[proof.get("object", "Configuration")].append([
            esc(path), esc(" · ".join(state)), value(proof.get("lines")), esc(pointer)])
    return block("Chemins Junos reconstruits", "".join(
        fold(f"{label} · {len(rows)}", table(["Chemin", "Origine", "Lignes", "Pointeur"], rows))
        for label, rows in groups.items()))


def control(i, f, report):
    cid, title, status = map(esc, (f["check_id"], f["title"], f["status"]))
    severity = esc(f.get("severity", ""))
    subtitle = " · ".join(esc(x) for x in (f.get("stig_id"), f.get("assessment"), f.get("control_source")) if x)
    display = f.copy()
    display["reason"] = display_reason(f)
    if display.get("review_reason") == "EVIDENCE_INSUFFICIENT" and f.get("reason"):
        display.pop("review_reason")
    if isinstance(display.get("aggregation_logic"), str):
        logic = display["aggregation_logic"]
        display["aggregation_logic"] = {"exists": "Au moins un objet", "global": "Équipement",
                                        "all": "Tous les objets"}.get(logic, logic)
    if display.get("severity") == "local":
        display.pop("severity")
    if display.get("review_reason") == display.get("reason"):
        display.pop("review_reason", None)
    body = fields(display, "criterion", "applicability", "execution_status", "severity", "aggregation_logic",
                  "stig_status", "reason", "review_reason", "required_evidence")
    body += object_table(f) + proofs(f, report)
    capture_ids = {c["capture_id"] for c in report.get("observations", [])}
    for ref in f.get("operational_sources", []):
        if ref not in capture_ids:
            body += f'<p>Capture indisponible · {esc(ref)}</p>'
            continue
        body += f'<p>Capture · <a href="#obs-{esc(ref)}">{esc(ref)}</a></p>'
    if f.get("limitations"):
        body += block("Limites", value(f["limitations"]))
    if f.get("recommendation"):
        recommendation = value(f["recommendation"])
        if f.get("assessment") or f["status"] != "FAIL":
            body += fold("Recommandation", recommendation)
        else:
            body += block("Recommandation", recommendation)
    if f.get("remediation_reference"):
        body += fold("Remédiation de référence", value(f["remediation_reference"]))
    body += fold("Références et portée", fields(f, "references", "stig_title", "scope", "evaluation_unit",
                                               "expected_comparison", "remediation_precautions"))
    return (f'<details class="control" id="control-{i}" data-check-id="{cid}" data-status="{status}" '
            f'data-family="{esc(f["family"])}" data-severity="{severity}"><summary>'
            f'<strong>{cid}</strong><span class="title">{title}<small>{subtitle}</small></span>'
            f'{badge(status)}</summary><div class="body">{body}</div></details>')


def controls(report):
    findings = report["findings"]
    filters = '<label>Recherche<input id="search" type="search" placeholder="Identifiant ou intitulé"></label>'
    for key, name in (("status", "Verdict"), ("family", "Famille"), ("severity", "Sévérité")):
        options = sorted({f[key] for f in findings if f.get(key) and f[key] != "local"})
        if options:
            filters += f'<label>{name}<select id="{key}-filter" data-key="{key}"><option value="">Tous</option>'
            filters += "".join(f'<option>{esc(v)}</option>' for v in options) + "</select></label>"
    actions = ('<div class="actions"><span id="matches" role="status"></span><button id="expand">Développer</button>'
               '<button id="collapse">Replier</button><button id="reset">Réinitialiser</button></div>')
    body = f'<div id="filters" hidden><div class="filters">{filters}</div>{actions}</div>'
    for group in report["families"]:
        family = group["family"]
        items = "".join(control(i, f, report) for i, f in enumerate(findings) if f["family"] == family)
        body += f'<div class="family"><h3>{esc(family)} · {group["total"]}</h3>{items}</div>'
    return body


def limits(report):
    scope = report["scope"]
    result = value(report["limitations"][1:]) if len(report["limitations"]) > 1 else ""
    for key, name in (("excluded", "Exclusions du périmètre"), ("without_predicate", "Exigences sans prédicat")):
        rows = scope.get(key, [])
        result += fold(f"{name} · {len(rows)}", table(["Identifiant", "Intitulé"],
            [[esc(r.get("check_id") or r.get("id") or r.get("stig_id")), esc(r["title"])] for r in rows]))
    return result + fold("Exécution et traçabilité", fields(scope, "execution") +
                         fields(report["metadata"], "sha256", "document_id") + fields(report["benchmark"], "benchmark_id"))


def diagnostics(report):
    grouped = defaultdict(list)
    for d in report["diagnostics"]:
        grouped[d.get("cause") or d.get("code") or d.get("category") or "Qualification"].append(d)
    return "".join(fold(f"{label} · {len(items)}", value(items)) for label, items in grouped.items())


def render(report):
    observations = "".join(f'<details id="obs-{esc(c["capture_id"])}"><summary>{esc(c["command"])} · '
                           f'{esc(c["status"])}</summary>{value(c)}</details>' for c in report.get("observations", []))
    sections = [
        ("synthese", "Synthèse exécutive", executive(report)),
        ("familles", "Résultats par famille", families(report)),
        ("ecarts", "Non-conformités détectées", index(report["findings"], False)),
        ("revue", "Résultats indéterminés", index(report["findings"], True)),
        ("controles", "Résultats détaillés", controls(report)),
        ("captures", "Preuves opérationnelles", observations),
        ("diagnostics", "Diagnostics", diagnostics(report)),
        ("limites", "Limites et exclusions", limits(report)),
    ]
    nav = "".join(f'<a href="#{key}">{name}</a>' for key, name, body in sections if body)
    content = "".join(f'<section id="{key}"><h2>{name}</h2>{body}</section>' for key, name, body in sections if body)
    script = (ROOT / "navigation.js").read_text("utf8")
    digest = b64encode(sha256(script.encode()).digest()).decode()
    styles = (ROOT / "report.css").read_text("utf8")
    return f"""<!doctype html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'">
<title>Rapport d’audit · {esc(report["benchmark"]["name"])}</title><style>{styles}</style></head>
<body><main>{header(report)}<nav aria-label="Sommaire">{nav}
<button id="print" hidden>Imprimer / PDF</button></nav>{content}</main><script>{script}</script></body></html>"""
