"""Inventory Cisco catalogue entries and locate their active dispatch paths."""

import csv
import inspect
import json
from pathlib import Path
import sys


OUTPUT = Path(__file__).resolve().parent
ROOT = OUTPUT.parent
sys.path.insert(0, str(ROOT / "routeur"))

from audit.catalog.loader import CISIOS15Catalog
from audit.catalog.xe17_loader import BENCHMARK_ID, LEGACY_ID, CISIOSXE17Catalog
from audit.cis import _build_evaluator_registry
from audit.cis_xe17 import EVALUATORS, MANUAL_HINTS, REFINEMENTS, SHARED_FAMILIES, _manual_finding
from audit.local_scope import _matrix, validate_scope


CANDIDATES = {
    "1.2.1": ("DOCUMENT_BUSINESS_EXCEPTION", "Privilèges locaux", "Documenter l’exception par compte tout en conservant le critère de privilège 1."),
    "1.2.4": ("ADD_CONTEXTUAL_POLICY_EVALUATION", "Sources d’administration autorisées", "Qualifier le contenu et les sources autorisées de l’ACL destinée aux lignes VTY."),
    "1.2.5": ("KEEP_UNCHANGED", None, "Contrôler les associations VTY. La politique de sources relève du contrôle de définition 1.2.4."),
    "1.5.1": ("ADD_CONTEXTUAL_APPLICABILITY", "Besoin métier SNMP", "Qualifier l’usage déclaré. L’état effectif de l’agent demande ses propres preuves."),
    "1.5.5": ("KEEP_UNCHANGED", None, "Contrôler l’attachement d’une ACL pour chaque communauté. La politique de sources relève de 1.5.6."),
    "1.5.6": ("ADD_CONTEXTUAL_POLICY_EVALUATION", "Gestionnaires SNMP autorisés", "Qualifier les stations autorisées dans les ACL de définition."),
    "1.5.7": ("ADD_CONTEXTUAL_POLICY_EVALUATION", "Besoin de notifications et destinataires autorisés", "Qualifier la portée des alertes et les destinataires, séparément de leur état observé."),
    "1.5.8": ("ADD_CONTEXTUAL_APPLICABILITY", "Besoin de notifications SNMP", "Qualifier la nécessité des notifications SNMP visées par le contrôle."),
    "2.1.2": ("DOCUMENT_BUSINESS_EXCEPTION", "Justification CDP", "Consigner la nécessité évoquée par le texte. Une déclaration seule ne résout pas l’état effectif."),
    "2.1.3": ("DOCUMENT_BUSINESS_EXCEPTION", "Justification BOOTP", "Consigner le besoin particulier et maintenir l’incertitude si la syntaxe ou l’état effectif reste ambigu."),
    "2.1.4": ("DOCUMENT_BUSINESS_EXCEPTION", "Justification DHCP", "Documenter les usages locaux du service. Conserver le critère de désactivation."),
    "2.4.1": ("DOCUMENT_BUSINESS_EXCEPTION", "Loopbacks additionnelles", "Documenter les Loopbacks supplémentaires et l’approbation déclarée sans inférer la conformité."),
    "2.4.2": ("KEEP_UNCHANGED", None, "Résoudre les sources AAA par groupe et VRF depuis la configuration."),
    "2.4.3": ("KEEP_UNCHANGED", None, "Résoudre les sources Loopback et les associations NTP depuis la configuration."),
    "2.4.4": ("KEEP_UNCHANGED", None, "Résoudre la source TFTP et son lien avec la Loopback depuis la configuration."),
    "3.1.3": ("DOCUMENT_BUSINESS_EXCEPTION", "Justification du tunnel", "Consigner l’usage du tunnel sans déduire de conformité de la déclaration."),
}

IOS_SNMP = {
    "1.5.1": (
        "Le contrôle est exclu en configuration seule. En mode enrichi, la déclaration d’usage et l’état d’agent qualifié déterminent la décision.",
        "SNMP déclaré inutile avec agent observé inactif.",
        "SNMP déclaré inutile avec agent observé actif.",
        "SNMP déclaré requis dans un périmètre opérationnel qualifié.",
        "Usage inconnu, état d’agent inconnu, contradiction ou plateforme non qualifiée.",
        ["show version", "show snmp"],
    ),
    "1.5.5": (
        "Vérifie les références ACL des communautés et, en enrichi, leur inventaire opérationnel.",
        "Chaque communauté qualifiée référence une ACL unique et renseignée, et l’inventaire requis est complet.",
        "Une communauté configurée ou observée est explicitement dépourvue de restriction.",
        "Absence qualifiée de communautés.",
        "Inventaire incomplet ou définition non résolue ou ambiguë.",
        ["show version", "show snmp community"],
    ),
    "1.5.6": (
        "Recherche une définition ACL peuplée rattachable à SNMP. Une ACL utilisée à une autre fin ne suffit pas.",
        "Définition unique et peuplée associée à SNMP, avec couverture qualifiée de l’association et de la définition.",
        "Inventaire complet et qualifié dépourvu de définition IP peuplée avec SNMP en usage.",
        "SNMP explicitement désactivé dans le périmètre qualifié.",
        "Usage incertain, objectif de la définition non établi, définition non résolue ou couverture insuffisante.",
        ["show snmp", "show snmp community", "show snmp group"],
    ),
    "1.5.7": (
        "En enrichi, traite d’abord le besoin de notifications, puis recherche une destination, une version et une identité plausibles.",
        "Destination déterminante qualifiée. Autorisation et livraison ne sont pas démontrées par ce prédicat historique.",
        "Écart déterminé par le prédicat de configuration, sous réserve de l’applicabilité et de l’observation.",
        "Notifications déclarées inutiles en enrichi, ou SNMP explicitement désactivé en configuration qualifiée.",
        "Besoin inconnu, destinations ou identités non résolues, ou inventaire contradictoire.",
        ["show snmp", "show snmp host"],
    ),
    "1.5.8": (
        "Évalue les déclarations de notifications génériques avec l’état d’usage de SNMP.",
        "Déclaration positive de notifications génériques avec couverture qualifiée.",
        "Désactivation explicite ou absence prouvée des notifications requises par le prédicat.",
        "SNMP désactivé de manière qualifiée.",
        "Usage ou couverture indéterminés.",
        ["show snmp"],
    ),
}

TOPOLOGY = {
    "3.1.4": {
        "context_dependencies": ["Position externe", "Risque élevé", "Exhaustivité de l’inventaire"],
        "context_purpose": "Identifier les cibles uRPF, y compris les interfaces internes à risque élevé.",
        "configuration_dependencies": ["/interfaces/*/name", "/interfaces/*/ipv4", "/interfaces/*/urpf"],
        "coverage_dependencies": ["interface_urpf", "inventaire IPv4 et absence par interface à qualifier en C2"],
        "pass_conditions": "Mode strict qualifié sur chaque cible du périmètre exhaustif. Limitations du mode configuré et de l’observation à indiquer.",
        "fail_conditions": "Mode non strict ou absence qualifiée sur au moins une cible applicable, sans observation contradictoire.",
        "not_applicable_conditions": "Applicabilité négative démontrée par inventaire et portée exhaustifs.",
        "review_conditions": "Inventaire partiel sans violation certaine, mode inconnu ou preuves contradictoires.",
    },
    "3.2.1": {
        "context_dependencies": ["Périmètre externe", "Préfixes protégés par VRF", "Politique de moindre privilège"],
        "context_purpose": "Délimiter la politique métier nécessaire à l’évaluation technique de la définition ACL.",
        "configuration_dependencies": ["/security/acls/*/entries", "/security/acls/*/family", "/interfaces/*/vrf"],
        "coverage_dependencies": ["acl_definitions", "ordre et opérandes des règles à qualifier en C2"],
        "pass_conditions": "ACL IPv4 étendue résolue. Rejets de sources et journalisation vérifiés selon la portée applicable, avec permissions effectives limitées par la politique.",
        "fail_conditions": "Violation certaine d’un critère qualifié, par exemple une autorisation prioritaire couvrant une source protégée.",
        "not_applicable_conditions": "Absence démontrée de périmètre de filtrage de bordure applicable.",
        "review_conditions": "Politique incomplète, définition ambiguë, clause déterminante inconnue ou limite de calcul atteinte.",
    },
    "3.2.2": {
        "context_dependencies": ["Interfaces externes", "Exhaustivité de l’inventaire"],
        "context_purpose": "Identifier les interfaces où la liaison IPv4 entrante doit être recherchée.",
        "configuration_dependencies": ["/interfaces/*/acl_ingress", "/security/acls/*/name", "/security/acls/*/family"],
        "coverage_dependencies": ["acl_definitions", "couverture des associations et de l’inventaire à qualifier en C2"],
        "pass_conditions": "Liaison ACL IPv4 entrante appropriée et définition résolue sur chacune des interfaces externes qualifiées.",
        "fail_conditions": "Absence qualifiée de liaison entrante ou liaison démontrée inadéquate sur une interface applicable.",
        "not_applicable_conditions": "Inventaire exhaustif et absence démontrée de périmètre externe applicable.",
        "review_conditions": "Inventaire partiel, référence ambiguë, définition inconnue ou qualification d’interface insuffisante.",
    },
}


def location(function):
    function = inspect.unwrap(function)
    path = Path(inspect.getsourcefile(function)).relative_to(ROOT).as_posix()
    return f"{path}:{inspect.getsourcelines(function)[1]} ({function.__qualname__})"


def ios_paths(catalog, control_id):
    return sorted({
        path for dependency in catalog.dependencies_for_control(control_id)
        if isinstance(path := dependency.get("baseline_v1_path"), str) and path.startswith("/")
    })


def row_for(control, benchmark, catalog, registry, manifest, scope):
    control_id = control["id"]
    legacy = benchmark == LEGACY_ID
    strategy = control.get("strategy", "manual" if control["assessment"] == "Manual" else "legacy_registry")
    legacy_id = control_id if legacy else control.get("legacy_id")
    implementation = None
    predicate = None
    coverage = []
    operational = []
    if legacy:
        implementation = registry.get(control_id)
    else:
        local = scope[control_id]
        coverage = list(SHARED_FAMILIES.get(control_id, ()))
        operational = local["optional_commands"]
        if strategy == "manual":
            implementation = _manual_finding
            predicate = MANUAL_HINTS.get(control_id)
        elif control_id in REFINEMENTS:
            implementation = REFINEMENTS[control_id]
            strategy = "refinement"
        elif strategy == "native":
            implementation = EVALUATORS[control["predicate"]]
        else:
            implementation = registry.get(legacy_id)
    pages = (manifest[control_id]["source_pages"] if legacy else
             {"printed_page_start": control["page"], "pdf_page_start": control["page"] + 1})
    location_text = location(implementation) if implementation else "routeur/audit/cis.py (branche Manual)"
    row = {
        "benchmark_id": benchmark,
        "control_id": control_id,
        "title": control["title"],
        "profile_level": control["profile_level"],
        "official_assessment": control["assessment"],
        "normative_reference": {"section": control_id, **{k: v for k, v in pages.items() if k != "file"}},
        "evaluator_location": location_text,
        "evaluation_strategy": strategy,
        "existing_predicate": predicate or ("Branche manuelle sans verdict automatique" if not implementation else None),
        "configuration_dependencies": ios_paths(catalog, legacy_id),
        "coverage_dependencies": coverage,
        "operational_dependencies": operational,
        "context_dependencies": [],
        "context_purpose": None,
        "context_consumers": [],
        "pass_conditions": None,
        "fail_conditions": None,
        "not_applicable_conditions": None,
        "review_conditions": None,
        "implementation_action": ["KEEP_UNCHANGED"],
        "verification_status": "CATALOGUE_AND_DISPATCH",
    }
    candidate = CANDIDATES.get(control_id)
    if control_id == ("2.1.8" if legacy else "2.1.7"):
        candidate = ("DOCUMENT_BUSINESS_EXCEPTION", "Justification PAD", "Conserver le critère de service et vérifier le support matériel séparément.")
    if candidate:
        action, field, purpose = candidate
        row.update(context_dependencies=[field] if field else [], context_purpose=purpose,
                   context_consumers=[f"{benchmark}/{control_id}"] if field else [],
                   implementation_action=[action], verification_status="CANDIDATE_PURPOSE_IDENTIFIED")
    if legacy and control_id in IOS_SNMP:
        predicate, passed, failed, not_applicable, review, operational = IOS_SNMP[control_id]
        row.update(existing_predicate=predicate, pass_conditions=passed, fail_conditions=failed,
                   not_applicable_conditions=not_applicable, review_conditions=review,
                   operational_dependencies=operational)
    if control_id in TOPOLOGY:
        row.update(TOPOLOGY[control_id], context_consumers=[f"{benchmark}/{control_id}"],
                   verification_status="TOPOLOGY_CRITERIA_IDENTIFIED")
        row["implementation_action"] = ["ADD_CONTEXTUAL_TARGET_RESOLUTION"]
        if control_id == "3.2.1":
            row["implementation_action"].append("ADD_CONTEXTUAL_POLICY_EVALUATION")
        if control["assessment"] == "Manual":
            row["implementation_action"].append("ADD_MANUAL_TECHNICAL_RESULT")
        if control_id == "3.1.4" and legacy:
            row["existing_predicate"] = "Strict sur le sur-ensemble des interfaces IPv4 L3 configurées non Loopback, avec couverture qualifiée."
        else:
            row["existing_predicate"] = "Appréciation manuelle principale, périmètre topologique à établir."
            for key in ("pass_conditions", "fail_conditions", "not_applicable_conditions"):
                row[key] = "Résultat technique uniquement. " + row[key]
        if control_id == "3.1.4":
            row["operational_dependencies"] = ["État uRPF par interface. Adaptateur show ip interface disponible pour XE."]
        elif control_id == "3.2.1":
            row["operational_dependencies"] = ["La capture ACL XE ne qualifie pas à elle seule tous les opérandes."]
    return row


def main():
    ios = CISIOS15Catalog()
    xe = CISIOSXE17Catalog()
    registry = _build_evaluator_registry()
    validate_scope(xe.controls)
    manifest_file = ROOT / "routeur/audit/catalog/cis_ios15_rule_manifest.json"
    manifest = {row["control_id"]: row for row in json.loads(manifest_file.read_text(encoding="utf-8"))["rules"]}
    rows = [row_for(control, benchmark, ios, registry, manifest, _matrix())
            for benchmark, controls in ((LEGACY_ID, ios.controls), (BENCHMARK_ID, xe.controls))
            for control in controls]
    if len(rows) != len({(row["benchmark_id"], row["control_id"]) for row in rows}) or len(rows) != 174:
        raise ValueError("Expected 174 unique benchmark/control pairs")
    (OUTPUT / "control_dependency_matrix.json").write_text(
        json.dumps(rows, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    with (OUTPUT / "control_dependency_matrix.csv").open("w", newline="", encoding="utf-8-sig") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows({key: json.dumps(value, ensure_ascii=False) if isinstance(value, (list, dict)) else value
                          for key, value in row.items()} for row in rows)


if __name__ == "__main__":
    main()
