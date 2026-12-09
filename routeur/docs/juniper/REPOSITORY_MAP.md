# J0 — Carte vérifiée du dépôt

Inspection ciblée du 8 décembre 2026. Les observations ci-dessous portent sur le working tree réel, y compris ses modifications préexistantes; elles ne certifient pas le comportement des tests.

## État Git et périmètre

- Racine : `C:\Users\achre\tutoré\network-config-normalizer-ttp`.
- Remote fetch/push : `https://github.com/Achref88MANSOURI/-Projet-tutor-moteur-d-audit-cisco.git`.
- Branche : `main`; HEAD : `66bf9d4b85c3a0a6d9c2226bb71f3dd05cb904fd`, 2026-12-02, « Finalize Cisco audit engine, reports, exports and validation scenarios ».
- Huit fichiers étaient déjà modifiés : `routeur/README.md`, `routeur/docs/DEVELOPMENT_STATE.md`, `routeur/schemas/operational_evidence_v1.py`, `routeur/tests/test_audit_json_export.py`, `routeur/tests/test_ui_enriched.py`, `routeur/tests/ui_enriched_flow.cjs`, `routeur/web/index.html`, `routeur/webapp.py`. Ne pas attribuer leurs diffs à J0.
- `routeur/` est l'application réseau; `proxy/` est distinct. Les répertoires `iosxe17_update/`, `iosxe17_audit/`, `xe17_runall_local_update/` contiennent des overlays historiques, pas les modules actifs à développer.
- Le checkpoint `../DEVELOPMENT_STATE.md` contient des validations historiques et un ancien HEAD de départ. Le code et l'état Git ci-dessus priment; ces campagnes n'ont pas été rejouées en J0.

Tous les chemins applicatifs du tableau sont relatifs à `routeur/`.

## Chaîne active et points de couplage

| Couche | Fichier et symbole inspectés | Constat et conséquence Junos |
| --- | --- | --- |
| API Python | `cli.py:normalize`, `_normalize_model`, `normalize_with_provenance` | Appelle extract puis NormalizationEngine; contrôle de plateforme négatif, pas de registre constructeur. La provenance est optionnelle et indépendante du document configuré. |
| CLI | `cli.py:main`, `audit_cli.py:main` | `os_family` limité à ios/iosxe; benchmark explicite dans audit_cli. Ne pas router Junos vers le défaut IOS. |
| Orchestration | `cis_operation.py:analyze`, `analyze_transaction`, `check_benchmark_request`, `resolve_configuration_source` | Opération liée aux faits internes; deux benchmarks autorisés. La source `running_config_all` est propre au parcours XE. |
| Inventaire | `parser/inventory.py:Node`, `inventory`, `root_family` | Indentation, racines IOS, bannières/certificats opaques; numéros physiques 1-based et contexte. Inadapté aux accolades Junos sans nouvel adaptateur. |
| Extraction | `parser/run_ttp.py:load_templates`, `extract`, `run_official_template` | TTP réel, tables plates numérotées; `templates/cisco_ios/**/*.ttp`, `templates/rule_metadata.json`; quatre templates upstream Cisco figés. Résolution des captures ambiguës, validation de contexte, masquage avant extraction. |
| Plateforme | `parser/platform.py:unsupported_platform` | Rejette certaines signatures XR/NXOS/ASA/switch; n'identifie pas positivement Junos. L'absence de rejet ne démontre pas IOS. |
| Mapping | `normalizer/engine.py:NormalizationEngine.__init__`, `bind`, `assign`, `run`; `normalizer/domains/__init__.py:handler_for` | Domaines propriétaires et bindings; famille explicitement ios/iosxe uniquement. Les handlers manipulent des règles Cisco; réutiliser les types utiles plutôt que leur entrée syntaxique. |
| Absences et couverture | `normalizer/common/absence.py:AbsenceResolver`, `normalizer/common/configured.py:select_configured`; `normalizer/common/coverage.py:summary` | Valeurs projetées limitées aux faits configurés; reconnaissance/validation/mapping distincts. Une commande non reconnue reste un écart; ce n'est pas une absence prouvée. |
| Provenance | `normalizer/provenance.py:Collector`, `SourceMap`, `NormalizationResult`; `audit/provenance.py:enrich_findings` | Contributions par JSON pointer, captures et références, origine incomplète possible. Adapter les positions multi-lignes et les contributions d'héritage; ne jamais exposer les secrets/lignes inconnues brutes. |
| Contrat | `schemas/router_contract_v1.py:Contract`, `RouterContractV1`, `Device`, `Interface`, `NetworkInstance`, `Extensions` | Pydantic strict, extra interdit, version littérale 1.0.0. Vendor/platform sont des chaînes ouvertes; identifiants d'interface natifs autorisés. Seule extension constructeur déclarée : cisco. |
| Audit historique | `audit/engine.py:audit_normalized` | Quatre contrôles techniques historiques et mappings de références. Ce n'est pas l'entrée principale du catalogue CIS complet. |
| Audit CIS | `audit/cis.py:audit_cis_normalized`, `CISEvaluatorRegistry`, `_guard_unknown`; `audit/cis_xe17.py:audit_cis_xe17_normalized` | Dispatch conditionnel IOS15/XE17, évaluateurs et résolveurs Cisco. UNKNOWN interne se traduit en NEEDS_REVIEW; pas de verdict public UNKNOWN dans AuditStatus. |
| Catalogues | `audit/catalog/loader.py:CISIOS15Catalog`, `audit/catalog/xe17_loader.py:CISIOSXE17Catalog`, `require_version_family` | JSON locaux IOS15 v4.1.1 et XE17 v2.2.2; contrôles de cohérence et séparation shared/native/manual. Aucun catalogue Juniper identifié dans le parcours actif. |
| Résolution | `audit/resolvers/effective_configuration.py:EffectiveConfiguration.build`, `EffectiveValue`, `_eligible`; `audit/configuration_facts.py:ConfigurationEvidence` | Complétude, couverture et liaison à l'opération conditionnent les faits utilisables. Defaults et éligibilité restent Cisco; ne pas les étendre implicitement à Junos. |
| Résultats | `audit/models.py:AuditStatus`, `Evidence`, `Finding`, `CISAuditScope`, `AuditReport`, `export_audit_report` | PASS/FAIL/NEEDS_REVIEW/NOT_APPLICABLE; applicabilité et exécution séparées. Les scopes et platform_family sont des Literal Cisco fermés : adaptation future nécessaire. |
| Opérationnel | `schemas/operational_evidence_v1.py:Command`, `ParserResult`, `OperationalEvidenceV1`; `show_parsers/registry.py:REGISTRY`, `XE17_REGISTRY`, `identify`; `show_parsers/transaction.py:OperationalTransaction` | Contrat distinct, commandes allowlist Cisco et adaptateurs qualifiés. Rejets sans faits; inventaire vide exige EMPTY_CONFIRMED et exhaustivité. Structure réutilisable, commandes et sémantique à spécialiser. |
| HTTP/UI/rapport | `web_analysis.py:AnalysisParameters`, `validate_request`, `analyze_request`; `webapp.py:Handler`, `get_catalog_metadata`, `get_manifest`; `audit_cli.py:_report_html`, `_write_archive`; `web/index.html` | Worker/contrats stricts, métadonnées et sélection de benchmark Cisco; HTML et exports existants. Leur forme générale est mutualisable; validation de plateforme/scope et choix UI devront évoluer. |

## Contrat : ce qui est commun et ce qui ne l'est pas

`RouterContractV1` n'est pas démontré universel. `Device`, IP, description, identités d'interfaces, unités via parent/index, NTP et certaines propriétés SSH sont réutilisables. `None` est indéterminé; `[]` demande une preuve externe de complétude. Les valeurs Pydantic par défaut ne deviennent pas automatiquement des faits configurés : le normalizer maintient des bindings. La sérialisation `normalizer/serialization.py:to_dict` conserve la topologie du contrat et les exclusions déclarées.

`ManagementLine` porte des lignes IOS; les login classes Junos ne sont pas des VTY. `ACLEntry` et `RoutingPolicies` ne représentent pas sans perte tous les termes/actions de firewall filters et policy-statements Junos. `NATInterfaceRole` inside/outside, EIGRP, crypto keyrings et `CiscoExtensions` montrent des spécialisations Cisco. `ConfigurationChange.operation` n'a pas d'état inactive/héritage; la provenance reste séparée des faits métier. Ni les groupes conditionnels ni les logical-systems ne peuvent être silencieusement aplatis en VRF.

Conclusion : une projection Junos **partielle et qualifiée** peut utiliser V1; une représentation complète du périmètre futur demande des données typées supplémentaires. Voir la décision d'enveloppe compatible dans [ARCHITECTURE_DECISION.md](ARCHITECTURE_DECISION.md). Aucun contrat modifié en J0.

## Tests, corpus et commandes

- `routeur/tests/` : modules pytest fonctionnels avec configurations synthétiques inline. Exemples : `test_routing_semantic_coverage.py:resolved` et cas paramétrés ios/iosxe, `test_phase6_audit_reliability.py`, `test_iosxe17_normalization.py`, `test_operational_evidence.py`, `test_operational_snmp.py`, tests HTTP/exports. `ui_enriched_flow.cjs` est un harnais JavaScript; ses tests ont des changements préexistants.
- Les tests examinent notamment commandes inconnues, ordre/permutations, preuves partielles, conflits et secrets. Cela constitue des cas adversariaux ciblés; aucun outillage de mutation systématique n'a été établi dans les fichiers inspectés.
- Corpus local observé sous `test/` (145 fichiers au moment de l'inspection), fixtures locales sous `routeur/tests/fixtures/iosxe17`, démonstrations suivies sous `routeur/Demonstration_Cisco_IOS_XE17/`. Le premier est ignoré par Git; ne pas présumer la disponibilité des fixtures locales sur un clone neuf ni publier ces données.
- `docs/phase_show_evidence/compare_labs.py:compare` compare chaque verdict/applicabilité et empreintes des documents/diagnostics LAB A–F. Il exige configurations, HTML validés et JSON de référence; les fichiers attendus ne sont pas établis au répertoire par défaut. Les totaux seuls ne suffisent pas.
- `.venv/Scripts/python.exe` à la racine : Python 3.12.14; paquets inspectés via metadata : TTP 0.10.1, ttp_templates 0.6.18, Pydantic 2.14.1, pytest 8.4.2, jsonschema 4.26.0, cohérents avec `routeur/requirements.lock`. Aucune installation.
- `coverage`, `pytest_cov` et `mutmut` absents de cet environnement. La couverture de commandes fournie par `summary` n'est pas un pourcentage de couverture du code Python. Aucun pourcentage de couverture ni score de mutation mesuré en J0.

Commandes pour les futures missions, depuis `routeur/` avec le Python racine existant :

```powershell
..\.venv\Scripts\python.exe -m pytest -q --tb=short tests/test_routing_semantic_coverage.py
..\.venv\Scripts\python.exe -m pytest -q --tb=short tests/test_iosxe17_normalization.py
..\.venv\Scripts\python.exe docs/phase_show_evidence/compare_labs.py <dossier_de_references_validees> --csv <nouveau_fichier.csv>
```

La validation J0 est documentée dans [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md). Ces exemples ne signifient pas que les suites applicatives ont été exécutées.
