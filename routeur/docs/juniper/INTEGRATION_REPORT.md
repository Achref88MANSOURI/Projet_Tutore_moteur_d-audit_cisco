# Livraison Juniper J1–J12

**JUNIPER_INTEGRATION_PARTIAL — 8 décembre 2026.** Le pipeline Junos fonctionne de bout en bout et le travail réalisable localement est terminé. La conformité positive du contrôle 6.7.3 reste bloquée par l'absence de preuve qualifiée de résolution/joignabilité OOB à l'amorçage. Un boot-server présent ne suffit pas; aucun PASS de remplacement n'a été inventé.

| Point demandé | Résultat et preuve |
| --- | --- |
| 1. Architecture finale | Sélection de famille → adaptateurs Junos → faits effectifs → résolution des preuves → audit commun → UI/exports. [Décision exécutée](ARCHITECTURE_DECISION.md). TTP Cisco conservé; aucun LLM à l'exécution. |
| 2. Choix du parsing | Lexer/arbre natif, adaptateur XML standard, héritage littéral séparé. Corpus discriminant : AST 7/7; TTP installé 1/2 dans ses préconditions, avec faux positif deactivate. Les autres formats sont hors préconditions TTP. [Mesures](PARSER_EXPERIMENT.json); pas de classement statistique de performance. |
| 3. Modèle normalisé | Enveloppe Junos 1.0.0 contenant common RouterContractV1 inchangé, faits/déclarations, sources, activité et issues. Configuration, contexte, observations et défauts documentés distincts. [Mapping](NORMALIZATION_MAPPING.md). |
| 4. Sources externes | CIS local v2.1.0, références officielles Juniper et recherches ciblées Batfish, jnprsr, Junoser, TTP, PyEZ, ConfigIQ et ConfigSentry. Sources, commits, licences et limites dans [SOURCES.md](SOURCES.md) et la décision. Aucun benchmark intégral redistribué. |
| 5. Couverture des 178 | Inventaire corps/sommaire/annexe : 178 identifiants uniques, données et applicabilité par contrôle. [Matrice](CIS_CONTROL_MATRIX.json), [exigences](DATA_REQUIREMENTS.md). |
| 6. Automatisés/manuels | 148 évaluateurs : 145 configuration, deux configuration/PKI, un réglage avec preuve externe requise. 30 Manual conservés en revue. 148 cas normatifs distincts; un évaluateur exécuté n'est pas une conformité validée. [Couverture](COVERAGE_REPORT.md). |
| 7. Applicabilité | Qualification MX/vMX, modèle/version, portée logique/instance/interface/unité, source committed/complète, héritage et inventaires. Inconnus → NEEDS_REVIEW, aucune collection vide présumée exhaustive. Essais historiques CIS MX240/15.1R7 et vMX/18.3R1.9, sans qualification matérielle locale. |
| 8. Contexte métier | Services nécessaires, OOB/externe, protocoles attendus, interfaces inutilisées, comptes d'automatisation/secours, préfixes, limites de sauts et CA approuvées. Données déclarées séparées; aucune topologie inventée et aucune exception remplaçant le verdict CIS. |
| 9. Opérationnel | Version texte/XML, interfaces XML, indices structurels de protocoles et PKI corrélée aux magasins natifs. Chaînes publiques vérifiées localement; aucune clé privée acceptée. Besoins de capture et limitations affichés. [Contrat et limites](OPERATIONAL_EVIDENCE.md). |
| 10. Tests | 260 tests Juniper à jour réussis en 36,79 s; six scénarios annotés, six intégrations HTTP/worker/CLI/JavaScript, cinq mutants détectés. Python, JavaScript, JSON et diff vérifiés. [Validation](VALIDATION_REPORT.md), [scénarios](SCENARIO_RESULTS.json). |
| 11. Non-régression Cisco | Suite complète : 690 passed, 10 failed préexistants, 5 skipped. Aucun changement sur les 456 résultats initiaux. LAB A–F : 528 couples verdict/applicabilité, normalisation et diagnostics NTP identiques. [Résultats structurés](VALIDATION_RESULTS.json), [LAB](CISCO_NON_REGRESSION.json). |
| 12. Défauts corrigés | Options AAA/NTP cumulées, masquage contextuel et identifiants de clés, scopes XML, chaînes citées ressemblant à des directives, états Telnet/SSH, NTP local, clés absentes, PKI, export enrichi, rejet d'une entrée inconnue. Assertions de régression conservées. |
| 13. Fichiers | Nouveau package juniper : 11 modules. Six modules de tests, fixtures et deux harnais QA; documentation et verrou d'analyse pypdf séparé. Modifications ciblées cli, cis_operation, audit_cli, audit/models, web_analysis, webapp, web/index et README. Setup J0 sous .codex et AGENTS racine. Aucune modification du projet proxy. Modifications utilisateur préservées. |
| 14. Reproduction | Commandes pytest, mutations, expérience parsing et comparateur Cisco dans [VALIDATION_REPORT.md](VALIDATION_REPORT.md). Les deux suites se chevauchent : ne pas additionner 690 et 260. |
| 15. Usage complet | Commande ci-dessous; captures manuelles avec --observations et contexte JSON avec --context. Dashboard via webapp.py, choix Juniper/profil/source/complétude. Même transaction via /api/analyze. [README](../../README.md). |
| 16. Limites et blocages | 6.7.3 positif : preuve de boot absente. Pas de matériel MX/vMX observé. Groupes conditionnels/wildcards, apply-path/interface-range non résolus signalés conservativement. Origine/fraîcheur des captures manuelles non authentifiées. Cryptographie CIS 2020 séparée d'une politique actuelle. Contrôle visuel écarté conformément au choix utilisateur. |

## Exemple reproductible

Depuis la racine du dépôt, avec le corpus synthétique et un dossier de sortie nouveau :

```powershell
.\.venv\Scripts\python.exe routeur/audit_cli.py routeur/tests/juniper_fixtures/scenarios/provider_edge.conf --output tmp/junos-example --benchmark CIS_JUNIPER_OS_V2_1_0 --os-family junos --configuration-source committed --input-completeness complete --source-format hierarchical --profile-level 2
```

Archive résultante : normalized.json, audit.json et report.html. Exemple effectivement exécuté pendant la validation : tmp/juniper-final-example-config/Audit_PE-LAB.zip, avec 178 findings (26 PASS, 39 FAIL, 51 NEEDS_REVIEW, 62 NOT_APPLICABLE). Ces totaux sont observés; ils ne sont pas un oracle normatif exhaustif. L'exemple enrichi effectivement exécuté produit aussi operational_evidence.json.

## Statut des connaissances

- **Implémenté** : code du pipeline et 148 évaluateurs; 30 revues manuelles représentées.
- **Testé** : 260 cas Juniper, cinq mutants, intégrations/exports et non-régression décrits ci-dessus.
- **Observé** : résultats locaux des tests, fichiers d'export et distributions des scénarios synthétiques.
- **Déduit** : conclusions d'audit fondées sur les faits qualifiés, l'inventaire et le contexte explicite de chaque opération.
- **Non vérifié** : matériel réel, rendu visuel, origine physique et fraîcheur des captures manuelles; généralisation à toutes les versions Junos.
- **Bloqué** : preuve positive temporelle au boot pour 6.7.3. Une reprise nécessite une source brute qualifiée liée à l'appareil et la topologie de gestion au boot, pas un JSON de faits affirmés.

Aucun commit, push, publication externe, collecte sur équipement ou remédiation n'a été effectué.
