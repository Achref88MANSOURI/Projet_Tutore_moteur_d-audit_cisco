# Livraison des rapports multi-constructeurs

La projection 1.0.0 et le HTML autonome sont disponibles via le dashboard, l’API d’analyse, le CLI et les archives de campagne. Le bilan Nokia distingue explicitement le périmètre académique et l’inventaire natif. Les résultats d’origine restent dans audit.json.

| Exemple | Rapport | JSON | Contrôles | PASS | FAIL | N/A | Revue ou UNKNOWN | Conformité |
|---|---|---|---:|---:|---:|---:|---:|---:|
| Juniper LAB-GROUPS-04 | [HTML](examples/juniper/report.html) | [JSON](examples/juniper/report.json) | 178 | 34 | 42 | 63 | 39 | 34/76 |
| Huawei NE14-BORDER-03 | [HTML](examples/huawei/report.html) | [JSON](examples/huawei/report.json) | 69 | 27 | 6 | 33 | 3 | 27/33 |
| Nokia SR OS 25.7 | [HTML](examples/nokia/report.html) | [JSON](examples/nokia/report.json) | 58 | 41 | 7 | 8 | 2 | 41/48 |

Les exemples Juniper et Huawei proviennent respectivement du cas J14.2 qa/LAB-04 et du lot V2 du 15 décembre. L’exemple Nokia provient de la fixture synthétique publique tests/nokia_fixtures/audit_input.json. Elle illustre les quatre verdicts, les règles locales et les origines de résolution. Le catalogue de 63 prédicats conserve ses évaluateurs. Le rapport académique écarte CFG-782, CFG-842, CFG-869, CFG-912 et NOK-HARD-BGP-DEFAULT-REJECT.

## Utilisation

Ouvrir report.html hors ligne ou analyser une configuration depuis le dashboard. Utiliser les liens d’écart, rechercher un identifiant et développer la preuve. Le bouton Imprimer / PDF ouvre tous les détails. Pour l’intégration, lire report_version, vérifier le schéma puis exploiter scope, summary et findings en tenant compte de la base de couverture.

## Repères

- [Diagnostic initial](REPORTING_BASELINE_ANALYSIS.md)
- [Architecture et compatibilité](REPORTING_ARCHITECTURE.md)
- [Contrat JSON](REPORT_JSON_CONTRACT.schema.json)
- [Champs et sémantique](REPORT_FIELD_MAPPING.md)
- [Validations, périmètre et limites](REPORTING_VALIDATION.md)

Le code de restitution est dans [reporting](../../reporting/model.py). Les points d’intégration sont audit_cli.py, webapp.py, web/index.html, les producteurs web Huawei et Nokia, le module de compatibilité nokia/report.py et les deux scripts de campagne. Les tests d’archives vérifient le membre additionnel. Le périmètre de validation comprend 49 résultats historiques, des tests ciblés et les parcours navigateur. Les compteurs de campagne Nokia conservent leur périmètre natif.
