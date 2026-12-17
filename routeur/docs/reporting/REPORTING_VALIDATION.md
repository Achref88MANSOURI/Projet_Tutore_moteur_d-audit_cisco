# Validation de la restitution · 17 décembre 2026

## Contrôle sur les fichiers historiques

Les paires audit.json et normalized.json ont été relues en mémoire depuis les dossiers existants. La comparaison a vérifié l’égalité des entrées avant et après rendu, le schéma Draft 2020-12, chaque identifiant, attribut de verdict HTML, statut, applicabilité et état d’exécution disponible, le nombre de preuves, les recommandations, références, sévérités et compteurs. Les valeurs Junos ont été rapprochées des pointeurs. Les objets Huawei et checks Nokia sélectionnés ont été comparés intégralement. Les totaux des familles concordent avec la synthèse.

| Origine | Paires vérifiées | Écarts |
|---|---:|---:|
| Junos_J14_2_results/qa | 12 | 0 |
| Junos_J14_external_vmx_results | 14 | 0 |
| Huawei_Batch_20261215T144732_968277Z | 10 | 0 |
| Nokia 20261216_020534_084060 | 13 | 0 |
| Total | 49 | 0 |

Les archives sources ont servi à la lecture uniquement. Les tests d’exécution de lots ont utilisé une entrée synthétique par constructeur. Le lot Nokia retrouve 63 identifiants dans audit.json et 58 dans report.json. Huawei retrouve 69 décisions sur le cas ciblé. La vérification CRC des ZIP produits a réussi.

## Tests automatisés

Les suites se recouvrent. Chaque nombre correspond à une exécution distincte avec le Python du dépôt depuis routeur, pytest -q --tb=short et un basetemp neuf.

| Sélection de modules test_*.py | Résultat |
|---|---:|
| audit_json_export, web_listener, juniper_integration, juniper_j142_privacy, juniper_consolidation, huawei_v2, huawei_autonomous, nokia_integration, nokia_v15 | 270 réussis |
| reporting, ui_enriched, audit_json_export, juniper_integration, huawei_v2, nokia_integration, nokia_v16 | 131 réussis |
| reporting, huawei_autonomous, huawei_v2, juniper_integration, nokia_integration après les ajustements de présentation | 167 réussis |
| reporting et huawei_v2 après correction de l’affichage des panneaux | 85 réussis |

Le test [test_reporting.py](../../tests/test_reporting.py) vérifie la reproduction exacte des trois HTML depuis report.json, le schéma, le périmètre Nokia et les cas sans PASS, sans FAIL et sans verdict conclusif. Il injecte du balisage hostile dans un intitulé et dans 100 objets, vérifie l’échappement, la conservation des objets, la distinction erreur technique et verdict, les défauts documentés, l’héritage et les contrôles manuels. Les tests d’intégration couvrent aussi les sources partielles et les exports publics avec secrets sentinelles.

La comparaison textuelle avec HEAD confirme l’identité du bloc de génération autonome Cisco dans web/index.html et des fonctions historiques de rendu dans audit_cli.py. Les tests audit_json_export et ui_enriched couvrent le contrat et le parcours Cisco. Les cinq scénarios XE 17 sont décrits dans le [diagnostic](REPORTING_BASELINE_ANALYSIS.md). Le jeu complet des rapports HTML LAB A à F IOS 15 n’a pas été localisé.

## Navigateur

Sous Microsoft Edge avec Playwright local, exécuter les scripts Node depuis routeur. NODE_PATH doit résoudre Playwright, NOKIA_TEST_BROWSER désigne l’exécutable Edge et NOKIA_TEST_PYTHON le Python du dépôt.

- [reporting_browser.cjs](../../tests/reporting_browser.cjs) a chargé les trois exemples hors ligne, sans requête externe, contrôlé les liens, la recherche, les filtres, le nombre de résultats, le repli, la largeur mobile de 375 px et l’impression A4. Les trois PDF produits en mémoire sont non vides. Les sélections précédentes sont restaurées. La comparaison visuelle a utilisé le scénario Cisco Agence et les trois nouveaux rapports, avec les détails ouverts.
- [nokia_browser.cjs](../../tests/nokia_browser.cjs) a importé la fixture Nokia, vérifié le panneau, les preuves, les 78 exigences sans prédicat, les filtres et les cinq téléchargements, puis ouvert le rapport Huawei et testé son filtre. Une iframe hors écran de taille nulle a provoqué des échecs intermittents. Le panneau est désormais affiché et amené dans la zone visible avant affectation de srcdoc. Deux exécutions consécutives ont réussi après correction.
- Les scénarios HTTP Junos et Huawei sous Node ont vérifié la projection et son inclusion dans le ZIP. L’export enrichi Junos conserve les observations publiques et les besoins de preuve.

Le contrôle PDF porte sur la génération, l’ouverture des détails et la restauration des filtres. La pagination de chaque page des grands dossiers reste à vérifier manuellement selon l’imprimante.
