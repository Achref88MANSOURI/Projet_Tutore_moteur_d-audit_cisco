# Régression et reproductibilité

Les tests portent sur le dépôt de développement au 15 décembre 2026. V1.0, V1.1, les moteurs Cisco et Juniper et RouterContractV1 restent en place. Les tests existants ont été conservés. Les résultats des différents passages se recouvrent.

| Passage | Collectés | Réussites | Échecs | Erreurs de préparation | Ignorés |
|---|---:|---:|---:|---:|---:|
| Avant, `tmp/v2_pre.xml` | 1 202 | 1 171 | 10 | 16 | 5 |
| Reprise des préparations avant, `tmp/v2_recheck.xml` | 16 | 16 | 0 | 0 | 0 |
| Après intégration des interfaces, `tmp/v2_after.xml` | 1 202 | 1 185 | 12 | 0 | 5 |
| Reprise des deux régressions Web, `tmp/v2_web.xml` | 2 | 2 | 0 | 0 | 0 |
| Jalon Huawei, Juniper et UI Cisco, `tmp/v2_final_components.xml` | 805 | 805 | 0 | 0 | 0 |
| Profil V2 final, `tmp/v2_profile.xml` | 78 | 78 | 0 | 0 | 0 |

Le passage de 805 tests comprend 401 tests Huawei, 403 Juniper et un parcours UI Cisco. Les dernières extensions locales V2 ont ensuite été vérifiées par les 78 tests du profil et les campagnes CLI. La suite générale de 1 202 tests n’a pas été relancée une troisième fois. Les chiffres ne se cumulent pas en un nombre de tests uniques.

Le premier lancement hors répertoire de tests a montré des collisions de collecte liées aux vérifications locales IOS XE. Les chiffres correspondent à `routeur/tests`. Les 16 erreurs de préparation étaient liées aux permissions du répertoire temporaire Windows. L’utilisation de `--basetemp` dans le workspace a permis leur exécution. Les deux nouveaux échecs UI concernaient `test_page_enriched_flow_through_http_worker` et `test_actual_junos_ui_script_uses_http_flow_provenance_and_exports`. Le nettoyage de l’iframe Huawei dépendait d’une méthode DOM absente des doubles de test. La remise à zéro de `srcdoc` corrige les deux parcours.

## Dix échecs présents avant et après

| Module | Tests en échec |
|---|---|
| test_aaa_ntp_lab_reliability | test_group_source_overrides_global_and_missing_interface_fails[iosxe] |
| test_audit_evidence_extensions | test_html_export_contains_escaped_manual_evidence, test_frontend_submits_complete_configuration_and_displays_manual_counts |
| test_cis_targeted_reliability | test_ios_specific_syslog_default_requires_a_qualified_release_and_inventory |
| test_operational_evidence | test_unqualified_inputs[input_data10-NO_ADAPTER], test_configuration_only_and_enriched_public_results |
| test_operational_ios_services | test_trap_reset_guards_and_conflicting_severity, test_unqualified_defaults_and_partial_negative_witness |
| test_operational_tty | test_complete_transaction_and_configuration_only |
| test_phase6_audit_reliability | test_dashboard_uses_text_content_and_html_export_escapes_diagnostics |

Les cinq tests ignorés concernent les reproductions des laboratoires A, C, E, F et des exemples ZIP. Le comparateur Cisco `docs.phase_show_evidence.compare_labs` n’a pas trouvé de référence validée pour A dans le périmètre du dépôt. Le [CSV d’une mission antérieure](../reports/huawei_autonomous/CISCO_COMPARISON.csv) reste historique. Aucune nouvelle comparaison intégrale des six LAB n’est revendiquée.

## Validation V2

Les [53 entrées synthétiques](../routeur/tests/huawei_fixtures/v2/cases.json) contiennent 265 attentes écrites séparément. Les assertions vérifient les verdicts, les états natifs et explicites, les lignes, l’isolation des erreurs, la confidentialité, les bornes, les identités, le renommage cohérent et l’ordre de blocs indépendants. Les tests Web incluent une requête HTTP via Node, le traitement local et les exports. Le lanceur PowerShell a été analysé par le parseur PowerShell. Sa politique d’exécution locale a empêché un essai direct. Le batch Python a été exécuté sans argument puis avec les chemins explicites.

Les [19 mutations](MUTATION_RESULTS.csv) modifient temporairement des fonctions en mémoire. Chaque essai vérifie d’abord le témoin intact, puis applique la mutation et restaure la fonction. Les 19 ont été détectées. Deux essais exploratoires ont révélé des scénarios insuffisamment discriminants. Sans aucun chemin SSH, enlever la garde de service laissait l’inventaire vide. Une ACL IPv6 résiduelle rend ce défaut observable. Dans le cas d’une ACL d’accès couvrant tout l’espace, le refus terminal inaccessible suffisait à maintenir FAIL après retrait du détecteur de couverture. Le scénario d’exemption CPU isole ce détecteur. Les deux premiers cas ont été conservés.

## Rejouer depuis la racine

```powershell
.\.venv\Scripts\python.exe FINAL_VALIDATION\mutations.py
.\.venv\Scripts\python.exe FINAL_VALIDATION\validate.py
.\.venv\Scripts\python.exe FINAL_VALIDATION\decision_matrix.py
```

Pour les tests, se placer de préférence dans `routeur` afin de conserver les imports et les chemins relatifs du serveur local. La commande effectivement utilisée pour le dernier passage est la suivante, depuis `routeur`.

```powershell
..\.venv\Scripts\python.exe -m pytest -q --tb=short --basetemp=../tmp/pytest_v2_profile --junitxml=../tmp/v2_profile.xml tests/test_huawei_v2.py
```

`validate.py` vérifie les empreintes des entrées, le manifeste, les deux lots avant/après, les archives individuelles, les liens vers les preuves, les statuts HTML et JSON, les compteurs et les dénominateurs. Il réexécute les scénarios ciblés via la CLI. Les états de référence locaux `tmp/v2_pre0`, `tmp/v2_pre1`, `tmp/v2_old` et `tmp/v2_legacy_final` sont nécessaires à la comparaison historique. Les noms exacts des lots figurent dans [les statistiques](BEFORE_AFTER_STATISTICS.json). Les répertoires temporaires ne font pas partie du code de production. Si un autre lot a été lancé dans le répertoire de sortie, le validateur sélectionne le dernier lot réussi et vérifie les empreintes et la taille attendues.

Pour la suite existante, depuis `routeur`, exécuter `..\.venv\Scripts\python.exe -m pytest -q --tb=short --basetemp=../tmp/pytest_huawei_general tests` avec un dossier temporaire dédié.
