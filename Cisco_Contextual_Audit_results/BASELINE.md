# Baseline Cisco avant évolution contextuelle

Révision de départ `59f9e733a9dd7a2095632806a38daab9b920503a`. Les index Git et les fichiers suivis n’avaient aucun écart. Deux artefacts Huawei non suivis préexistaient et ont été laissés en place. Les exécutions utilisent l’environnement `.venv` existant.

## Tests et corpus

| Périmètre | Résultat |
| --- | --- |
| Suite `routeur/tests` | 1 412 collectés, 1 380 réussis, 10 échecs, 5 ignorés et 17 erreurs de préparation. Aucune erreur de collecte et aucun test désélectionné. |
| Rejeu des 17 erreurs de préparation | 17 réussis avec un `--basetemp` neuf sous `routeur/.pytest_cache`. Le premier passage avait rencontré un refus d’accès Windows au dossier temporaire pytest par défaut. Résultat consolidé des deux passages, 1 397 réussis, 10 échecs et 5 ignorés. |
| Tests autonomes du paquet XE audit | 27 réussis en isolation. |
| Tests autonomes du paquet XE normalisation | 16 réussis en isolation. |
| Collecte combinée des deux paquets autonomes | 1 erreur de collecte. Les paquets livrent chacun un répertoire `overlay`. Le lancement combiné a importé `parser.xe17_rules` depuis le moteur actif et n’y a pas trouvé `consume_webauth`. |
| Tests d’intégration des overlays XE contre le moteur actif | Overlay audit, 6 réussis et 3 échecs. Overlay normalisation, 12 réussis et 1 échec. Ces tests historiques incluent une attente de refus du mode enrichi, aujourd’hui contradictoire avec le parcours actif. |
| Comparateur IOS 15 LAB A–F | 528 paires verdict et applicabilité identiques. Les six documents normalisés et les six comparaisons des diagnostics correspondent aux références sélectionnées par le comparateur. |
| Campagnes XE 17, backend `worker` | Lot 01, 2/4 cas réussis. Lot 02, 4/6 cas réussis. Lot 03, 5/5 cas réussis. Les écarts préexistent à l’évolution contextuelle. |
| Corpus XE 17 normalisation V2 | 11/12 cas réussis. L’écart de `XE03_HQ_AAA_HTTPS` porte sur `/system/management/http/exec_authorization_method_list`. |
| Corpus `cisco-ios-audit-corpus-lab` | Le validateur du corpus confirme 20 LAB planifiés, 0 LAB valide et 0 scénario exécutable. |

Les campagnes XE en écart sont `XE02_BRANCH_LEGACY`, `XE04_EDGE_BGP`, `XE08_DUAL_WAN_DHCP` et `XE10_SNMP_AUTH_ONLY`. Dans ces quatre cas, l’unique assertion en écart porte sur le verdict configuré `2.1.1.1.4`. `baseline_xe_findings.json` enregistre les verdicts et l’applicabilité par contrôle avec des empreintes des preuves. Les sorties détaillées des campagnes restent dans le répertoire temporaire créé à l’exécution. Le relevé des LAB ne contient que les identifiants, verdicts et états d’applicabilité.

Les dix échecs de la suite active concernent des diagnostics de version IOS XE, des assertions historiques sur le dashboard, les sorties des modes configuré et enrichi, le registre opérationnel et un test TTY comparant des périmètres différents. Le XML et les métriques listent les identifiants précis. Aucun test ni code applicatif n’a été modifié pendant l’établissement de la baseline.

## Sources de référence disponibles

Les versions exactes des deux PDF ont été retrouvées localement. Le SHA-256 IOS 15 v4.1.1 correspond au catalogue (`7a54074e91143d1ad6ecea3964d1ed4948775d01a863cfb53ab54d1facd4ed34`). Celui de XE 17 v2.2.2 correspond aussi au catalogue (`180a276eee9c29daeff0699e5a36e176e179bf44b863565a52808ae2c05d9141`). Le PDF XE v2.2.1 a une autre empreinte, également répertoriée dans le catalogue XE comme source de comparaison. La page de début de chaque recommandation contient son identifiant dans les 174 cas. [Catalogue Cisco de CIS](https://www.cisecurity.org/benchmark/cisco)

## Reproduction locale

Depuis `routeur/`, lancer la suite active avec `..\.venv\Scripts\python.exe -m pytest -q tests --tb=short --junitxml=../Cisco_Contextual_Audit_results/baseline_tests.xml`. Exécuter chacun des deux dossiers `local_checks` depuis son propre paquet pour isoler ses imports.

Depuis la racine, placer le chemin absolu de `routeur` dans `PYTHONPATH` pour le comparateur `routeur/docs/phase_show_evidence/compare_labs.py`. Passer le dossier des références et `--csv` avec un nouveau chemin pour le détail des comparaisons.

Les trois lanceurs `run_campaign.py` des lots XE s’exécutent avec `--repo <chemin absolu de routeur> --backend worker --output <dossier temporaire du lot>`. Le lanceur `run_validation.py` du corpus normalisation prend le même `--repo` et son propre `--output`, sans argument `--backend`. Disposer les répertoires sous un même dossier temporaire avec leurs noms d’origine, puis le passer à `summarize_baseline.py`.
