# Validation de l’intégration

## Nokia

Depuis `Nokia_Audit_V1_1/`, avant modification, `..\.venv\Scripts\python.exe -m unittest discover -s tests` a exécuté **48 tests réussis en 2,592 s**. Le moteur autonome déclare 42 prédicats. Le registre intégré et le manifest exposent les mêmes 42 identifiants.

Depuis `routeur/`, `..\.venv\Scripts\python.exe -m pytest -q --tb=short -k nokia --basetemp tmp/nokia-pytest-final tests` a exécuté **64 tests réussis**. Le test de comparaison vérifie l’égalité du document normalisé et des résultats complets, y compris preuves et motifs, sur deux fichiers d’origine et cinq mutations. Le fichier `audit_input.json` produit 42 PASS de configuration, avec 42 statuts STIG `NOT_EVALUATED`. Les négatifs couvrent JSON malformé, mauvais constructeur, benchmark et mode incompatibles, valeurs absentes ou mal typées, alias, groupes, références, taille et confidentialité.

Après le dernier ajustement de la détection automatique, le même passage avec `--basetemp tmp/nokia-pytest-acceptance` a donné 64 réussites. Les tests ciblés `test_platform_protection_and_template_isolation` et `test_auto_detection_rejects_unknown_input_without_selecting_a_catalogue` ont également réussi.

Le test CLI a produit et relu `normalized.json` et un ZIP avec rapport JSON et HTML. Le test HTTP a appelé les endpoints de normalisation, d’analyse, de catalogue et de manifest sur un vrai serveur local. Le test Edge automatisé a exécuté l’import du fichier, les filtres, l’ouverture des preuves et de la remédiation, puis les téléchargements JSON, HTML et ZIP.

Le scénario navigateur est rejouable avec `node tests/nokia_browser.cjs` depuis `routeur/`. Il utilise Playwright disponible dans l’environnement de validation. `NOKIA_TEST_PYTHON` sélectionne l’interpréteur Python et `NOKIA_TEST_BROWSER` sélectionne l’exécutable Edge ou Chromium. Le test démarre et arrête son propre serveur local.

## Non-régression

Commande ciblée depuis `routeur/`

```powershell
..\.venv\Scripts\python.exe -m pytest -q --tb=short --basetemp tmp/nokia-non-regression tests/test_web_listener.py tests/test_ios_evidence.py tests/test_iosxe17_normalization.py tests/test_juniper_integration.py tests/test_huawei_v2.py
```

**125 tests réussis.** Les tests Huawei confrontent notamment les verdicts par identifiant aux attentes des cas unitaires.

| Parcours | Rejeu |
| --- | --- |
| IOS 15 | `..\.venv\Scripts\python.exe -m docs.phase_show_evidence.compare_labs C:/Users/achre/Downloads` depuis `routeur/`. 528 couples verdict et applicabilité identiques. Les six normalisés et les six comparaisons de diagnostic concordent. |
| IOS XE 17 | Trois campagnes locales `run_campaign.py --repo <routeur> --backend worker --output <dossier du lot>`. Comparaison avec `baseline_xe_findings.json` via `summarize_campaigns`. Les 2 520 résultats configurés et enrichis conservent verdicts, applicabilité et empreintes des preuves et résultats techniques. Quatre assertions historiques des campagnes restent en échec aux mêmes cas. |
| Juniper Junos | Six requêtes via `webapp.analyze` rejouées avec le manifeste `Junos_6_tests` et le contexte `context_from_scenario`. Comparaison par `check_id` avec `Junos_6_tests_results_J13_2/LAB-*/audit.json`. 1 068 couples verdict et applicabilité identiques. |
| Huawei VRP8 | Tests `test_huawei_v2.py` inclus dans le passage ciblé. Les contrôles des cas V2 sont comparés aux oracles individuels. |

La collecte depuis la racine de `routeur/` confond le paquet XE historique `iosxe17_update/` avec la suite active. Cibler `tests/`. Sous Windows, le répertoire temporaire pytest par défaut a rejeté une création de fixture. Les passages ciblés utilisent un `--basetemp` local.

Suite active complète depuis `routeur/`

```powershell
..\.venv\Scripts\python.exe -m pytest -q --tb=short --basetemp tmp/nokia-reception-temp --junitxml=tmp/nokia-reception.xml tests
```

**1 461 réussites, 10 échecs et 5 ignorés.** Comparaison par nom qualifié de cas avec `Cisco_Contextual_Audit_results/baseline_tests.xml` et son rejeu `baseline_environment_retry.xml`. Aucun changement parmi les 1 412 tests communs et 64 nouveaux tests réussis. Les 10 échecs préexistants concernent les tests Cisco de source AAA, d’export et de dashboard, de diagnostics de version, de preuves opérationnelles, de services IOS et de TTY.
