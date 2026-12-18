# Validation Nokia V1.3

## Campagne du 15 décembre 2026

Les 13 fichiers de `02_adapted/` ont produit chacun un normalisé JSON, un audit JSON et un rapport HTML. Les 546 couples fichier/contrôle de la baseline reproduite `20261215_213238` concordent avec les verdicts de la référence V1.2 `20261215_210517`. Les empreintes SHA-256 concordent pour tous les fichiers, y compris dans la campagne finale `20261215_214949`. Le corpus adapté contient des données dérivées de SPLab 26.3.R2 et des fragments VPLS, interprétés sous le contrat V1.3 de configuration complète SR OS 25.7.

| Verdict | V1.2 | V1.3 |
| --- | ---: | ---: |
| PASS | 20 | 49 |
| FAIL | 0 | 265 |
| NEEDS_REVIEW | 526 | 13 |
| NOT_APPLICABLE | 0 | 219 |

Les évolutions se décomposent en 29 revues devenues PASS, 265 devenues FAIL et 219 devenues NOT_APPLICABLE. Les 20 PASS et les 13 autres revues restent stables. Le script de qualification lit les JSON bruts et vérifie les hypothèses de forme propres au corpus avant de comparer les attentes à l’audit. La comparaison donne 0 écart sur 546 couples, soit 533 cas statiquement conclusifs et 13 revues justifiées. Ces mesures portent sur ce corpus et les sous-critères exécutés. [Qualification des 526 revues](REVIEW_QUALIFICATION_V1_2.csv) · [Comparaison des 546 verdicts](BEFORE_AFTER_V1_3.csv)

Les 13 revues sont des instances de CFG-782, pour lequel les listes MAC SSH client et serveur effectives et l’incidence du profil FIPS restent à établir. Le corpus n’a produit aucune erreur technique signalée par un prédicat ni erreur d’exécution. Les 1 378 utilisations de pointeurs de preuve vérifiées correspondent à des chemins présents dans les JSON normalisés. Les rapports contiennent 213 applications de défauts et le registre contient 37 valeurs vérifiées. Les fiches de contrôle conservent les clauses originales et documentent les décisions V1.3 dans `v1_3_policy`. [Fiches des 42 contrôles](CONTROL_QUALIFICATION.csv) · [Défauts](YANG_DEFAULTS_REGISTER.json) · [Limites](LIMITATIONS.md)

## Tests exécutés

- **89 tests Nokia réussis.** Ils couvrent notamment la CLI, HTTP, les exports, le catalogue, les mutations d’héritage, les défauts, le traitement des entrées invalides et l’isolation des diagnostics.
- **125 tests de non-régression réussis.** Suite ciblée Cisco IOS 15, IOS XE 17, Juniper Junos, Huawei VRP8 et serveur partagé.
- **Edge avec Playwright.** Import du JSON de démonstration, analyse réelle par le serveur local, affichage de la configuration et des preuves, filtres de verdict et de gravité et quatre téléchargements vérifiés. Sur cet exemple distinct du corpus, 40 PASS, un FAIL pour un filtre non attaché et une revue sur les sélecteurs LDP.

## Commandes

Depuis la racine du dépôt

```powershell
.venv/Scripts/python.exe run_nokia_batch.py
New-Item -ItemType Directory routeur/tmp/rejeu-v13
.venv/Scripts/python.exe routeur/docs/nokia/qualify_campaign_v13.py 02_adapted nokia_batch_results/20261215_213238 nokia_batch_results/20261215_214949 routeur/tmp/rejeu-v13
git diff --check
```

Depuis `routeur/`

```powershell
$nokiaTests = Get-ChildItem tests/test_nokia*.py | Select-Object -ExpandProperty FullName
../.venv/Scripts/python.exe -m pytest -q --tb=short --basetemp tmp/nokia-v13-verify $nokiaTests
../.venv/Scripts/python.exe -m pytest -q --tb=short tests/test_web_listener.py tests/test_ios_evidence.py tests/test_iosxe17_normalization.py tests/test_juniper_integration.py tests/test_huawei_v2.py
node tests/nokia_browser.cjs
```

Le parcours navigateur utilise l’installation locale de Playwright, le Python du dépôt et Edge via les variables d’environnement `NODE_PATH`, `NOKIA_TEST_PYTHON` et `NOKIA_TEST_BROWSER`.
