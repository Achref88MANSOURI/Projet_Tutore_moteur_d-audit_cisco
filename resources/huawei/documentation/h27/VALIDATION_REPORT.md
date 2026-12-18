# Validation indépendante Huawei H27

La campagne a exécuté six configurations complètes au sens du scénario synthétique. Elles représentent des extraits partiels du format `display current-configuration include-default`. Le harnais a fourni au CLI la plateforme du manifeste et la release `V800R023C00SPC500`, sans déclarer de complétude opérationnelle. Les six projections ont passé séparément la validation Pydantic et le JSON Schema du dépôt.

## Référence et méthode

- Branche `main`, commit local `951e71f9fc1b4afe29e5e1cae7025c7cc804f71e`. Le dossier utilisateur préexistant `Huawei_H27_corpus_v2/` et ses 17 fichiers concordent par SHA256 avec l'archive extraite et la copie de test.
- Le vérificateur fourni a validé les 464 lignes, les 343 assertions et les 78 étiquettes de rendu synthétique d'une valeur par défaut. Ces étiquettes sont conservées sans inférer leur sérialisation sur un appareil.
- Le harnais compare les valeurs et types du DTO observé aux oracles livrés, puis vérifie contextes, lignes, états natifs et cibles. La comparaison inverse examine les faits natifs et les membres des collections communes. Les contrôles ne dépendent pas du catalogue pour définir les attentes.
- Python 3.12.14, TTP 0.10.1, Pydantic 2.14.1, jsonschema 4.26.0 et pytest 8.4.2. Les deux campagnes ont traité des snapshots séparés. Les traces locales de déclarations et normalisation se trouvent dans `tmp/h27/before` et `tmp/h27/after`.

## Résultats finaux par configuration

Ce tableau compte les états des faits natifs. La colonne « non résolues » contient les présences de credential attendues en statut non résolu.

| Configuration | Assertions applicables | Correctes | Incorrectes | Manquantes | Non résolues attendues | Faux positifs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 01 Minimal | 44 | 44 | 0 | 0 | 0 | 0 |
| 02 Administration sécurisée | 60 | 59 | 0 | 0 | 1 | 0 |
| 03 Administration héritée | 39 | 38 | 0 | 0 | 1 | 0 |
| 04 Routage entreprise | 57 | 57 | 0 | 0 | 0 | 0 |
| 05 PE opérateur | 77 | 77 | 0 | 0 | 0 | 0 |
| 06 Multiservice | 60 | 60 | 0 | 0 | 0 | 0 |
| **Total** | **337** | **335** | **0** | **0** | **2** | **0** |

## Avant et après

| Indicateur | Baseline | Final |
| --- | ---: | ---: |
| Signatures TTP | 173 | 203 |
| Variantes syntaxiques | 195 | 226 |
| Signatures candidates | 65 | 46 |
| Reconnaissance, paramètres et contexte sur les assertions qualifiées, chacun | 256/337 | 337/337 |
| Position physique sur toutes les assertions | 343/343 | 343/343 |
| Provenance des faits natifs | 256/337 | 337/337 |
| Normalisation native, incluant les deux non-résolutions attendues | 200/337 | 337/337 |
| Projections communes représentables | 32/104 | 104/104 |
| Références positives et qualifiées | 7/14 | 14/14 |
| Faux négatifs de reconnaissance | 81 | 0 |
| Types de faits qualifiés absents | 29 | 0 |
| Faux positifs dans les six transactions, sur les champs vérifiés | 0 | 0 |
| Tests Huawei réussis | 139 | 166 |
| Nouvelles régressions Cisco ou Junos | Référence | 0 |

Six assertions sont conservées sous `NOT_VERIFIABLE` dans les deux scores, avec leurs lignes et motifs. Elles portent sur les deux formes ACL sans source explicite, la liaison au schéma AAA, l'orthographe `reliable` de la confiance NTP, le service AAA combiné FTP/Telnet et la commande réseau BGP de la fixture. La qualification des 104 champs communs est définie par leur correspondance explicite avec le contrat. Les 14 liens positifs sont calculés à partir des identités présentes dans les oracles. Les deux autres diagnostics finaux d'AAA et de groupe SNMP du scénario 02 reflètent respectivement une forme candidate et l'absence d'une déclaration USM autonome. Ils restent visibles.

La sonde du moteur réel a validé les **226 variantes et 216 contrôles de suffixe**. Les 27 nouveaux cas pytest couvrent les configurations mixtes et leurs bannières, les IPv4 primaires contradictoires, les identités dupliquées, les bornes natives, les marqueurs, les références et la confidentialité. Le lot supplémentaire de quatre mutations a utilisé le même snapshot de code, avec son propre dossier de tests. Six opérandes synthétiques ont été contrôlés sur les exports et les deux flux de sortie de chaque campagne. Aucun opérande n'a été retrouvé dans les canaux vérifiés.

## Non-régression Cisco et Junos

Les comparaisons avant et après ont vérifié les **528 couples verdict et applicabilité Cisco** sur les LAB A à F et les **534 couples Junos** sur trois formats. Normalisation et diagnostics NTP concordent pour tous les LAB Cisco, et les preuves Junos concordent par configuration. Les comparaisons des API IOS et IOS XE couvrent les JSON de normalisation et les liens de provenance.

La première suite sur le snapshot de référence n'avait pas le fichier Junos LAB06 référencé hors de `routeur`. Ce test a été rejoué avec le fixture original et a réussi. Le snapshot final inclut ce fichier dès sa création.

La consolidation par identité confirme **844 réussites, les mêmes 10 échecs antérieurs et 5 tests ignorés** parmi les 859 tests Cisco et Junos. La suite principale finale compte **1 006 réussites**. Les quatre mutations supplémentaires réussies sur le même moteur figé portent le total à **1 010 réussites**, dont **166 Huawei**. Les dix échecs et leurs identifiants sont consignés dans [les résultats finaux](FINAL_RESULTS.json).

## Reproduction locale

Depuis la racine du dépôt avec l'environnement verrouillé.

```powershell
.\.venv\Scripts\python.exe routeur/tests/huawei_fixtures/h27/verify_corpus.py
.\.venv\Scripts\python.exe routeur/tests/huawei_fixtures/h27/validation_harness.py --engine routeur --raw tmp/h27/replay --output tmp/h27/replay_results.json
.\.venv\Scripts\python.exe routeur/tests/huawei_fixtures/variant_probe.py
Push-Location routeur
$env:HUAWEI_REQUIRE_CONTRACT = '1'
..\.venv\Scripts\python.exe -m pytest tests -q --tb=short --basetemp ../tmp/h27/pytest_replay --junitxml ../tmp/h27/pytest_replay.xml
Remove-Item Env:HUAWEI_REQUIRE_CONTRACT
Pop-Location
```

Pour comparer à la référence, extraire `git archive 951e71f9fc1b4afe29e5e1cae7025c7cc804f71e` avec `routeur` et le fixture `Junos_6_tests/06_supervision_xml/configuration.xml`, puis passer le chemin de ce `routeur` à `--engine`. Les documents machine lisibles contiennent les dénominateurs, exclusions et résultats par domaine. [Baseline](BASELINE_RESULTS.json), [final](FINAL_RESULTS.json), [divergences](DIVERGENCES.json), [matrice](COVERAGE_MATRIX.json), [corrections](CORRECTIONS.md).

La qualification reste documentaire et synthétique. Des captures appariées et authentifiées sont nécessaires pour attribuer les réglages affichés par défaut, confirmer les formes encore candidates et déterminer les effets de l'héritage sur équipement.
