# Validation Huawei VRP 8

## Résultats

| Campagne | Résultat |
| --- | --- |
| Archive v0.4 extraite, TTP réel | 100 réussis, contrat Pydantic activé |
| Huawei intégré, contrat Pydantic et JSON Schema livré | 139 réussis, dont 39 cas indépendants paramétrés et d'intégration |
| Sonde de toutes les variantes TTP | 195 captures attendues et 187 suffixes négatifs, zéro divergence |
| Suite Cisco et Junos avant intégration | 844 réussis, 10 échecs, 5 ignorés |
| Suite Cisco et Junos après intégration | 844 réussis, les mêmes 10 échecs et 5 ignorés. Aucun changement d'identité ou de statut. |
| Résultat consolidé après intégration | 983 réussis, 10 échecs historiques, 5 ignorés |
| Comparateur Cisco LAB A–F | 528 couples verdict et applicabilité identiques. Six JSON normalisés et diagnostics NTP identiques aux références. |
| Comparateur Junos | 534 couples verdict et applicabilité identiques sur hiérarchique, set et XML. JSON normalisés et sources de preuve identiques. |
| API Python Cisco IOS/IOS XE | Normalisation et projection de provenance concordantes, liens du `SourceMap` validés avant/après. |

Les 859 tests hérités ont été comparés par identité. La baseline a nécessité le rejeu de deux tests CLI sur le snapshot Git immuable avec un dossier temporaire accessible. Le lancement initial avait un chemin temporaire dont le parent était absent. Le rejeu a réussi les deux tests.

La suite après intégration a collecté la version Huawei intermédiaire. Pendant son exécution, le catalogue Huawei a été étendu et le manifeste sur disque a changé après l'import Python. Les 131 échecs Huawei de ce lancement correspondent à une version chargée et des fichiers de templates désynchronisés. Les résultats Huawei retenus proviennent du rejeu dédié sur l'état final. Les 859 résultats Cisco et Junos de ce même lancement sont complets et concordent avec la baseline. Les [comptes par campagne](VALIDATION_RESULTS.json) conservent les deux exécutions.

## Oracles et confidentialité

- Les tests réseau synthétiques imposent des résultats explicites par famille, dont contexte réel, arguments, terminaisons, suffixes et provenance physique. La reconstruction du format `table` vérifie la liaison à un lot et l'ordre des positions au-delà de 4 096 lignes.
- Une copie locale de `system.ttp` modifiée a changé les captures. Sa suppression a produit une erreur explicite. Le test d'absence de dépendance TTP a également produit le code attendu.
- Les sentinelles couvrent mots de passe locaux, RADIUS, HWTACACS, SNMP, NTP, IPsec, BGP, PEM et emplacements opaques. Les vérifications portent sur déclarations, valeurs, métadonnées, diagnostics, sorties Python et les deux CLI. Les fichiers tests restent synthétiques.
- La CLI principale a généré `tmp/huawei_example/normalized.json` sur le fixture de base, avec 27 faits natifs, deux interfaces communes et le statut `validated_partial_declarations`. Les comparaisons Cisco ont exploité six configurations locales disposant de rapports HTML et JSON. Les captures Huawei publiques consultées sont des exemples partiels et aucune capture appariée authentifiée de la cible n'a été trouvée.

## Reproduction

Depuis la racine du dépôt avec l'environnement verrouillé déjà présent.

```powershell
.\.venv\Scripts\python.exe routeur/cli.py routeur/tests/huawei_fixtures/synthetic_basic.cfg --output tmp/huawei-example --os-family huawei_vrp8 --platform 'NetEngine 8000 M8' --release V800R023C00SPC500 --export-kind include-default
.\.venv\Scripts\python.exe routeur/tests/huawei_fixtures/variant_probe.py
Push-Location routeur
$env:HUAWEI_REQUIRE_CONTRACT = '1'
..\.venv\Scripts\python.exe -m pytest tests/test_huawei_ttp_migration.py tests/test_huawei_overlay.py tests/test_huawei_v03.py tests/test_huawei_integration.py -q --tb=short --basetemp ../tmp/huawei-tests
..\.venv\Scripts\python.exe -m pytest tests -q --tb=short --basetemp ../tmp/huawei-regression --junitxml ../tmp/huawei-regression.xml
..\.venv\Scripts\python.exe -m huawei tests/huawei_fixtures/synthetic_basic.cfg --platform 'NetEngine 8000 M8' --release V800R023C00SPC500 --include-default --output ../tmp/huawei-diagnostics
..\.venv\Scripts\python.exe -m docs.phase_show_evidence.compare_labs "$env:USERPROFILE/Downloads" --csv ../tmp/huawei-cisco.csv
Remove-Item Env:HUAWEI_REQUIRE_CONTRACT
Pop-Location
```

Pour l'avant/après, le snapshot de référence correspond à `git archive` de `9561179d61a65749ba7b02abb1ee3360401d4912`. Les deux collectes locales sont conservées dans `tmp/huawei_parity_before_seeded` et `tmp/huawei_parity_after_seeded`. Le harnais `tmp/huawei_parity.py` reçoit le chemin du moteur, le dossier de captures Cisco et le dossier de résultats. Il compare les empreintes et les couples de résultats avec `PYTHONHASHSEED=3819`. Les sources de preuve Cisco et Junos sont validées à partir de leurs transactions productrices.
