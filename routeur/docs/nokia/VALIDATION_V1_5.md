# Validation Nokia SR OS V1.5

| Exécution | Réussites | Échecs |
| --- | ---: | ---: |
| Baseline Nokia V1.4 sur `25c61b4` | 130 | 0 |
| Reproduction initiale R5 sur trois fixtures | 2 | 1 attendu |
| Suite Nokia V1.5, dont 18 cas ajoutés | 148 | 0 |
| Tests partagés HTTP et export CIS | 8 | 0 |
| Scénario Edge, affichage et quatre téléchargements | 1 | 0 |

Depuis `routeur/`, exécuter la suite avec l’environnement Python local.

```powershell
$files = (Get-ChildItem tests/test_nokia*.py).FullName
..\.venv\Scripts\python.exe -m pytest -q --tb=short --basetemp tmp/pytest-nokia-v15-final @files tests/test_web_listener.py tests/test_audit_json_export.py
```

Les oracles ciblés couvrent les collections invalides, identités composites, références dupliquées, défauts dans les conteneurs de présence et règles CPM masquées. Les mutations inversent la permission SNMP, changent la source, retirent la référence TLS, remplacent une politique VRF, changent la temporisation LDP et remplacent mesh par spoke. Le test du lot exécute le CLI sur un JSON synthétique et vérifie l’ensemble exact des identifiants. [Oracles](../../tests/test_nokia_v15.py)

Le scénario `node tests/nokia_browser.cjs`, exécuté avec Playwright du runtime et Microsoft Edge, a validé les résultats, les filtres et les téléchargements JSON normalisé, JSON d’audit, HTML et ZIP. Les 13 configurations de la campagne externe sont réservées à l’équipe.
