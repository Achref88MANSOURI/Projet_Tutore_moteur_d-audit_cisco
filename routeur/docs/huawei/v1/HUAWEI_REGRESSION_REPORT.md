# Rapport de validation et de régression Huawei V1.0

## Référence lors de l’ouverture de la mission

La suite existante a été lancée depuis la racine avant modification avec `PYTHONPATH=routeur` et `.\.venv\Scripts\python.exe -m pytest -q --tb=short routeur/tests`. Elle a produit 996 réussites, 5 ignorés, 10 échecs et 14 erreurs de préparation. La campagne a continué pendant le développement, dont certains tests démarrent des sous-processus à partir du workspace vivant.

Les 14 erreurs de préparation concernent l’accès Windows au dossier temporaire pytest. Trois échecs concernent des tests UI. Les sept autres concernent une attente AAA VRF, le diagnostic Syslog sur une release incohérente, deux cas de preuves opérationnelles, deux cas IOS services et une comparaison TTY. Les attentes et les composants concernés ont été conservés.

## Campagnes après intégration

| Vérification | Résultat |
| --- | --- |
| Tests ciblés existants Huawei, Junos et export JSON | 119 réussites avec `--basetemp tmp/huawei_v1_targeted`. |
| Rejeu ciblé des échecs initiaux et de deux erreurs Junos depuis `routeur/` | Les mêmes 10 tests restent en échec. Les deux tests Junos passent avec le répertoire temporaire dédié. Les trois tests UI échouent aussi depuis le bon répertoire. |
| Comparateur Cisco LAB A–F | 528 couples verdict/applicabilité identiques. Les six documents normalisés et diagnostics correspondent aux références du comparateur. |
| Compilation Python et TTP | Compilation Python réussie. Chargement des 203 signatures de base et compilation des 80 signatures V1. |
| Catalogue et matrice | 24 empreintes du manifeste concordantes. 69 fiches, 56 schémas CORE-B et 126 couples de commandes appariés aux signatures et à la matrice. |
| Interface et export | Aide CLI exécutée. Sélection Huawei et archive JSON/HTML vérifiées avec l’opération simulée à partir des métadonnées du catalogue. |
| Suite complète dans `routeur/` avec répertoire temporaire dédié | 1 010 réussites, 5 ignorés, les mêmes 10 échecs et aucune erreur de préparation. |

Les 14 erreurs de préparation disparaissent avec le répertoire temporaire dédié. Les dix identifiants de tests en échec se retrouvent dans les deux campagnes. Les derniers ajustements au chemin d’audit V1 ont été vérifiés par compilation et contrôle statique des symboles. La suite de régression existante ne fournit pas d’oracle pour ces règles.

```powershell
# Depuis la racine avec PYTHONPATH=routeur
.\.venv\Scripts\python.exe -m pytest -q --tb=short --basetemp tmp/huawei_v1_targeted routeur/tests/test_huawei_integration.py routeur/tests/test_huawei_overlay.py routeur/tests/test_huawei_h27.py routeur/tests/test_huawei_h27_corpus_mutations.py routeur/tests/test_juniper_integration.py routeur/tests/test_audit_json_export.py
.\.venv\Scripts\python.exe -m compileall -q routeur/huawei routeur/audit_cli.py
.\.venv\Scripts\python.exe routeur/audit_cli.py --help
# Depuis routeur/
..\.venv\Scripts\python.exe -m pytest -q --tb=short --basetemp ../tmp/huawei_v1_after tests
..\.venv\Scripts\python.exe -m docs.phase_show_evidence.compare_labs --csv ../tmp/huawei_v1_cisco_comparison.csv
```

Ces vérifications portent sur la cohérence technique, les interfaces et les comportements existants. La campagne fonctionnelle nouvelle, comprenant les captures Huawei et leurs oracles par contrôle, est réservée à la phase suivante.
