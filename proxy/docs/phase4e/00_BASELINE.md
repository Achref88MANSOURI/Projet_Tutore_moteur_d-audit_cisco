# Baseline 4E

Commit observé `220cb2bd577e1306a039f8a08e1c66d544bf118e`, conforme à la référence. Arbre Git propre avant intervention. Les rapports 4A, 4B et 4C ont été relus. La chaîne reste syntaxe, capture TTP, ProxyContractV1, audit, puis sérialisation CLI ou web.

Python 3.12.10, Pydantic 2.14.4 et TTP 0.10.1. La suite initiale a produit **222 réussites**. La campagne dans le corpus externe a utilisé `run_tests.py --project . --backend both --audit --save-json --output outputs/phase4e/before`. Le script accepte `ttp`, `python-reference` et `both`. Les JSON de travail restent sous `proxy/outputs`, ignoré par Git.

Les 810 configurations produisent 810 contrats, 810 audits et 810 parités. Aucun diagnostic ni directive inconnue. Verdicts finaux identiques à la Phase 4 : 1 350 PASS, 5 229 FAIL, 23 796 NEEDS_REVIEW et 2 025 NOT_APPLICABLE.

Reproductions ciblées sur configuration normalisée en TTP : listener TCP 80 avec proxy HTTP reçoit REVIEW pour 4.1.1 et NA pour 4.1.2 et 4.1.5. TLS 1.3 avec préférence serveur activée reçoit FAIL sur 4.1.5. Un format combiné connu reçoit REVIEW sur 3.1. Une route grpcs avec vérification désactivée reçoit REVIEW sur 4.1.10 faute de capture. La liste STATIC ne décrit pas les preuves manquantes par règle.

Risques à vérifier : portée de TLS externe, regroupement des listeners, preuves opérationnelles, traitement des formats multiples et des exceptions, compatibilité des anciens contrats, JSON CLI et compteurs présentés par l'interface.
