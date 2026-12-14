# Catalogue Huawei NetEngine V1.1

Identifiant exécutable `huawei-netengine-v1.1`. Ce catalogue est un delta versionné sur la [V1.0](../Huawei_Audit_Control_Catalog_V1/README.md). La V1.0 fournit les identifiants, les commandes, les sources d’origine et les 56 schémas de politique historique. Le JSON V1.1 fournit l’exigence active, le périmètre, les faits, les critères et la limite du verdict pour chaque identifiant.

| Classification | Portée |
|---|---|
| direct | Exigence d’origine évaluable sur les déclarations couvertes. |
| documented | Exigence statique étayée par les références citées. |
| technical | Propriété technique issue d’une exigence d’origine. L’exigence métier et ses paramètres restent traçables. |
| contextual | Exigence conservée. Les faits et leurs lignes sources sont exposés et la conclusion dépend d’informations externes au fichier. |

L’entrée est la sortie intégrale de `display current-configuration include-default` fournie par l’utilisateur. Les preuves locales, l’héritage indéterminé, les ambiguïtés et les inventaires incomplets influencent les décisions qui en dépendent. L’agrégation est `FAIL > NOT_VERIFIABLE > PASS > NOT_APPLICABLE`.

La V1.1 fonctionne à partir du fichier seul. Les exigences historiques fondées sur une politique approuvée sont exécutables avec `huawei-netengine-v1.0`. Le champ CORE-A ou CORE-B historique reste visible dans la sortie JSON. Le champ `revision.classification` donne la nouvelle classification.

Voir la [matrice de correspondance](../reports/huawei_autonomous/CONTROL_ANALYSIS.csv), la [matrice de données](../reports/huawei_autonomous/REQUIRED_DATA_MATRIX.csv) et le [rapport](../reports/huawei_autonomous/IMPLEMENTATION_REPORT.md).
