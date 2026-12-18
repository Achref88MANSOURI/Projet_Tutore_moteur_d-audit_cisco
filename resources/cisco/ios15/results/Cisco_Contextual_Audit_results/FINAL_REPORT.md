# Audit Cisco contextuel

**CISCO_CONTEXTUAL_AUDIT_PARTIAL** · Relevé du 15 décembre 2026

## Référence établie

La révision de départ `59f9e733a9dd7a2095632806a38daab9b920503a` a servi aux exécutions de référence. Les PDF locaux identifiés par SHA-256 sont ceux des éditions exactes IOS 15 v4.1.1 et IOS XE 17 v2.2.2. Les deux sorties Huawei préexistantes ont été préservées. Les résultats du dépôt figurent dans la [baseline](BASELINE.md) et l’[inspection du code](code_inspection.md).

- Suite active complète, 1 380 réussites, 10 échecs, 5 ignorés et 17 erreurs de préparation. Les 17 tests ont tous réussi au rejeu avec un dossier temporaire neuf dans le workspace. Aucun test n’a été modifié.
- IOS 15 LAB A–F, 528 paires verdict et applicabilité concordantes. Les six documents normalisés et les diagnostics comparés concordent également.
- Campagnes d’audit XE, 11 cas réussis sur 15. Les quatre écarts préexistants portent sur le contrôle configuré `2.1.1.1.4`. Le corpus XE de normalisation compte 11 réussites sur 12.

## Qualification atteinte

La matrice [JSON](control_dependency_matrix.json) et [CSV](control_dependency_matrix.csv) contient exactement 174 couples uniques. Elle confirme la classification de chaque recommandation et localise son point de décision principal. Les six lignes topologiques décrivent les critères proposés et 34 lignes métier identifient la fonction envisagée du contexte. La [qualification normative](normative_qualification.md) précise les différences entre éditions et les cas qui doivent rester en revue. Les branches des contrôles hors de ces analyses ciblées restent à compléter. Les lignes qui s’appuient sur le bridge IOS distinguent les chemins candidats des preuves vérifiées.

Les essais synthétiques sur IOS et XE sont recensés dans la [matrice de couverture](data_coverage_matrix.csv). Ils ont confirmé l’absence de preuve de complétude pour une association `access-group` mal formée, la conservation d’un ordre d’entrée ACL `20, 10` dans le résultat normalisé et l’absence de distinction explicite entre ACL standard et étendue dans `ACLSet`. Ces observations sont déterminantes pour la résolution des cibles et du filtrage.

## Travail restant

Compléter la qualification des branches de la matrice, puis déterminer comment rattacher aux preuves privées la complétude des associations par interface et le type ACL. Le contrat contextuel, l’analyse symbolique des ACL, le raccordement des évaluateurs, les opérations HTTP, les formulaires et les exports contextualisés restent à réaliser. Le moteur applicatif n’a reçu aucune modification. La campagne contextuelle de bout en bout, les mutations, le navigateur et les mesures de performance finales n’ont pas été exécutés.

Les étapes de reproduction de C0 sont dans [BASELINE.md](BASELINE.md). Exécuter `.venv\Scripts\python.exe Cisco_Contextual_Audit_results\build_control_matrix.py` depuis la racine pour régénérer les deux matrices de contrôles.
