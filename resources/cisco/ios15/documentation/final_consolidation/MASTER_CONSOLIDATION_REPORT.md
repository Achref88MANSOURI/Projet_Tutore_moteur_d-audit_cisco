# Consolidation Cisco IOS 15 et contrôles ciblés IOS XE 17

**ACCEPTED_WITH_DOCUMENTED_LIMITATIONS** · 18 décembre 2026 · branche main · base Git 4cc5c4ec30d0c64647bff445122a26f617e18aef avec les changements locaux de [FILES.csv](FILES.csv).

Le candidat corrige les quatre échecs historiques et restaure quatre tests. L’analyse étendue est activée explicitement par la case « Analyse étendue 1.1 » ou par `security_policy.version = "1.1.0"`. Cette séparation préserve le sens des anciennes requêtes. Chaque audit garde 90 contrôles officiels, dont 87 automatisés et trois manuels. Les huit conclusions techniques et organisationnelles sont publiées à part.

## A. Diagnostic

La [matrice des 14 causes](ROOT_CAUSE_MATRIX.csv) localise les fonctions, les pièces de reproduction, le risque, la correction et la limite de chaque cas. Les chemins de code partent de routeur. Les journaux suite*.log de départ se trouvent sous before/test_results. Les [données requises](DATA_DEPENDENCY_MATRIX.csv) précisent comment vérifier chaque cas.

* P0 et P1. Le prédicat AAA historique pouvait valider une source hors de la VRF démontrée. La portée indéterminée entraîne maintenant une revue. Trois essais de services IOS 15 s'arrêtaient à la sélection XE. Les tests distinguent le rejet attendu et la vérification des services sur des exemples 17.9. Les quatre LAB retrouvés ont été vérifiés par empreinte. La provenance historique reste distincte de la réussite du candidat.
* P2 et P3. Les ACL nommées exigent une preuve d'association pour chaque VTY. Le calcul statique suit l'ordre des règles, les champs des en-têtes et les fragments dans un espace borné. Voir [validation ACL et VTY](ACL_SEMANTIC_VALIDATION.md).
* P4 et P5. Le moteur rapproche les principaux SNMPv3 de leur moteur et de leurs restrictions. Il distingue aussi les identités des destinations et la portée des catégories. Voir [SNMPv3](SNMPV3_VALIDATION.md) et [notifications](SNMP_DESTINATIONS_VALIDATION.md).
* P6. Trois erreurs HTTP 400 provenaient d'attaches conservées après exclusion de définitions opaques, ambiguës ou dynamiques. Sur les trois cas enrichis, HTTP 200 préserve les autres évaluations et laisse les deux constats frontaliers en revue. Voir [robustesse](PARSING_ROBUSTNESS_REPORT.md).
* P7. Les libellés des cartes et leur espacement sont corrigés. Les données, l'état des formulaires et les exports ont été vérifiés dans Chrome. Voir [parcours et captures](BROWSER_VALIDATION_REPORT.md).

## B. Avant et après

|Population|PASS|FAIL|N/A|Revue|Traités|
|---|---:|---:|---:|---:|---:|
|CIS, avant et après|363|113|173|71|649|
|Supplément, avant|13|1|18|32|32|
|Supplément, après|13|4|18|29|35|
|Tableau académique, avant|19|7|28|34|54|
|Tableau académique, après|19|10|28|31|57|

Le [tableau académique](ACADEMIC_RESULTS_TABLE.md) est une sélection de 88 décisions déjà comptées. La [comparaison détaillée](BEFORE_AFTER_COMPARISON.csv) isole trois passages de revue à FAIL pour 3.2.1 technique. Sur PRO01 et PRO02, la séquence 70 permet un témoin TCP avec ACK ou RST de source 224.0.0.0. Sur PRO04 réconcilié, la séquence 55 permet OSPF depuis 172.20.44.1. La politique expérimentale ne prévoit pas d'exception pour un éventuel voisin légitime. Ces témoins portent sur le filtre statique. Ils n'établissent aucune traversée effective.

La médiane du pilote PRO passe de 5,134 à 6,350 s sous charge concurrente. Les mesures ne permettent pas d'attribuer cette hausse à une modification précise. Les temps par lot et les micro-mesures figurent dans le [rapport de non-régression](NON_REGRESSION_REPORT.md).

## C. Réception expérimentale P8

Les colonnes donnent successivement PASS / FAIL / N/A / revue. Chaque ligne correspond à 90 décisions officielles et huit décisions supplémentaires par exécution.

|Variante|CIS inchangé|Supplément avant|Supplément après|
|---|---|---|---|
|PRO01_nominal|53 / 11 / 21 / 5|4 / 0 / 0 / 4|4 / 1 / 0 / 3|
|PRO02_legacy|41 / 20 / 22 / 7|1 / 0 / 2 / 5|1 / 1 / 2 / 4|
|PRO03_interne|48 / 13 / 23 / 6|2 / 0 / 4 / 2|2 / 0 / 4 / 2|
|PRO03_partenaire|48 / 13 / 23 / 6|2 / 1 / 2 / 3|2 / 1 / 2 / 3|
|PRO04_preuve_perimee|32 / 13 / 17 / 28|0 / 0 / 0 / 8|0 / 0 / 0 / 8|
|PRO04_preuve_reconciliee|53 / 13 / 19 / 5|4 / 0 / 0 / 4|4 / 1 / 0 / 3|
|PRO05_apres|46 / 11 / 26 / 7|0 / 0 / 6 / 2|0 / 0 / 6 / 2|
|PRO05_avant|42 / 19 / 22 / 7|0 / 0 / 4 / 4|0 / 0 / 4 / 4|

La [grille initiale](VALIDATION_PLAN.md) retrouve 711 des 720 couples verdict et applicabilité officiels. Sept écarts portent sur le verdict et deux sur la seule applicabilité. Les neuf arbitrages de P0 ont été faits après observation et avant les corrections. La [matrice CIS](PRO_FULL_VERDICTS_MATRIX.csv) conserve les deux lectures. L'accord de 720 sur 720 après arbitrage n'est donc pas entièrement aveugle. Les [64 décisions supplémentaires](PRO_CONTEXTUAL_RESULTS_MATRIX.csv) concordent toutes avec les attentes initiales du mode étendu.

* Pytest passe de 1 615 succès, quatre échecs et cinq tests ignorés à 1 683 succès, aucun échec et un test ignoré. Les 60 nouveaux tests passent. [Comparaison par test](TEST_COMPARISON.csv).
* Les 600 oracles ACL historiques sont préservés. Les 120 nouvelles listes couvrent 15 360 en-têtes. Les cinq opérateurs de port sont vérifiés sur les 65 536 valeurs. Les [35 scénarios supplémentaires](ADDITIONAL_CHECKS.csv) concordent.
* Les [130 vérifications historiques](HISTORICAL_130.csv) comprennent 13 mutations détectées et six comparaisons causales. Les [11 nouvelles paires](ADDITIONAL_PAIRS.csv) isolent les changements attendus.
* Les 528 couples LAB et les 7 200 couples du corpus fixe sont conservés. Le pilote PRO historique valide 121 verdicts, 118 applicabilités notées et 15 comparaisons. Les tests Juniper, Huawei et Nokia ne montrent aucune nouvelle régression.
* Les 12 parcours Chrome, les 19 comparaisons directes, les téléchargements et les cinq largeurs sont documentés. Les trois figures de PRO01 proviennent du même parcours.

## D. Inventaire

[FILES.csv](FILES.csv) recense les 24 fichiers modifiés et les sept ajouts de code, schémas et tests, avec leur rôle et leurs empreintes. Le [rapport d'implémentation](IMPLEMENTATION_REPORT.md) explique les interactions. L'[index](README.md) recense les documents créés et les dossiers de preuve. Le manifeste privé énumère les pilotes de travail et les artefacts. Les modifications préexistantes Huawei et Nokia restent hors du candidat.

## E. Limites

La [fiche de réception](FINAL_ACCEPTANCE_REPORT.md) associe chaque limite à son impact et aux preuves manquantes. Les revues persistantes concernent notamment la liaison réelle des VTY, les principaux SNMPv3, les conditions non statiques et les observations périmées. La réception ne démontre ni livraison de notification, ni accès réel, ni certification CIS.

## F. Décision

Les [18 critères](ACCEPTANCE_MATRIX.csv) justifient la réception avec limites. Le ZIP externe RSA/SSH est absent. L'ancien pilote indique toujours accepted_reference=false et accepted=false sur ce checkout malgré la conformité fonctionnelle. L'identité locale vérifiée ne se substitue pas à celle du commit historique. Les chiffres et empreintes exploitables sont dans [acceptance.json](acceptance.json).

