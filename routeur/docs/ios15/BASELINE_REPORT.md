# Phase 0 du 17 décembre 2026

Référence locale **ac331d94743e9c9e7d50a920b21d5808bf20a9e4**. Les seuls écarts initiaux sont une ligne remplacée dans run_huawei_batch.py et 14 entrées Nokia non suivies. Aucun changement initial dans routeur. Consignes racine et routeur, checkpoint DEVELOPMENT_STATE et scripts du pack consultés. Aucun accès réseau vers un équipement.

Le répertoire ignoré tmp/ios15-consolidation à la racine conserve localement les archives et extractions contrôlées, scripts, captures synthétiques, journaux et XML. Vérification des 14/14 SHA-256 publiés (README de tête et manifeste exclus), normalisation des séparateurs, refus des chemins absolus, traversées, collisions et flux alternatifs. La matrice compte 90 lignes de données. L'étude et la méthode Nipper éclairent les questions de contexte. Le PDF local reste la référence CIS.

## Identification

- Inventaire before.json de 695 fichiers routeur, SHA-256 du dictionnaire de chemins et empreintes sérialisé en JSON Python trié `b25ac480bc92bdb7e644c9900fd1d7bf4c01b7ddff030ffd55e36d1922af2c58`. Empreinte du manifeste incluant pip freeze et interpréteur `94f971bb800ddadb5a861242459fa180fa0bfcfa190885a4988b34fe51b67bbb`.
- Windows, Python 3.12.14, pytest 8.4.2, ttp 0.10.1, pydantic 2.14.1. Depuis routeur, .venv/Scripts/python.exe webapp.py avec CONFIG_STUDIO_PORT=54605. PID 30652, 127.0.0.1 uniquement. Le lanceur local campaign.py attend l'écoute et ferme son propre processus dans finally. Les deux scripts originaux utilisent --url, --corpus et des répertoires distincts, avec --save-responses pour le premier.
- Suite sur copie des mêmes fichiers dans before/routeur. Une collecte exploratoire a échoué faute des ressources Huawei du parent. Copie locale de ces ressources et des dépendances Nokia, puis quatre groupes de modules triés et distribués par indice modulo 4, pytest -q --tb=short -rfEs avec cache, basetemp et JUnit séparés. Les identifiants figurent dans les résultats de réception. Les essais ciblés SNMP, contexte et interface donnent 41 succès. Le comparateur docs/phase_show_evidence/compare_labs.py retrouve les six configurations et valide 528 couples verdict/applicabilité, six normalisés et NTP.

## Chaîne observée

webapp.Handler et le worker passent par web_analysis, cis_operation et les registres CIS. Le mode configuration seule contient 88 contrôles dont 85 exécutés. L'enrichi IOS contient 90 contrôles dont 87 exécutés. Les trois manuels restent 3.1.2, 3.2.1 et 3.2.2. OperationalTransaction vérifie la preuve de configuration et scelle les observations avant projection. EffectiveConfiguration distribue les faits. audit/cis construit Finding puis show_parsers/needs agrège les demandes. validate_public_response vérifie structure, compteurs et provenance. Le JSON API réduit ne transporte que quatre attributs par constat. Le navigateur utilise également l'audit détaillé. XE17 a son propre registre et ses propres contraintes de validation.

## Reproduction

Les deux LAB retrouvent les trois verdicts attendus (45 contrôles d'assertion cumulés, hors deux indicateurs de synthèse). Campagne 2 inchangée, 31 requêtes dont 26 succès HTTP et cinq rejets, 224 assertions, six FLAG et trois observations. Les erreurs HTTP sont génériques dans l'utilitaire. Le contrôle complémentaire du motif passe par le validateur et la transaction sur la même requête. Les résultats historiques ne prouvent ni la version de leur serveur ni l'état d'un équipement.

| Risque | État et preuve avant correction |
|---|---|
| RC01, RC02 | Reproduits. T01 contre T02/T02b/T03, agent désactivé dans community seul ignoré et contradiction entre commandes ignorée. |
| RC03 | Ambiguïté réelle. T04 N/A sans explication et T05 accepté. |
| RC04 | Reproduit. T07b contient une cible et une lacune de couverture, avec applicabilité inconnue. |
| RC05, RC11 | Reproduits. T10a REVIEW et T10b PASS sur le même conflit sans référence version. T24 lie même des résultats métier à une observation inutilisée. |
| RC06 | Reproduit. T02 demande à nouveau un inventaire intrinsèquement absent de la réponse. |
| RC07 | Confirmé dans le script, les diagnostics n'affectent pas le code de retour. |
| RC08 | Reproduit. T24 en conflit, 1.5.6 et 1.5.8 PASS par repli. |
| RC09 | Reproduit pour 1.5.2/3 et ligne inactive. 1.5.4 vérifie une autre propriété. Un inventaire opérationnel vide exhaustif est inaccessible au parseur actuel. |
| RC10 | Reproduit par ios15_characterize.py, destination identique et mode différent acceptés. |
| RC12 | Reproduit. T08 et T16 sont transportables par API mais impossibles à sélectionner dans le formulaire. |
| RC13 | Risque transversal, aucune régression imputée avant comparaison. Deux oracles de Phase 1 supposent encore zéro adaptateur SNMP ou 88 contrôles enrichis. |
| RC14 | Reproduit. Deux EvidenceNeed sans cible déclenchent ValidationError. À 16 captures la demande d'ajout persiste. |
| RC15 | Ambiguïté du sur-ensemble. T10b et test_partial_and_superset distinguent couverture et existence. |

Le script tests/ios15_characterize.py est descriptif et séparé de la réception. La capture étrangère est déjà invalidée, les doublons sont partiels, les dates divergentes conservées et le snapshot périmé refusé. T09 décrit un arrêt administratif. T27 et T28 sont des entrées non canoniques avec couverture incomplète. Aucune simulation de rejeu de commandes.
