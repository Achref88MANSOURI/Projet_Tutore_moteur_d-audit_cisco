# Instructions permanentes — Projet tutoré Cisco Audit Engine

## Objectif et priorité

Développer une chaîne déterministe de parsing, normalisation et audit Cisco IOS/IOS-XE. Référence actuelle : CIS Cisco IOS 15 v4.1.1. Le workspace local est la source de vérité. Livrer une tâche fonctionnelle à la fois; préserver le code existant et les modifications utilisateur.

Pour les commandes show, consulter uniquement la section active de `../resources/codex/MISSION_CODEX_AUDIT_SHOW.md`. Les présentes règles de délégation et de validation ciblée remplacent les anciennes obligations de revue exhaustive du document de mission. Ne pas inventer de source absente.

## Agents et quota

- Agent principal seul par défaut : Sol Medium. N'utiliser High que si la difficulté le justifie; Astra uniquement sur décision explicite de l'utilisateur. Préférer Standard.
- Aucun sous-agent pour une tâche ordinaire. Déléguer au maximum une tâche bornée à un seul sous-agent par mission, sauf autorisation explicite. Ne pas lancer les quatre profils systématiquement. Pas de délégation récursive ni d'analyse redondante.
- Cisco Expert : recherche documentaire ciblée; Parsing Engineer : blocage de parsing ou contrat; CIS Expert : ambiguïté normative; QA Reviewer : revue ciblée aux jalons ou sur demande.
- Seul le principal modifie le code partagé. Les spécialistes rendent des conclusions concises et référencées; fermer les threads inutiles. Ne jamais prétendre avoir lancé un agent absent.

## Gestion du contexte

- Commencer par `git status --short`, le checkpoint `../resources/documentation/routeur/DEVELOPMENT_STATE.md` s'il existe, et les fichiers directement concernés. Reprendre le travail inachevé sans recommencer les tâches terminées.
- Lire seulement les sections CIS et sources Cisco nécessaires. Réutiliser les recherches précédentes. Ne pas relire intégralement le dépôt, les grands JSON, les logs ou le benchmark.
- Utiliser des scripts déterministes pour les extractions et comparaisons; afficher uniquement les résumés et écarts. Éviter les logs volumineux, les analyses répétées et les refactorings hors périmètre.
- Mettre à jour un checkpoint concis après chaque tâche : phase, réalisé, fichiers, tests, prochaine action et blocages. Ne pas démarrer une autre phase automatiquement.

## Invariants techniques et sécurité


- Préserver l'architecture parsing → normalisation → résolution → audit. Ne pas parser de CLI dans les règles CIS.
- Conserver le comportement et la rétrocompatibilité du mode running-config seul. Ne modifier RouterContractV1 que si nécessaire, avec justification et tests.
- Pour les observations show, préférer un contrat séparé et un contexte de résolution explicite. Ne pas écraser silencieusement les faits configurés. Reconstituer les preuves dans une transaction autorisée; aucun JSON de faits fourni par un client ne peut autoriser seul un verdict.
- Ne pas déduire PASS d'une valeur absente, d'un inventaire non qualifié ou d'une commande ignorée. Ne pas transformer un échec de parsing en NOT_APPLICABLE. Un défaut démontré peut suffire à établir FAIL sous réserve d'applicabilité et de cohérence des sources.
- Conserver les contrôles manuels et les NEEDS_REVIEW justifiés. Ne pas inventer une topologie, un usage métier ou un état de session. Distinguer exigences CIS des politiques plus strictes.
- Masquer secrets, communautés SNMP et clés prépartagées dans les exports, logs, rapports et messages. Ne pas introduire de persistance inutile des captures brutes. Ne pas transmettre de configurations sensibles aux services externes. Ne pas désactiver sandbox/approbations.
- Ne pas ajouter de dépendance sans démontrer sa nécessité, vérifier son API et sa licence, et la verrouiller selon les conventions du dépôt.
- La traçabilité détaillée et le design de l'interface sont secondaires tant que la mission ne les demande pas; préserver les garanties de provenance nécessaires aux verdicts.
- Ne pas modifier les fixtures ou attentes pour faire passer les tests. Ne pas commit, push, supprimer des fichiers ni réinitialiser des modifications utilisateur sans instruction explicite.

## Validation ciblée et rapport

Codex assure le fonctionnement : syntaxe/imports, tests unitaires concernés, un parcours d'intégration de bout en bout pertinent, cas négatifs essentiels (notamment faux PASS, données incomplètes, secrets). Corriger les défauts reproductibles. Utiliser par exemple `pytest -q --tb=short` sur les fichiers de tests pertinents, avec l'environnement réel du dépôt.

La validation indépendante approfondie est assurée par l'équipe : analyse normative, scénarios complexes, mutations, comparaison complète LAB-A à LAB-F. Ne pas lancer systématiquement la suite complète, la campagne des 528 verdicts ou une revue QA. Une validation plus large peut être nécessaire pour un composant partagé critique : la justifier, limiter les répétitions et utiliser le comparateur existant. Ne pas confondre non-régression et exactitude.

Baseline historique (mode configuration seule) :

| LAB | PASS | FAIL | NEEDS_REVIEW | NOT_APPLICABLE |
| --- | ---: | ---: | ---: | ---: |
| A | 71 | 0 | 8 | 9 |
| B | 2 | 64 | 10 | 12 |
| C | 54 | 23 | 8 | 3 |
| D | 61 | 3 | 7 | 17 |
| E | 70 | 10 | 7 | 1 |
| F | 44 | 18 | 8 | 18 |

Lors d'une campagne complète demandée, comparer chaque verdict et applicabilité, pas seulement les totaux. Signaler toute référence absente et tout test non exécuté. Ne pas modifier les attentes pour faire passer les tests.

Rapport final court : fonctionnalités, fichiers modifiés, commandes de test et résultats réels, procédure de test manuel, limites et prochaine action. Ne pas annoncer de certification ni de validation exhaustive non réalisée. S'arrêter aux critères d'acceptation de la tâche.
