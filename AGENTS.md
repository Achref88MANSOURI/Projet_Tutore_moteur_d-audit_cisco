# Consignes du dépôt — préparation multi-constructeurs

## Périmètre et sources
- Workspace principal : ce dépôt uniquement. `routeur/` porte la chaîne réseau; `proxy/` est un projet distinct. Les AGENTS.md de ces sous-répertoires restent applicables.
- Objectif : configuration brute → parsing propre au constructeur → normalisation → résolution des preuves → audit → rapport, avec intégration SOAR ultérieure.
- État Juniper : intégration J1–J12 explicitement autorisée par la mission utilisateur du 8 décembre 2026. Checkpoint actif : `resources/juniper/documentation/PROGRESS.md`. Poursuivre les lots et corrections sans attendre une nouvelle instruction; préserver les modifications préexistantes.
- Contexte ciblé : [carte](resources/juniper/documentation/REPOSITORY_MAP.md), [décision](resources/juniper/documentation/ARCHITECTURE_DECISION.md), [plan et validation J0](resources/juniper/documentation/IMPLEMENTATION_PLAN.md). Ne lire que le document utile.

## Architecture et sécurité
- Préserver les parcours Cisco IOS/IOS XE et leurs API. Ne pas supposer RouterContractV1 indépendant du constructeur.
- Séparer faits configurés, valeurs héritées/résolues, défauts documentés et observations opérationnelles. `None` reste inconnu; une collection vide demande une preuve de complétude.
- Aucune CLI dans les règles d'audit; aucun défaut Cisco appliqué à Junos. Ne pas déduire PASS d'une absence, d'un échec de parsing ou d'un héritage non résolu. UNKNOWN conceptuel devient NEEDS_REVIEW selon le contrat existant.
- Lier les preuves à l'opération productrice. Un JSON client ne constitue pas une preuve de confiance. Masquer secrets et captures; ne pas envoyer de configuration sensible à un service externe.
- Aucun identifiant/exigence CIS inventé. Vérifier version, applicabilité, source normative et licence avant toute réutilisation externe ou dépendance.
- Préserver toutes modifications utilisateur. Aucun reset, commit, push, installation ou refactoring hors mission. Ne pas modifier les politiques de sandbox/approbation ni la configuration globale.

## Agents et coût
- Pour Juniper, ouvrir Codex à la **racine du dépôt** : `.codex/` contient les quatre profils J0. Les anciens profils de `routeur/.codex/` restent réservés au contexte Cisco; ne pas lancer deux profils pour le même travail.
- Le principal est le Lead Architect (`gpt-6.2-sol`, medium); aucun sous-agent orchestrateur. Seul le principal édite les fichiers partagés; toute future délégation d'écriture exige une mission explicite et des fichiers sans chevauchement.
- Un agent seul par défaut. Maximum deux sous-agents ouverts, sans récursion ni monitoring permanent. Pendant J0 : au plus deux recherches ciblées au total; parser_engineer, audit_engineer et qa_reviewer sont des profils seulement.
- Délégation : objectif unique, fichiers autorisés/interdits, résultat, arrêt et compte rendu de 300–500 mots maximum. Fermer le travail terminé; ne pas multiplier les agents pour démontrer le setup.
- Rechercher avec `rg`/`git ls-files` avant de lire; extraits ciblés, sorties compactes, contexte minimal et conclusions référencées. Ne pas renvoyer tout le dépôt aux agents ni relire les mêmes preuves.
- Medium pour développement courant; Luna high pour recherches/revues bornées. Aucun passage automatique à Astra, xhigh, Max ou Ultra. Aucune limite native de tokens fictive.

## Validation
- Aux futures étapes : tests pertinents d'abord (`pytest -q --tb=short`), traces détaillées seulement en échec. Suites complètes aux jalons justifiés, sans répétition sans changement pertinent.
- Préserver les verdicts **et** l'applicabilité Cisco; utiliser le comparateur existant si ses références sont disponibles. Ne pas modifier les attentes pour masquer un défaut.
- Rendre un checkpoint court : faits inspectés, décisions proposées, fichiers modifiés, validations réellement exécutées, limites et prochaine phase autorisée. S'arrêter au périmètre demandé.
