# Intégration Juniper — checkpoint actif

## Mise à jour J13.2 — 10 décembre 2026

**J13_2_CONSOLIDATION_COMPLETE**. Référence de départ propre `main/1712ffc7`.
Les correctifs confidentialité/HMAC, XML canonique, portée statique des services,
Syslog et résolution BGP mutualisée sont livrés; mapping commun borné sans
changement de RouterContractV1. Détails et limites :
[rapport J13.2](../../../Junos_6_tests_results_J13_2/VALIDATION_REPORT.md).

- Corpus original préservé : 85/85 verdicts ciblés, zéro faux PASS/FAIL, deux
  NEEDS_REVIEW légitimes; LAB-06 : 21 → 0 occurrences dans le DTO réel.
- Parsing 81/92; normalisation 86/92 selon méthode J13.1, 92/92 avec paramètres
  BGP nouvellement matérialisés, mêmes unités. Deux triplets de formats validés.
- Référence réelle initiale : 701 passed, 10 failed, 5 skipped. Final :
  **781 passed, 10 failed préexistants, 5 skipped**, 796 cas en 662,48 s;
  **340 cas Juniper réussis**. Aucun nouvel échec, migrations normatives des
  anciens tests documentées; aucun oracle J13.1 changé.
- 528 couples Cisco et normalisations/diagnostics identiques; 1 246 couples de
  scénarios Juniper historiques comparés; douze mutants détectés.
- 6.7.3 reste partiellement automatisé faute de preuve temporelle OOB/DNS fiable
  au boot. Pas de commit check ni de contrôle visuel réel. Aucun commit/push.

Les sections suivantes conservent le checkpoint historique J1–J12.

Mission J1–J12 autorisée le 8 décembre 2026. Pas de commit, push, publication ou remédiation. Préserver les modifications utilisateur initiales.

## Réalisé

- Parseur natif set, hiérarchique et XML; provenance physique, activité, limites et rejets stricts. Héritage littéral résolu; constructions non qualifiées signalées par portée. Enveloppe Junos 1.0.0 et RouterContractV1 conservé.
- Matrice de 178 recommandations vérifiée sur corps/sommaire/annexe du PDF local : 148 Automated, 30 Manual. 148 évaluateurs enregistrés, 148 cas normatifs individuels; 30 revues humaines conservées. Détails : COVERAGE_REPORT.md et DATA_REQUIREMENTS.md.
- Observations manuelles séparées, version qualifiée et PKI corrélée; faits clients précalculés refusés. Origine et fraîcheur déclarées non authentifiées. Masquage contextualisé des secrets.
- API, worker, CLI, dashboard et exports JSON/HTML/ZIP branchés. Six tests d'intégration réussis; parsing indépendant et mutations exécutés. Expérience AST/XML/TTP terminée : PARSER_EXPERIMENT.json.
- Documentation mapping, sources et opérationnel disponible. Contrôle visuel écarté sur choix utilisateur : navigateur automatisable indisponible, accès à Opera refusé par auto-review car conversation Teams privée ouverte. Le harnais JavaScript ne prouve pas le rendu visuel.

## Validation Cisco

- HEAD initial : 66bf9d4b85c3a0a6d9c2226bb71f3dd05cb904fd. Huit modifications utilisateur préexistantes; empreintes locales tmp/juniper-initial-hashes.json. Instantané de validation initial tmp/juniper-initial-state.
- Référence active initiale vérifiée : 441 passed, 10 failed, 5 skipped, 456 cas. JUnit tmp/juniper-cisco-snapshot-before.xml.
- Comparateur LAB-A à LAB-F exécuté : 528 verdicts/applicabilités, normalisations et diagnostics NTP identiques aux références. CSV tmp/juniper-cisco-labs-comparison.csv.
- Suite finale complète terminée : 690 passed, 10 failed, 5 skipped, 705 cas en 1245,94 s. Zéro changement sur les 456 identités/résultats initiaux; 249 nouveaux cas réussis. Journal/JUnit tmp/juniper-final-suite.*; métriques VALIDATION_RESULTS.json.
- Suite Juniper à jour après durcissement des racines inconnues et nouveaux scénarios : 260 passed en 36,79 s, tmp/juniper-final-targeted.xml. Chevauchement avec la suite complète : 249 cas; ne pas additionner les totaux.

## Clôture du travail réalisable

- Six scénarios annotés réussis; résultats SCENARIO_RESULTS.json. Cinq mutants détectés, syntaxe Python/JavaScript, JSON et diff vérifiés. Exemples CLI configuration seule et enrichie générés/relu.
- Cinq fichiers utilisateur initiaux inchangés; toutes les additions initiales conservées dans README/index/webapp étendus. Aucun fichier suivi hors routeur modifié depuis les empreintes initiales.
- Documentation et commandes reproductibles : VALIDATION_REPORT.md, COVERAGE_REPORT.md, README et INTEGRATION_REPORT.md. Agents bornés terminés; aucun processus de test ou serveur de vérification laissé actif.
- Statut : **JUNIPER_INTEGRATION_PARTIAL**. Le code réalisable est livré dans le workspace, sans commit/push. Pas de travail indépendant laissé volontairement à une future phase.

## Limite externe réelle

6.7.3 : la configuration prouve le réglage du boot-server, pas sa résolution et sa joignabilité OOB à l'amorçage. Aucun équipement ni événement de boot qualifié n'est disponible. Ce chemin favorable reste NEEDS_REVIEW; ne pas le compter comme automatisation positive validée. Une reprise sur ce point nécessite une source temporelle brute qualifiée et rattachée à l'appareil, ainsi que la topologie de gestion au boot; ne pas accepter un simple JSON de faits affirmés. Les essais synthétiques ne constituent pas une validation sur MX/vMX réel. Contrôle visuel non exécuté conformément au choix utilisateur.
