# Couverture Juniper au 8 décembre 2026

## Catalogue et exécution

Source : PDF local CIS Juniper OS Benchmark v2.1.0, 23 novembre 2020, 498 pages. Les 178 identifiants, classifications et pages ont été rapprochés du corps, du sommaire et de l'annexe. La [matrice](CIS_CONTROL_MATRIX.json) contient, pour chaque recommandation, faits, contexte, applicabilité, alternatives, défauts historiques, preuves, limites et références de tests. Le PDF intégral n'est pas redistribué.

| Classification source | Nombre | Implémentation |
| --- | ---: | --- |
| Automated, configuration | 145 | Évaluateur disponible |
| Automated, configuration et PKI observée | 2 | Chaîne publique vérifiée et corrélation au magasin Junos |
| Automated, preuve externe d'amorçage | 1 | 6.7.3 : réglage contrôlé; conformité positive non établie sans preuve au boot |
| Manual | 30 | Revue humaine conservée, besoins et preuves présentés |
| Total | 178 | Aucun identifiant ajouté au référentiel |

148 évaluateurs sont enregistrés et chacun possède un cas normatif distinct. Ce nombre mesure la présence d'un évaluateur, **pas 148 conformités automatisées validées**. Le cas nominal de 6.7.3 vérifie une absence décisive; il ne valide pas la branche positive de bout en bout. Les conclusions `NEEDS_REVIEW` et les 30 contrôles manuels ne sont jamais comptés comme des validations automatiques concluantes.

| Profil | Automated | Manual | Total |
| --- | ---: | ---: | ---: |
| Level 1 | 102 | 17 | 119 |
| Level 2 seul | 46 | 13 | 59 |
| Level 1 + 2 | 148 | 30 | 178 |

## Qualification des conclusions

`PASS`, `FAIL`, `NEEDS_REVIEW` et `NOT_APPLICABLE` restent distincts de `EXECUTED`, `MANUAL` et `NO_EVALUATOR`. Une absence exige une configuration committed complète dans la portée du prédicat; un héritage ambigu empêche cette couverture. Un défaut démontré peut établir un écart sans prouver la complétude de toute la configuration. Les ensembles sont évalués universellement, y compris pairs, interfaces, unités et instances; un seul objet conforme ne suffit pas.

Les environnements historiques cités par CIS sont notamment MX240/15.1R7 et vMX/18.3R1.9. Les essais locaux utilisent des entrées synthétiques : ils ne constituent pas une qualification sur matériel ni une garantie pour toutes les versions Junos. Les contrôles liés au matériel qualifient le modèle : les capacités physiques MX240 ne sont pas déduites d'un inventaire PIC ponctuellement vide, et vMX peut être explicitement non applicable.

La politique cryptographique de CIS 2020 est distinguée des recommandations modernes. La prise en charge d'une alternative dépend des liaisons et algorithmes effectivement prouvés. Une exception métier ne remplace pas le verdict CIS. Les rôles OOB/externes, comptes d'automatisation, services nécessaires et limites de sauts viennent d'un [contexte explicite](NORMALIZATION_MAPPING.md).

## Limites de preuve

- **6.7.3** : sans trace qualifiée du réseau de gestion à l'amorçage, résolution DNS éventuelle et joignabilité du boot-server, un réglage présent reste en revue. Aucun équipement ou journal de boot qualifié n'a été fourni. Une association NTP courante ne prouverait pas cet état passé.
- Les observations manuelles sont reconstruites depuis leurs sorties brutes dans l'opération; origine physique et fraîcheur restent non authentifiées. Les comptes structurels de sessions XML assistent la revue et ne prouvent pas l'authentification des sessions.
- Conditions et wildcards de groupes, apply-path et interface-range non résolus sont signalés par portée. Ces constructions ne produisent pas artificiellement une configuration effective complète.
- Le corpus public anonymisé conserve une erreur syntaxique de sa source et est rejeté; aucune qualification Junos 14.2 n'en est déduite.

Les [résultats de validation](VALIDATION_REPORT.md) distinguent tests, observations, déductions et éléments non vérifiés. Les [scénarios annotés](SCENARIO_RESULTS.json) ne sont un oracle que pour leurs assertions explicites; aucun taux global de précision n'est extrapolé aux autres verdicts.
