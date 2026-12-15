# Checkpoint Huawei — 15 décembre 2026

## Correctif V2.0.1

Le benchmark `huawei-netengine-v2.0` utilise le moteur 2.0.1. La résolution des filtres IPv4, de MQC et des droits NTP, l’applicabilité des services et des interfaces ainsi que la traçabilité des faits ont été corrigées dans `routeur/huawei/`. Les 25 configurations se terminent sans erreur technique. Les 210 tests ciblés et les 45 mutations passent. Le [rapport de réception](../../../FINAL_VALIDATION/V2_0_1/FINAL_ACCEPTANCE_REPORT.md) détaille les 130 témoins et la [non-régression](../../../FINAL_VALIDATION/V2_0_1/REGRESSION_REPORT.md). La vérification directe du lanceur PowerShell reste bloquée par la politique locale d’exécution des scripts. Aucun changement de politique effectué.

## Profil V2.0 autonome

Le profil public par défaut est `huawei-netengine-v2.0`. Le lot comprend le catalogue V2, le résolveur, les évaluateurs, les extensions TTP, les parcours Web, API, CLI et batch. Les 10 déploiements et 15 historiques ont abouti sans erreur technique. Les 53 cas indépendants vérifient 265 attentes et 19 mutations détectées. Les garanties restent bornées aux formes et comportements documentés. Les limites de validation physique, les échecs historiques et la restriction PowerShell figurent au [rapport d’acceptation](../../../FINAL_VALIDATION/FINAL_ACCEPTANCE_REPORT.md). Voir le [guide V2](../../../FINAL_VALIDATION/USAGE.md).

## Historique du 14 décembre 2026

## Audit statique sans métadonnées obligatoires

Le lot de production sur les 15 snapshots a examiné les 1 035 contrôles, effectué 44 comparaisons et exporté les quinze archives. Le bilan est de 18 PASS, 3 FAIL, 88 NOT_APPLICABLE et 926 NOT_VERIFIABLE. Voir le [rapport d’audit statique](v1/HUAWEI_STATIC_AUDIT_REPORT.md) et le [guide](v1/HUAWEI_AUDIT_USAGE.md).

## Robustesse V1

Les domaines et chiffres littéraux sont fixés dans TTP, les références VLAN et trafic sont mieux qualifiées, et le rapport cumule les motifs de blocage. Les 15 configurations donnent 502 directives cohérentes, 63 inconnues et 0 mal classée. Les 283 tests ciblés passent. L’acceptation des 69 verdicts attend des captures et profils qualifiés. Voir le [rapport de robustesse](../../../Huawei_V1_Robustness_Improvement/FINAL_IMPLEMENTATION_REPORT.md).

## Catalogue d’audit V1.0

Les 69 fiches NetEngine 8000 sont intégrées dans l’audit CLI local avec les quatre verdicts et des politiques CORE-B par cible. La matrice recense 63 contrôles couverts pour les entrées nécessaires et 6 avec des variantes partielles. Le comparateur Cisco retrouve les 528 couples verdict/applicabilité de référence. La prochaine phase attend les captures de l’équipe pour la validation fonctionnelle. Voir le [rapport d’intégration](v1/HUAWEI_IMPLEMENTATION_REPORT.md) et le [guide](v1/HUAWEI_AUDIT_USAGE.md).

La suite complète compte 1 010 réussites, 5 ignorés et les mêmes 10 échecs qu’au lancement. Voir le [rapport de régression](v1/HUAWEI_REGRESSION_REPORT.md).

## H27

Les six configurations originales ont été rejouées depuis des snapshots séparés. Le catalogue contient 203 signatures et 226 variantes. La campagne satisfait 337 assertions qualifiées, avec six réserves documentaires, 166 tests Huawei réussis et aucun changement parmi les 859 tests Cisco et Junos. Les écarts, corrections et preuves sont dans le [rapport H27](h27/VALIDATION_REPORT.md).

## H15 à H26

Les phases H15 à H26 ont livré l'intégration locale de `huawei_vrp8`. Les fichiers sont disponibles dans le dossier `routeur`. Le contrat commun, le chargeur Cisco et le pipeline Junos ont été vérifiés dans la validation de non-régression. Les résultats détaillés et les commandes sont dans le [rapport](VALIDATION_REPORT.md).

Le périmètre confirmé repose sur des configurations synthétiques, des formes documentées et des références logicielles locales. Une campagne sur équipement requiert des exports appariés `display current-configuration` et `display current-configuration include-default`, un `display version` de la même source et un inventaire des commandes par variante. Ces preuves sont nécessaires pour attribuer les valeurs par défaut, qualifier l'héritage et étendre la couverture au NE40E. Le périmètre du présent lot s'arrête à la normalisation.

## Catalogue autonome V1.1

Voir le [rapport de validation V1.1](../../../reports/huawei_autonomous/IMPLEMENTATION_REPORT.md), le [guide](../../../reports/huawei_autonomous/USAGE.md) et le [catalogue révisé](../../../Huawei_Audit_Control_Catalog_V1_1/README.md).
