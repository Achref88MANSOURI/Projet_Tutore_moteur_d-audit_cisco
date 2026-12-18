# Audit, politiques et exactitude

Les 69 identifiants du catalogue ont une entrée dans le registre du moteur. Les 15 exécutions publiques produisent chacune 69 sorties, soit **1 035 NOT_VERIFIABLE** et aucun PASS, FAIL ou NOT_APPLICABLE. Le motif global réel est `PLATFORM_OR_RELEASE_UNQUALIFIED`. En renseignant uniquement une cible hypothétique, les 15 opérations restent bloquées par `CAPTURE_SOURCE_OR_COMPLETENESS_UNPROVEN`. Aucune politique locale ou déclaration CLI ne peut lever ces gardes.

Les 1 035 résultats conservent références et remédiation. Aucun n’a de preuve de configuration ou de politique par objet puisque le comparateur n’est pas atteint. Les 15 rendus HTML produisent 69 cartes chacun.

## Comparaison attendue

| Niveau | Comparables | Accords | Écarts | Portée |
| --- | ---: | ---: | ---: | --- |
| Workflow réel | 1 035 | 1 035 | 0 | Concordance de la garde source, attendue d’après le catalogue et le statut partiel des 15 fichiers. |
| Sondes locales | 32 | 32 | 0 | Comparateurs et agrégation sur les objets examinés, en supposant la source qualifiée pour isoler le code. |
| Oracles fournis | 0 sur 112 | — | — | 58 PASS, 10 FAIL, 6 NOT_APPLICABLE et 38 NOT_VERIFIABLE sur des prédicats locaux sans identifiant V1. |

Le taux de 100 % sur 1 035 compare seulement la qualification. Le taux de 100 % sur 32 concerne les sondes locales. Le dénominateur des verdicts de conformité vérifiés de bout en bout est **zéro**. Aucun faux PASS, faux FAIL ou NOT_APPLICABLE incorrect de bout en bout n’a été observé. Les indéterminations de la campagne réelle sont justifiées. La conservation d’un seul motif global masque les possibilités de diagnostic local.

Les 199 témoins ligne/commande des oracles correspondent au corpus. Une proximité est renseignée dans la matrice de comparaison lorsqu’elle est utile. Par exemple, le prédicat de rejet des routes ne vaut pas CP-23 ou CP-24, qui évaluent une liaison. DAD initial et reprise après conflit relèvent de mécanismes différents. Un scénario NETCONF sans rôle n’est pas une dérogation CORE-B approuvée.

## Politiques et agrégation

Quatorze fichiers accompagnent leurs prédicats de propositions locales, et CFG-10 n’en fournit aucune. Le schéma moteur exige la version de profil, une section par contrôle et des lignes par cible. Les propositions brutes sont rejetées par la validation d’entrée. La campagne principale ne leur attribue aucun effet.

Les sondes convertissent exclusivement des valeurs fournies pour MP-07, MP-27 et CP-25 à CP-27, dont des minutes en secondes et des ACL explicites. Les autres sondes utilisent des exigences autonomes. Elles vérifient les déclarations de protocoles VTY multiligne, plusieurs groupes ou objets déjà présents et les cas représentés de comparaison. Elles ne couvrent pas toutes les permutations PASS/FAIL/NV/exclusion, les exclusions approuvées ni la priorité indépendante sur une capture qualifiée contenant des cibles contradictoires. Cette lacune reste une exigence de validation.

Voir les [écarts](AUDIT_GAPS.csv) et les [comparaisons](EXPECTED_VS_ACTUAL.csv).
