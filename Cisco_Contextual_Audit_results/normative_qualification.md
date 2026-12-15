# Qualification normative Cisco

La matrice inventorie les couples de référentiel et de recommandation. Les métadonnées proviennent des catalogues actifs et les pages de début ont été vérifiées dans les PDF exacts IOS 15 v4.1.1 et IOS XE 17 v2.2.2. Le rapprochement des contrôles partagés utilise le `legacy_id` déclaré par le catalogue XE ou la fonction de raffinement effectivement appelée. Les intitulés et références sont repris pour l’identification locale des contrôles. CIS distribue ces PDF pour usage non commercial. [CIS Cisco Benchmarks](https://www.cisecurity.org/benchmark/cisco)

| Contrôle | IOS 15 v4.1.1 | IOS XE 17 v2.2.2 |
| --- | --- | --- |
| 3.1.4 uRPF | Automated, L2, imprimée 156–157 | Manual, L1, imprimée 162–163 |
| 3.2.1 Définition ACL | Manual, L2, imprimée 158–159 | Manual, L2, imprimée 165–166 |
| 3.2.2 Association ACL | Manual, L2, imprimée 160 | Manual, L2, imprimée 167 |

## Décisions sur les contrôles topologiques

- **3.1.4.** Les deux éditions visent les interfaces externes ou à risque élevé et décrivent une vérification stricte. La remédiation IOS 15 utilise `rx`. Celle de XE montre `rx allow-default`, alors que l’audit et la description ne définissent pas de critère autonome pour `allow-default`. La présence ou l’absence de cette option doit rester visible et ne suffit pas à prouver à elle seule qu’un autre réglage strict est en infraction. Une violation qualifiée sur une cible applicable suffit à un constat négatif. Une conclusion positive universelle exige une population qualifiée, un réglage probant sur chaque cible et l’absence de contradiction déterminante. Un inventaire exhaustif et l’absence d’interface cible doivent être établis avant toute inapplicabilité. En XE, le résultat technique est auxiliaire à la revue manuelle.
- **3.2.1.** Les éditions demandent une ACL étendue contre l’usurpation des sources internes, avec les adresses locales et les plages privées RFC 1918, et des permissions limitées par la politique de moindre privilège avant le refus final. Le bloc de remédiation couvre également `127.0.0.0/8`, `0.0.0.0/8`, `192.0.2.0/24`, `169.254.0.0/16`, `224.0.0.0/3` et `255.255.255.255/32`, en plus des RFC 1918 et des réseaux internes. Il présente des refus explicites journalisés. La restitution devra identifier les critères du texte d’audit et les vérifications issues de la remédiation, et préciser lesquels sont démontrés. Un refus implicite et un refus explicite journalisé donnent des résultats différents. Une politique métier partielle peut suffire à une réfutation déterminée, mais une permission inconnue au regard de cette politique doit rester à examiner.
- **3.2.2.** Le critère direct est une association IPv4 entrante appropriée sur chaque interface externe applicable. Il faut qualifier le sens, la référence et la définition résolue. Une association sortante ne satisfait pas l’exigence. La décision sur l’association est distincte de l’analyse complète du comportement de l’ACL en 3.2.1.

Le modèle de résultats doit maintenir le statut principal manuel et publier le résultat technique séparément pour 3.2.1/3.2.2 sur les deux éditions, ainsi que pour 3.1.4 en XE. Les contrôles d’authentification de routage restent limités aux preuves locales et à leurs relations.

## Portée de la matrice

Les 174 lignes exposent la classification, la page, le chemin de décision principal et les dépendances connues. Les six lignes topologiques décrivent les conditions proposées et leurs consommateurs. Les 34 entrées métier candidates qualifient la fonction envisagée du contexte. Les chemins hérités du bridge IOS sont des pistes historiques. Une cellule vide de prédicat ou de condition indique que l’analyse de cette branche reste à compléter. Une action `KEEP_UNCHANGED` indique qu’aucun changement contextuel n’est proposé dans cette matrice. Elle ne certifie pas le comportement de l’évaluateur.
