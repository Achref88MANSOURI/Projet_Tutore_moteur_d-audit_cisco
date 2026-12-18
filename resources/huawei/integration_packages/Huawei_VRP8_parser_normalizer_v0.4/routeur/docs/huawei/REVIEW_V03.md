# Revue v0.3 — 12 décembre 2026

## Résultat et périmètre
160 signatures, 95 dans le sous-ensemble documentaire retenu et 65 candidates. Ces compteurs ne sont ni une mesure de couverture globale VRP ni une qualification matérielle. L'entrée prioritaire est `display current-configuration include-default`. Le périmètre documentaire principal reste NetEngine 8000 M14/M8/M4 V800R023C00SPC500. NE40E reste non qualifié. Les guides constructeur complets et les captures authentifiées restent indisponibles.

## Sources complémentaires
Les identifiants S1–S18 sont documentés dans la référence H0 et les anciens rapports ; S19/S20 sont documentés dans REVIEW_V02.md. Les nouvelles sources suivantes ont été consultées par extraits ciblés, non intégralement. Certaines expressions candidates étendent les formes d'exemple : elles sont des hypothèses à qualifier, pas une affirmation de la syntaxe complète.

| ID | Source | Utilisation |
|---|---|---|
| S21 | [Basic Configuration R023](https://www.scribd.com/document/736040080/NetEngine-8000-M14-M8-and-M4-V800R023C00SPC500-Configuration-Guide-01-Basic-Configuration), 2023-09-30, p.167–170, 175–176, 203–205 | configuration d'usine AAA/SSH/MPLS, groupes de commandes, hors-ligne ; extrait p.40 sur session logging |
| S22 | [Interface and Data Link R023](https://www.scribd.com/document/736277566/NetEngine-8000-M14-M8-and-M4-V800R023C00SPC500-Configuration-Guide-04-Interface-and-Data-Link), pp.175–177 | Eth-Trunk, IS-IS port extension ; procédures CLI |
| S23 | [NE9000 R023 IP Routing](https://www.scribd.com/document/743048667/NE9000-V800R023C00SPC500-Configuration-Guide-08-IP-Routing) | piste BGP/OSPF/IS-IS/politiques ; signatures candidates à vérifier individuellement pour les cibles |
| S24 | [NE40E R024 VPN](https://www.scribd.com/document/981419514/NE40E-V800R024C10SPC500-Configuration-Guide-VPN) | formes VPN candidates, autre release |
| S25 | [IP Services R023](https://www.scribd.com/document/736277582/NetEngine-8000-M14-M8-and-M4-V800R023C00SPC500-Configuration-Guide-07-IP-Services), pp.393–394, 421–423 | VRRP, DHCP, service/profile de secours, portswitch ; extraits de fichiers de configuration |
| S26 | [IP Multicast R023](https://www.scribd.com/document/736306820/NetEngine-8000-M14-M8-and-M4-V800R023C00SPC500-Configuration-Guide-09-IP-Multicast), p.75 | PIM/IGMP ; procédure, pas une capture |
| S27 | [Huawei NE traffic policy](https://info.support.huawei.com/network/ptmngsys/Web/tsrev_ne/en/content/ne/05_edesk_ne_traffic_policy_doesnot_take_effect/edesk_ne_traffic_policy_doesnot_take_effect_edesk001.html), [traffic behavior](https://info.support.huawei.com/network/ptmngsys/Web/tsrev_ne/en/content/ne/05_edesk_ne_traffic_policy_doesnot_take_effect/edesk_ne_traffic_policy_doesnot_take_effect_edesk004.html) | sorties partielles ; release inconnue |
| S28 | [Huawei NE NAT](https://info.support.huawei.com/network/ptmngsys/Web/tsrev_ne/en/content/ne/04_edesk_ne_nat_configuraion_doesnot_take_effect/edesk_ne_nat_configuraion_doesnot_take_effect_edesk004.html) | sortie de commande spécifique, pas include-default ; candidate |
| S29 | [Huawei NE BFD](https://info.support.huawei.com/network/ptmngsys/Web/tsrev_ne/en/content/ne/80_edesk_ne_ethtrunk_fails_to_forward_packet/edesk_ne_ethtrunk_fails_to_forward_packet_edesk006.html) | forme de BFD Eth-Trunk ; release inconnue |

## Corrections et choix
- Métadonnées : en-tête release observé séparément de la valeur déclarée ; conflit disqualifiant. L'écho CLI n'est pas une preuve cryptographique.
- Marqueur `*` : le guide R023 le décrit pour les configurations hors ligne affichées avec all/inactive. Classification offline conservatrice sur le périmètre documentaire ; pas une preuve de présence dans include-default. `~` demeure non interprété sur cette release. Aucune injection de défaut implicite.
- Groupes : le guide R023 p.203–204 décrit command group et apply-command-group, les sélecteurs regex, l'application globale ou à une vue et une commande distincte d'expansion inheritance. Le format de sérialisation complet des groupes dans include-default n'est pas démontré. Le parseur isole le contenu jusqu'à end-group si présent, sinon jusqu'à la fin ; aucune promotion des commandes du groupe en configuration active. Les références exactes sont identifiées, mais l'héritage reste non résolu et la projection bloquée. Ce n'est pas un moteur d'héritage complet.
- Blocs potentiellement multilignes (header et certains peer-public-key) : mise en quarantaine conservatrice ; pas de reconstruction complète de leur contenu. Les autres formats multilignes non identifiés restent un risque à tester.
- Références : index par type et identité, vérification d'unicité et de qualification, diagnostics. Pas de preuve d'activation.
- Conflits : objets dupliqués, VRRP par identifiant, DHCP par section, portswitch et autres scalaires. La liste des règles de précédence reste incomplète.
- Faits effectifs directs : champ distinct, uniquement si déclaration de complétude, écho exact, release qualifiée, terminaison, aucune anomalie, aucune commande opaque et aucune déclaration non qualifiée. Liste limitée de propriétés directement configurées. Cela ne certifie ni l'origine ni l'état opérationnel, et ne résout pas l'héritage ou les défauts absents.
- Projection : ajout de déclarations SSH (algorithmes), Telnet, NTP, IPv6, VRF et VLAN ; champs exacts examinés dans le contrat distant. Aucune assimilation automatique de STelnet à l'état de tous les services SSH. Aucune utilisation comme entrée d'audit.
- Catalogue : `COMMAND_CATALOG.json` correspond aux règles exécutables. La fonction `summarize_corpus` donne les signatures observées et non exercées ; couverture globale explicitement inconnue.

## Validation réelle
`python -m pytest -q tests/test_huawei_overlay.py tests/test_huawei_v03.py --tb=short` : 95 réussis, 1 ignoré (contrat Python réel absent). Les tests sont des oracles synthétiques, pas des captures authentifiées. La correction d'un numéro de ligne attendu dans le nouveau test AAA a été effectuée après comptage manuel (ligne 7, non 8). Les tests historiques v0.2 n'ont pas été modifiés hors option d'échec obligatoire pour l'absence du contrat.

Vérification distante complémentaire : le JSON Schema du dépôt au commit `9561179d61a65749ba7b02abb1ee3360401d4912`, blob `e54607467cb2cb7915190ba217e1f98725933632`, a été récupéré via le connecteur GitHub. Un payload construit à partir du fixture de base enrichi en SSH/NTP a passé un contrôle structurel ciblé (113 visites de nœuds, zéro écart). Le contrôleur ad hoc ne vérifie pas les formats IP et n'est pas un validateur JSON Schema complet. Ce n'est pas la validation Pydantic réelle. DNS bloqué pour le téléchargement raw et le dépôt local inaccessible ; les tests Cisco/Juniper et la validation réelle restent à exécuter par Codex. Aucun changement distant.

Mesures : `python -m huawei.benchmark`, résultats dans PERFORMANCE.json. Corpus synthétique, validation commune désactivée. Les résultats ne constituent pas une mesure sur équipement réel. Aucune comparaison TTP : dépendance non installée dans cet environnement.

## Couverture fonctionnelle restante
| Domaine | État |
|---|---|
| Système, interfaces IPv4/IPv6, VLAN, routes statiques | Sous-ensemble typé et partiellement projeté |
| AAA, SSH, VTY, Telnet, NTP | Sous-ensemble typé ; projection partielle |
| RADIUS, HWTACACS, SNMP, Syslog | Déclarations et candidats, nombreuses variantes absentes |
| ACL IPv4 | Basique ; ACL avancées et IPv6 absentes |
| VPN, BGP, OSPF, IS-IS, politiques | Sous-ensemble ; majoritairement candidats |
| DHCP, VRRP, backup, MPLS, multicast | Sous-ensemble typé |
| QoS, NAT, BFD | Signatures candidates limitées |
| Segment Routing, SRv6, IPsec et autres | Non couverts sémantiquement |
| Défauts, héritage, précédence | Résolution complète non acquise |

La version 0.3 ne clôture pas H0–H14. Pour atteindre une couverture exhaustive vérifiable, il faut d'abord obtenir le catalogue complet des commandes de configuration par plateforme/release, puis un corpus authentifié include-default, les règles de sérialisation et de précédence, et des tests indépendants par signature. Une couverture de 100% des lignes d'un fichier ne démontre pas une couverture de 100% de la grammaire VRP. Ne pas lancer l'audit sur cette base.
