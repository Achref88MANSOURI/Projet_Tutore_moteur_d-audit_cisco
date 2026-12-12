# Revue v0.2 — Huawei VRP8

## Portée et résultat
Revue du ZIP v0.1, de son catalogue Python, des modèles, du parseur, du normaliseur, de la projection, de la CLI et de la suite de tests. Comparaison avec la mission originale et la référence H0. Baseline exécutée: 30 réussis, 1 ignoré (vrai RouterContractV1 absent). La v0.2 reste un socle expérimental, sans audit, sans qualification sur routeur. Aucune modification du dépôt distant ni des modules Cisco/Juniper.

## Défauts reproduits et corrections
| Défaut v0.1 | Correction v0.2 | Test |
|---|---|---|
| VTY invalide (8 2) permettait un enfant protocol inbound déclaré | Contextes parents invalides rendus opaques; qualification des ancêtres | test_invalid_parent_cannot_publish_child |
| Deux ACL portant même numéro, y compris formes différentes, sans conflit | Index par contexte et numéro, état conflict | test_duplicate_acl_identifier_conflicts_across_forms |
| Indentation orpheline sans blocage de projection | Projection bloquée en présence du diagnostic | test_orphan_indent_blocks_projection |
| Forme exportée ACL avec mot-clé number non reconnue | Même identifiant ACL pour les deux formes | test_export_acl_number_and_ssh_reference |
| Paramètres SSH et VTY manquants | Listes bornées, timeout typé en secondes, références ACL | test_vty_timeout_and_algorithms, test_bad_algorithm_list |
| Formes positive/négative SSH source all-interface non rapprochées | Même propriété scalaire, conflit si contradiction | test_ssh_source_contradiction |
| OSPF absent | Processus, zone, network typés mais candidats non résolus | test_ospf_candidate_context |

## Sources ajoutées
S19: [Huawei Basic Configuration, V800R023C00SPC500](https://www.scribd.com/document/736040080/NetEngine-8000-M14-M8-and-M4-V800R023C00SPC500-Configuration-Guide-01-Basic-Configuration), sections STelnet/SFTP, configuration scripts, default configuration file. Sections ciblées consultées; pas une lecture intégrale. Formes observées dans des exemples documentaires: ACL number, VTY idle timeout, console/aux, SSH listes cryptographiques, utilisateurs SSH, SFTP, MPLS. Les listes d'algorithmes implémentées sont des sous-ensembles observés; une autre liste n'est pas nécessairement invalide sur VRP. Les plages numériques syntaxiques ne sont pas des plages constructeur exhaustives.

S20: [Huawei IP Services, V800R023C00SPC500](https://www.scribd.com/document/736277582/NetEngine-8000-M14-M8-and-M4-V800R023C00SPC500-Configuration-Guide-07-IP-Services), exemple de configuration PE avec OSPF. Les nouvelles signatures OSPF et MPLS sont candidates; pas de promotion en faits effectifs. Les sources sont des copies tierces de guides Huawei et non des captures d'équipements authentifiées.

## Matrice de couverture après révision
Les états concernent la couverture du code, pas les possibilités du produit. Les 71 signatures ne sont ni 71 fonctionnalités complètes ni 71 commandes qualifiées sur matériel. 18 sont candidates. Le dénominateur complet des signatures VRP n'est pas disponible.

| Domaine | Syntaxe / faits natifs | Sémantique à compléter | Projection |
|---|---|---|---|
| Identité | sysname borné | noms avec espaces, DNS, timezone, bannières | hostname partiel |
| AAA | utilisateur et service/level partiels | profils, domaines, RADIUS, HWTACACS, politique, secrets | aucune |
| VTY/console/aux | plages VTY, protocole, authentification, ACL, timeout; console/aux structure | plages exactes, chevauchements, défauts, restrictions, console complète | aucune |
| SSH/STelnet/SFTP | activation, source, compatibilité, minima, sous-ensemble algorithmes, utilisateur, ACL | variantes, ports, clés, authentification, précédence | aucune |
| Telnet/NETCONF | quelques formes | variantes et état effectif | aucune |
| NTP | association et clé simples, confiance | versions, VRF, IPv6, options, défauts | aucune |
| SNMP/syslog | quelques signatures | versions, USM, groupes, communautés, destinations et TLS | aucune |
| Interfaces | nom, IPv4/IPv6 simples, binding | MTU, shutdown, descriptions, secondaries, VLAN, Eth-Trunk, QoS | partielle |
| ACL | numérotées, règles source simples | avancées, IPv6, nommées, time-range, application et ordre effectif | aucune |
| Routes statiques | IPv4 simple | IPv6, VRF, distance, interfaces, options | partielle |
| VPN | instance/famille/binding | RD/RT, héritage, L2/L3 VPN, tunnels | partielle |
| BGP | candidats partiels | groupes, familles, authentification, politiques | aucune |
| OSPF | candidats process/area/network | OSPFv3, authentification, timers, liens | aucune |
| MPLS | candidats structure/TE/LDP | LDP, LSP, VPN, SR, politiques | aucune |
| IS-IS/RIP/politiques/QoS/BFD/VRRP/SR/NAT/DHCP | opaques seulement | totalité des domaines | aucune |

## Risques résiduels bloquants
- Le code ne peut pas authentifier la source ou qualifier une capture à partir de seules métadonnées fournies par le client. La qualification actuelle signifie uniquement correspondance documentaire du modèle/release déclaré.
- Le marqueur ~ n'est pas résolu; * non plus. Aucun fait effectif n'est produit. L'héritage, les templates, les négations non reconnues et les propriétés implicites restent hors résolution.
- Les formats multilignes, valeurs textuelles libres, commandes inconnues et variantes peuvent cacher des secrets ou fausser la hiérarchie. Les sorties sont partielles; ne pas les considérer comme preuves d'audit. Pas de garantie de confidentialité universelle.
- Les collections et projections sont partielles; un fait déclaré peut coexister avec des directives inconnues affectant sa sémantique. La projection n'est jamais une vue effective; ne pas la consommer directement dans l'audit.
- La validation du véritable RouterContractV1 reste obligatoire, ainsi que les non-régressions Cisco/Juniper. Pas de comparaison TTP réalisée. Pas de capture réelle complète include-default.

## Critères de clôture
Acquérir les Command References complètes par combinaison modèle/release, inventorier les formes exportables (pas les commandes show/maintenance), collecter des paires de captures ordinary/include-default du même état avec display version, annoter indépendamment les résultats attendus, compléter les signatures/contextes/types/défauts et la résolution, puis mesurer les couvertures syntaxique/sémantique/projection séparément. Chaque signature qualifiée doit avoir au moins un exemple positif et un négatif, chaque contexte critique des mutations et des tests de secrets. Ne pas revendiquer une couverture totale sans inventaire de référence et validation indépendante.
