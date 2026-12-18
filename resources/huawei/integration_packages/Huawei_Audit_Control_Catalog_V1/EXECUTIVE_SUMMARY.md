# Huawei NetEngine 8000 — Security Audit Control Catalog V1.0

**69 contrôles retenus pour le développement**, sur NetEngine 8000 M14, M8 et M4 sous VRP 8 V800R023C00SPC500. Le périmètre couvre l’examen hors ligne des directives explicites de display current-configuration include-default.

| Plan | CORE-A | CORE-B | Total | Domaines et effectifs |
|---|---:|---:|---:|---|
| Gestion | 11 | 22 | 33 | AAA (1), Console (1), Cryptographie (1), FTP (2), NETCONF (1), NTP (5), SNMP (7), SSH (7), Sessions (1), Syslog (2), Telnet (2), VTY (3) |
| Contrôle | 1 | 16 | 17 | BGP (1), IGMP (1), MBGP (3), MLD (1), MSDP (3), OSPF (1), OSPF DCN (1), PIM (3), Protection CPU (3) |
| Transfert | 1 | 18 | 19 | ARP (1), Extensions IPv6 (3), Filtrage (1), IPv4 (1), IPv6 (1), IPv6 RA (1), Interfaces (1), ND (3), SEND (2), STP (1), TCP (1), VPLS (1), VPN (2) |
| **Total** | **13** | **56** | **69** | **34 domaines** |

## Ce qui change

La revue conserve 53 des 61 contrôles précédents, reporte 8 sujets et ajoute 16 objectifs. La sélection est indépendante des capacités actuelles de collecte logicielle. Les décisions de filtrage IPv6 héritées, les chemins NETCONF, l’export de routes OSPF et BGP, les liaisons CPU et la chaîne de filtrage entrante figurent parmi les apports.

Le catalogue contient 13 contrôles autonomes et 56 contrôles qui requièrent une politique. Pour ces derniers, l’équipe réseau doit fournir les objets concernés et les valeurs approuvées. Une politique absente ou ambiguë donne NOT_VERIFIABLE.

## Portée des chiffres

L’inventaire réunit 89 familles éditoriales, 117 gabarits syntaxiques distincts et 126 couples syntaxe et vue. Parmi ces couples, 94 concernent des directives évaluées et 32 servent uniquement à établir le contexte ou les dépendances. Les alternatives entre accolades restent groupées. Le nombre de couples n’est donc pas le nombre de commandes élémentaires du produit.

Les 60 lignes différées comprennent 8 périmètres partiellement couverts dont seule la partie résiduelle est reportée. Les 72 preuves complémentaires sont reliées aux décisions, sans être comptées comme 72 contrôles.

## Interprétation pour l’équipe

Les contrôles d’association établissent une relation déclarée et résolue. Un contrôle d’ACL réussi ne garantit pas le blocage de chaque flux. L’authentification du routage ordinaire, GTSM, LDP, URPF et le comportement CP-CAR effectif exigent encore des preuves. Les propriétés de DCN et du multicast restent restreintes à ces vues.

Les fiches sont qualifiées sur le plan documentaire et logique. La couverture du parseur, les résultats du moteur et le comportement d’un équipement réel restent à vérifier lors des étapes ultérieures.
