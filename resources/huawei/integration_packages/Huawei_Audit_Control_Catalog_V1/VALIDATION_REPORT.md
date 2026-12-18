# Rapport de validation documentaire

| Plan | CORE-A | CORE-B | Total | Domaines et effectifs |
|---|---:|---:|---:|---|
| Gestion | 11 | 22 | 33 | AAA (1), Console (1), Cryptographie (1), FTP (2), NETCONF (1), NTP (5), SNMP (7), SSH (7), Sessions (1), Syslog (2), Telnet (2), VTY (3) |
| Contrôle | 1 | 16 | 17 | BGP (1), IGMP (1), MBGP (3), MLD (1), MSDP (3), OSPF (1), OSPF DCN (1), PIM (3), Protection CPU (3) |
| Transfert | 1 | 18 | 19 | ARP (1), Extensions IPv6 (3), Filtrage (1), IPv4 (1), IPv6 (1), IPv6 RA (1), Interfaces (1), ND (3), SEND (2), STP (1), TCP (1), VPLS (1), VPN (2) |
| **Total** | **13** | **56** | **69** | **34 domaines** |

## Contrôles de cohérence

- 69 identifiants et titres uniques. Les 69 fiches contiennent les quatre conditions de verdict, les sources, une unité, les données, les règles de résolution, les précautions et les limites.
- Égalité intégrale des CSV et JSON du catalogue et des commandes après décodage des champs complexes. Les trois plans et les deux classes correspondent exactement aux partitions du catalogue.
- 56 contrôles CORE-B reliés aux définitions de paramètres, avec type, source et caractère obligatoire. 13 CORE-A sans politique.
- 126 couples syntaxe et vue uniques, dont 94 couples principaux et 32 couples de contexte uniquement. Les liens de chaque commande vers les fiches sont vérifiés dans les deux sens.
- Les références techniques du catalogue se limitent aux sources de version V800R023C00SPC500. Les sources normatives et les sections historiques ont des rôles distincts. Le rapprochement des identifiants ne constitue pas une certification constructeur.
- 167 décisions de rapprochement, dont 72 lignes de preuve. 60 sujets différés uniques par identifiant. Les anciennes pièces de preuve ne sont pas comptées comme des contrôles supplémentaires.
- Le manifeste SHA256SUMS.txt couvre tous les autres fichiers. La publication relit chaque entrée et contrôle son empreinte ainsi que le CRC du ZIP.

## Portée de la validation

Ces vérifications sont structurelles et documentaires. Les décisions de sécurité sont des spécifications destinées au développement. Aucun jeu de configurations, exécution de règle, essai logiciel de parsing ou contrôle sur équipement n’a été effectué.
