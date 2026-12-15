# Sources documentaires et statut des vérifications

Les copies des guides Huawei ci-dessous sont accessibles via un hébergeur tiers ; elles n'ont pas été authentifiées par téléchargement constructeur. La syntaxe a été rapprochée des exemples R023 accessibles et des éléments documentaires du projet, pas vérifiée sur CLI matériel. Les formes additionnelles et leurs éventuels prérequis doivent être confirmés sur les cartes ciblées.

| Source | Usage | Limite |
|---|---|---|
| [Basic Configuration R023](https://www.scribd.com/document/736040080/) | pp. 167–168, configuration d'usine mode routeur : LLDP, Telnet, VPN OAM, SSH, paramètres cryptographiques; p. 175 : sémantique include-default; indentations de fichier | Configuration usine ≠ export include-default intégral. Les mots de passe sont redacts. |
| [System Management R023](https://www.scribd.com/document/736040114/) et [copie Management R023](https://www.scribd.com/document/941975095/) | Extraits indexés NTP, clés fiables, SNMP, Syslog; catalogue V1/V1.1 du projet | Ouverture intégrale de ces copies inaccessible lors de cette session, variantes sensibles à revalider. |
| [IP Services R023](https://www.scribd.com/document/736277582/) | ACL, export OSPF/BGP, CPU defend p. 226–227, en-têtes IPv6 p. 633–634 | Ne démontre pas le fonctionnement des scénarios ni les cartes. |
| [Interface and Data Link R023](https://www.scribd.com/document/736277566/) | Contexte d'interfaces et exemples | Compatibilité de ports et cartes non attestée. |
| [LAN Access R023](https://www.scribd.com/document/736277708/) | Famille d'accès LAN/VLAN | Disponibilité matérielle à valider. |
| [IP Multicast R023](https://www.scribd.com/document/736306820/) | Extraits indexés `pim neighbor-policy`, `pim join-policy`, exemples de multicast | Certaines formes exactes reprises du catalogue documentaire antérieur. |
| [Security Hardening R022C10](https://www.scribd.com/document/728101799/) | Source complémentaire NTP/SNMP et crypto | Pas une preuve de compatibilité exacte R023. |
| [NAT and IPv6 Transition R022C10](https://www.scribd.com/document/728101803/) | MPLS LDP / VPNv4, exemple complémentaire | Les formes MPLS et VPNv4 doivent être confirmées sur l'image R023 exacte. |
| Sources de projet | `Huawei_Test_Corpus.zip` (exemple VRP R012), trois corpus précédents, matrice V1.1 fournie | Anciennes configurations partielles et exemple R012 ne sont pas des captures R023 exhaustives. |

La construction originale combine les mécanismes ci-dessus avec des adresses, noms, rôles et plans de routage fictifs. Elle ne reproduit pas une configuration de production tierce. Les valeurs explicites choisies (temporisations, VLAN, tailles, AS, clés, etc.) sont des paramètres de scénario et non des exigences universelles.
