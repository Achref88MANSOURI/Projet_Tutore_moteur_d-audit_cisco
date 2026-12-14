# Sources et qualification H27

Date de recherche : 12 décembre 2026. Cible documentaire : NetEngine 8000 M14/M8/M4, V800R023C00SPC500, guides Huawei du 30 septembre 2023, consultés via des copies publiques. Les exemples sont réécrits avec des valeurs de laboratoire originales ; aucun fichier de routeur réel n'est revendiqué.

| ID | Source | Éléments utilisés / limites |
|---|---|---|
| B | [Basic Configuration R023](https://www.scribd.com/document/736040080/) | Console p. 5 et sections utilisateurs, VTY p. 45–51, Telnet p. 61–75, SSH p. 79–86, FTP p. 107–108, fichier usine p. 167–168, include-default p. 175. Texte consulté, certaines adresses masquées par le site. |
| S | [System Management R023](https://www.scribd.com/document/736040114/) et [copie alternative](https://www.scribd.com/document/941975095/) | NTP, SNMP et journalisation. Extraits indexés accessibles, ouverture intégrale incomplète. NTP server par défaut actif, syntaxe undo ntp-service server disable confirmée par exemple. |
| I | [Interface and Data Link R023](https://www.scribd.com/document/736277566/) | Interfaces, agrégation, SNMP p. 184–185. |
| P | [IP Services R023](https://www.scribd.com/document/736277582/) | Exemples de configurations IPv4/IPv6, BGP, OSPF et MPLS/LDP p. 192–197, VPN, VRRP et VLAN. Certaines variantes de contexte et d'ordre restent à confirmer. |
| V | [NetEngine 8000 M14/M8 R012, Hub and Spoke](https://www.collegesidekick.com/study-docs/27844656) et guide P | Structure RD/RT dans la famille IPv4, bindings. La source R012 est complémentaire, non une preuve exacte R023. |
| M | [IP Multicast R023](https://www.scribd.com/document/736306820/) et guide P | Multicast, activation globale. |
| N | [Security Hardening R022C10](https://www.scribd.com/document/728101799/) | Syntaxes SNMPv3 de sécurité, qualification R023 à compléter. |
| O | [Huawei Info-Finder](https://info.support.huawei.com/info-finder/vue/en/enterprise/openSearch?keyword=CR8PM1DBASA0) | Index officiel de la documentation cible ; ne constitue pas un export de configuration. |

## Valeurs par défaut intégrées dans les six fichiers

| Paramètre | Valeur documentée | Source |
|---|---|---|
| Console : inactivité | 5 min | B, section console |
| VTY : inactivité | 10 min | B, section VTY |
| VTY : privilège | 0 | B, section VTY |
| Terminal : lignes | 24 | B, console et VTY |
| Terminal : historique | 10 | B, console et VTY |
| FTP : nombre maximal de sessions | 15 | B, FTP |
| FTP : inactivité | 10 min | B, FTP |
| Telnet : port | 23 | B, Telnet |
| Telnet : DSCP | 48 | B, Telnet |
| Seuil d'alarme VTY disponibles | 4 | B, VTY |
| Fonction serveur NTP | activée par défaut | S, NTP |

Ces valeurs sont matérialisées en CLI dans les fixtures, mais leur présence exacte, leur ordre et leur marqueur dans un véritable export include-default ne sont pas vérifiés. Le fichier usine décrit dans B est distinct des défauts internes de VRP. En particulier, l'état Telnet dépend du fichier de démarrage ; aucun état universel ne doit être inféré. Aucun marqueur ~ ou * n'est inventé. Les prompts interactifs documentés ne prouvent pas la signification de ces marqueurs dans le corps d'un export. Les valeurs non établies sont omises ; la liste n'est pas exhaustive.

## Revue 2.0
Guide B : tables 1-15 et 1-20 (privilèges console et VTY), sections FTP (répertoire cfcard et service), fichier usine (maximum VTY 15, liste SSH). Guide P : exemples VRRP/Vlanif, MPLS et familles BGP VPN avec import-route direct. Guide I : section SNMP USM. Guide S : exemple HMAC-SHA256 NTP. Les variantes FTP combinées et BGP network ajoutées restent à confirmer dans les exports cibles.
