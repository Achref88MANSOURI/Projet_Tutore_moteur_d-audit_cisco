# Couverture Huawei VRP 8

Les chiffres ci-dessous décrivent la livraison H26. Le [rapport H27](h27/VALIDATION_REPORT.md) et sa [matrice](h27/COVERAGE_MATRIX.json) donnent l'inventaire actuel de 203 signatures et la validation du corpus indépendant.

Le dépôt implémente 173 signatures et 195 variantes physiques dans 11 templates. Les 108 signatures hors statut candidat comprennent 95 formes reprises et 13 ajouts documentaires. Les 65 candidates restent non résolues. Le dénominateur du langage VRP 8 est inconnu. Le [catalogue](COMMAND_CATALOG.json) associe chaque signature à sa source, son contexte, son template et son statut. Le [manifeste des variantes](TTP_MIGRATION_MANIFEST.json) décrit les formes vérifiées par le test statique.

| Template | Signatures / candidates | Sources et modèles | Normalisation et projection | Validation et limite |
| --- | --- | --- | --- | --- |
| system | 5 / 0 | R023 M14/M8/M4, S1/S21/S30 | Identité commune, fuseau signé et groupes natifs | Tests de fuseau, groupes et limites. DNS et précédence complète à documenter. |
| aaa | 23 / 15 | R023 S1/S21, exemples et hypothèses | Utilisateur, schémas, domaines et références natifs | Types et liens synthétiques. Les liaisons externes ne prouvent pas la sélection d'un serveur. |
| management | 30 / 2 | R023 S1/S19, CloudEngine pour la candidate hors cible | VTY, SSH, SFTP, NETCONF natifs. Algorithmes SSH et Telnet partiels en commun. | Variantes, ACL, durée et conflits testés. Ports et état effectif des serveurs non établis. |
| supervision | 23 / 6 | R023 S18/S32, autres familles S6/S11 candidates | NTP partiellement commun, SNMPv3 et liens d'interface natifs | Clés masquées et associations testées. Syslog, SNMP versions ou vues avancées et LLDP restent partiels. |
| interfaces | 21 / 3 | R023 S11/S12/S21/S22/S25/S31 | IPv4/IPv6, état configuré, description, MTU, VLAN, agrégation. Projection partielle. | Conversions et contexte MTU testés. Secondaires, héritage MTU et variantes physiques non couverts. |
| acl | 3 / 0 | S1/S18 et formes de l'ACL basique | Règles IPv4 source natives, liens VTY/SSH/SNMP | Ordre et conflits testés. ACL IPv6/avancées et attachements d'interface demandent des formes cibles vérifiées. |
| routing | 23 / 20 | S1, R023 S20/S23 dont NE9000, NE40E S7 | Routes statiques simples communes. BGP, OSPF, IS-IS et politiques natifs. | Contextes et liens syntaxiques testés. OSPFv3, filtres de préfixes, communities et AS-path incomplets. |
| vpn | 5 / 2 | R023 S1/S12, NE40E R024 S24 | Instances et bindings partiellement communs, RD/RT natifs | Unicité et références testées. GRE, IPsec et expansion de VPN restent à qualifier. |
| mpls | 9 / 4 | R023 S19/S21 | MPLS, RSVP-TE et LDP natifs | Hiérarchie testée. État des LSP, SR et SRv6 non établis. |
| ip_services | 18 / 0 | R023 S25/S26 | VRRP, DHCP, multicast et profils de secours natifs | Bornes, références et conflits testés. États de protocoles et fonctions DHCP avancées non établis. |
| advanced | 13 / 13 | S27–S29, exemples Huawei NE hors qualification exacte | QoS, NAT et BFD candidats natifs | TTP testé sur formes bornées. Configuration effective et compatibilité matérielle indéterminées. |

Les tests indépendants par famille figurent dans `tests/test_huawei_integration.py`. Les tests historiques complètent l'échantillon synthétique. La validation syntaxique statique couvre l'inventaire des motifs et la validation dynamique couvre les cas exercés. La qualification matérielle requiert des captures cohérentes et la documentation de la combinaison modèle, release, carte et fonctionnalité.
