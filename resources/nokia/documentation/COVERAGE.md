# Matrice de couverture

`Natif` : la totalité des membres présents est parcourue et conservée sauf masquage ciblé. `Sémantique` : mapping sélectif, pas validation complète de toutes les commandes/contraintes. Les étiquettes de domaine sont heuristiques et peuvent se chevaucher.

| Famille | Natif | Vue sémantique actuelle |
|---|---|---|
| Système, identité, châssis, cartes, redondance | Oui | Identité ; inventaire générique pour matériel |
| SSH/Telnet/FTP | Oui | États, port SSH, version historique, empty passwords |
| AAA/RADIUS/TACACS+/LDAP/utilisateurs/profils | Oui | Objets et certains paramètres/identifiants ; références avancées non résolues |
| SNMP | Oui | Communautés et vues ; masquage du secret ; pas d'analyse USM complète |
| NTP/SNTP | Oui | État NTP, serveurs et scope ; pas de résolution complète des clés |
| Syslog / logs | Oui | Serveurs, politiques log, référence Syslog candidate |
| TLS/PKI/NETCONF/gRPC/gNMI / accès admin | Oui | Faits natifs ; pas de mapping de tous les paramètres |
| CPM / management access filters | Oui | Faits natifs et index de domaine ; pas d'évaluation ACL |
| Routeurs, interfaces, ports, IPv4/IPv6 | Oui | Identité, état, IPv4 primaire, port ; autres adresses dans natif |
| BGP | Oui | Processus, groupes, voisins, AS, références locales ; pas de calcul de précédence effective |
| OSPF/OSPFv3/IS-IS | Oui | Instances, état, identités des aires/interfaces sélectionnées |
| RIP/RIPng/LDP/RSVP/BFD/MPLS/SR | Oui | Sections et faits natifs ; pas de simulation de routage |
| Routes statiques | Oui | Objets et clés ; next-hop inventoriés, pas de forwarding calculé |
| Filtres IP/IPv6/MAC, ACL | Oui | Inventaire des filtres, entrées ; actions et conditions dans natif |
| QoS | Oui | Objets de politiques, identités ; pas d'interprétation complète des règles |
| Services VPRN/VPLS/IES/Epipe/SAP/SDP | Oui | Services, interfaces/SAP sélectionnés et identités ; EVPN natif |
| IPsec/MACsec/VPN/NAT | Oui | IKE et IPsec transforms ciblés, autres faits natifs ; pas de résolution de tunnel |
| Groupes de configuration | Oui | Identification et diagnostic ; héritage non développé |
| Modules inconnus / extensions | Oui | Index générique ; `other` si aucun domaine n'est reconnu |
| BOF/LI/debug/état opérationnel | Non | Régions séparées, hors entrée acceptée |

La couverture structurelle concerne le JSON accepté, pas tous les réglages existant dans un routeur. Un réglage omis de l'export ne peut pas être reconstitué. Les identités enregistrées sont des chemins sélectionnés du modèle 25.7 ; les autres collections sont préservées avec indices, sans fausse identité.
