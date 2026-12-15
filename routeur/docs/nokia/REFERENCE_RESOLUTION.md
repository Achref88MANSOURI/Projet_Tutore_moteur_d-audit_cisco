# Résolution des références

Les index séparent les clés par type, collection et portée. Ils cherchent une cible unique. Une cible non observée reste inconnue. Deux cibles identiques déclenchent une ambiguïté et un type invalide reste un défaut de qualification. Aucun fichier du corpus ne permet de déclarer une cible globalement absente d’un inventaire complet.

| Relation | Qualification |
| --- | --- |
| Voisin BGP → groupe | Clé native du groupe dans l’instance du voisin. |
| Source BGP/MSDP/LDP → interface | Recherche dans l’instance. Canonicalisation IPv4/IPv6 par `ipaddress`. Les sources par nom à plusieurs adresses candidates restent ambiguës. Un port explicitement associé constitue une preuve d’interface non-loopback si aucun marqueur loopback concurrent n’est observé. |
| NTP → clé ou keychain | Clé NTP entière dans le périmètre local. Pour un keychain, le rapport cite sa définition et laisse sa sélection effective à qualifier. |
| LDP/MSDP → authentification | Résolution de la clé masquée ou du nom de keychain. La présence d’une clé ni son algorithme annoncé ne démontre une validation FIPS. |
| Journal → Syslog | Un nom unique, une adresse IP valide et une politique activée avec les flux attendus. |
| AAA → serveurs | Méthode primaire RADIUS/TACACS et cardinalité des IP définies. Les restrictions par politique plus spécifique, les rôles et la disponibilité restent hors qualification. |
| Profil CA → transmission-profile | Nom unique avec répondeur configuré. La preuve comprend la définition du profil. |
| VPLS → client/SDP | Références explicites par nom de client ou composante SDP du couple `sdp-id:vc-id`. Le rapport conserve les deux chemins. |
| Interface → port/LAG | Identité locale observée. La résolution exclut le suffixe d’encapsulation de la clé de recherche. |
| Filtre → journal et attachement | Référence vers une définition de log, avec attachement observé sur une interface routée IPv4/IPv6. Les SAP et les actions par défaut demandent une analyse distincte. |

Un lien configuré apporte une preuve de référence. Le fonctionnement du protocole ou du service demande des éléments opérationnels. [YANG Nokia 25.7](https://github.com/nokia-steward/7x50_YangModels/tree/master/latest_sros_25.7) · [Guide VPLS Nokia 25.7](https://documentation.nokia.com/sr/25-7/7x50-shared/layer-2-services-evpn/virtual-private-lan-service.html)
