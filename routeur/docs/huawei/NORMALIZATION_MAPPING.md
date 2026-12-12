# Mapping Huawei vers RouterContractV1

| Fait Huawei | Projection | Conditions |
| --- | --- | --- |
| Métadonnées du modèle et de la release | `device` | Périmètre documentaire accepté, en-tête compatible avec la déclaration. |
| `sysname` | `system.identity.hostname` | Valeur unique et qualifiée. |
| Listes SSH reconnues | Algorithmes serveur de `system.management.ssh` | Liste validée, pas de conflit sur le réglage et pas de directive racine opaque. |
| Désactivation Telnet explicite | `system.management.telnet.enabled` | Forme `undo telnet server enable`, sans directive racine opaque. |
| Authentification NTP et serveurs IPv4 | `system.ntp` | Déclarations positives. Pour une association avec clé, cible déclarée unique et identifiant représentable. Une association contradictoire ou non résolue suspend la liste. |
| Interface, description, MTU, IPv4/IPv6 | `interfaces` | Identité native unique. Détails omis si la portée comporte des lignes opaques, marquées ou des faits non résolus. Le MTU générique est projeté en l'absence d'un MTU IPv6 distinct. |
| Instances VPN et binding | `network_instances` et `interfaces[].vrf` | Déclaré, identité unique et cible résolue pour le binding. |
| Mode et VLAN access | `switchport_mode`, `switchport_access_vlan` | `portswitch` explicite, mode cohérent et VLAN cible déclaré. |
| Routes statiques IPv4 simples | `routing.static_routes` | Préfixe réseau cohérent et next-hop IPv4. Inventaire partiel. |
| Autres valeurs et références | `facts` et `parsed.statements` | Horloge signée, MTU IPv6, VTY/ACL, AAA, SNMPv3, NTP source, politiques, NAT, BGP, MPLS et paramètres spécifiques restent natifs. |

## États et résolutions

- `declared` représente une déclaration reconnue dans le périmètre documentaire. `include-default` indique la collecte déclarée ou l'écho observé. L'origine individuelle des paramètres affichés par défaut reste inconnue sans export apparié.
- `unresolved` couvre les candidats, les marqueurs ambigus, les sources non qualifiées et les cibles manquantes ou multiples. `conflict` conserve les positions des valeurs incompatibles. `offline` est établi pour `*` dans les vues documentées `all` ou `inactive`.
- Le lien natif identifie son déclarant et sa cible. Les relations AAA et serveurs externes en syntaxe candidate demeurent non résolues. Les nœuds de route-policy liés à un paramètre BGP sont recensés dans les sources du lien sans simuler la politique. Les groupes Huawei sont isolés et leur expansion reste indéterminée.
- `effective_facts` réunit seulement des réglages directs dans un export conforme déclaré complet, avec écho `include-default`, fin reconnue et aucune ambiguïté ni ligne opaque. Cette représentation de configuration ne fournit aucune observation de service.
- Un `undo` garde sa polarité syntaxique. Les inversions documentées par commande peuvent produire un booléen. La remise au défaut des traps SNMP conserve l'option visée dans le fait natif sans fabriquer le défaut ni l'état de service.
