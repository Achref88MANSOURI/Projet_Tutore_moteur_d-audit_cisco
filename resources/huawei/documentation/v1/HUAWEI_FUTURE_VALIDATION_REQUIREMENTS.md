# Exigences pour les futures captures Huawei V1.0

Fournir des captures complètes de M14, M8 et M4 sur V800R023C00SPC500 avec l’écho de la commande, l’en-tête logiciel, les séparateurs de vue et le terminateur. Documenter le profil de démarrage, les rôles réseau, les identités attendues et les dérogations approuvées. Expurger les secrets sans déplacer les lignes, suffixes, marqueurs ou séparateurs.

| Domaine | Cas à couvrir |
| --- | --- |
| Management | Positifs et retraits Telnet/FTP IPv4 et IPv6, console et VTY avec chevauchement de plages, délais avec et sans secondes et délai nul, comptes AAA et noms SSH distincts. |
| SNMP, NTP et logs | USM groupé et éclaté, modes faibles et forts, groupe ambigu, blocage avec fenêtre différente, clé ou confiance NTP manquante, options de Syslog et politique SSL absente ou dupliquée. |
| SSH et NETCONF | Listes et jetons hors vocabulaire, écoute sur une interface ou toutes, retrait de ALL, ACL entrante, chemins 22 et 830 simultanés, famille omise et SSH redéfini. |
| Contrôle | MBGP multicast par pair et direction, variantes de plafond, DCN avec suffixes de clé masqués, PIM/IGMP/MLD et MSDP par vue, OSPF et BGP unicast, politique CPU et flux numéroté. |
| Transfert | Interface arrêtée ou active, chemin de filtrage avec noms différents, ACL IPv4 simple ou avancée et ACL IPv6, VRF et RD, STP, VSI statique, ARP global et local, cohérence MSS. |
| IPv6 | ND par type, RA et SLAAC, DAD après conflit, SEND strict et longueurs dans les deux ordres, adresses statiques près des bornes, extensions IPv6 avec priorité locale et conflit entre all et code. |
| Collecte et politiques | Capture tronquée, écho et en-tête incompatibles, marqueurs, groupes non résolus, cible introuvable, politique manquante, invalide ou dupliquée et dérogation approuvée. |

Pour chaque fiche, préparer les preuves et verdicts attendus par objet. Inclure des objets multiples pour vérifier l’échec indépendant, la couverture nécessaire au PASS, l’exclusion intégrale et la recherche d’un collecteur approuvé pour MP-19. Vérifier les numéros de ligne, les raisons d’indétermination et l’absence de secrets dans les exports JSON et HTML. Les mesures opérationnelles et le backlog restent hors du périmètre V1.
