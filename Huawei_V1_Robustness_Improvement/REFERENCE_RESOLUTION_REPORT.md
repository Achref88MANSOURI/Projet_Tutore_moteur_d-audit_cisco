# Résolution et identités

Les nouvelles règles V1 préservent les numéros de lignes des déclarations et des références. Le résolveur travaille sur les faits et la provenance du parseur.

| Relation | Preuve requise et vérification |
| --- | --- |
| ACL | Égalité d’identité dans la famille et la vue, définition non vide, enfants qualifiés et numéros de règle non ambigus. Tests par renumérotation, règle dupliquée, règle candidate, définition vide et enfant opaque. |
| VLAN | Un lot définit des intervalles. Une vue détaillée d’un VLAN déjà présent peut affiner cette définition. Plusieurs lots qui revendiquent le même VLAN laissent une preuve ambiguë, même si un bloc détaillé existe. |
| Trafic | Politique unique par nom, mode déclaré, couple unique, classificateur unique, comportement résolu et ACL avancée qualifiée. Les variantes simple et partagée qui portent le même nom constituent une ambiguïté. |
| Syslog | Les collecteurs IPv4 publics sont distingués par IP, port et canal déclarés. Une association TLS nécessite une politique SSL locale. La présence d’une cible VPN ne satisfait pas un besoin du réseau public. |
| BGP | Les règles de filtre et de plafond sont attachées à la famille unicast ou multicast réellement déclarée. Une valeur issue de l’autre vue reste hors preuve. |

Sur le corpus partiel, les 20 références natives restent non qualifiées en bout de chaîne. La sonde locale passe de 3 références natives non résolues à 0. Les trois liaisons VLAN correspondent alors à une déclaration. Cela ne qualifie pas la provenance du snapshot.

Les cinq filtrages OSPF/BGP avec règles ACL nues et les trois chemins trafic dépourvus de mode partagé restent indéterminés selon le sous-ensemble V1. Ce statut conserve la distinction entre une référence syntaxique, une définition qualifiée et l’efficacité opérationnelle.
