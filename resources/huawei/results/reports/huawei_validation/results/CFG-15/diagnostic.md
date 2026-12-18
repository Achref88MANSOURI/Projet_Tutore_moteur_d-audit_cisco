# CFG-15

Bordure mixte : Syslog/NTP, eBGP et politique de trafic trop permissive

68 lignes et 50 directives. Qualification réelle `PLATFORM_OR_RELEASE_UNQUALIFIED`. Cible hypothétique `CAPTURE_SOURCE_OR_COMPLETENESS_UNPROVEN`.

**69 sorties, aucun comparateur dans le workflow qualifié.** Le JSON inclut 1 sondes locales conditionnelles.

Vues principales acl, bgp, bgp_family, interface, traffic_behavior, traffic_policy, v1_traffic_class.

Occurrences par cause dans les registres, conséquences comprises.

- `ACL` · 2 · Une règle de base nue est candidate H27 et fait rejeter toute la liaison ACL V1. Sa compatibilité avec le sous-ensemble des règles source est à arbitrer.
- `ADV` · 2 · La règle IPv4 avancée sans paramètres de source et l’action permit du comportement ne sont pas extraites.
- `ARP_AUX` · 2 · Entrée ARP statique, temporisation et proxy ARP non extraits. DP-04 mesure un plafond ARP global différent.
- `CAND` · 1 · Les signatures candidates gardent un état non résolu même quand leurs arguments et leur vue sont extraits.
- `GATE` · 1 · La qualification globale bloque tous les contrôles pour une ligne inconnue ou un marqueur. Elle masque aussi la raison de source secondaire et les problèmes locaux.
- `LOG` · 2 · Les destinations Syslog avec channel/facility et leur interface source ne sont pas extraites.
- `LOG_AUX` · 1 · Sélecteurs de canal et de source de logs non extraits. Pas de verdict de livraison dans V1.
- `ORA` · 1 · Les prédicats locaux n’ont pas de catalog_control_id. Plusieurs examinent l’efficacité réseau ou une propriété différente de la fiche la plus proche.
- `PATH` · 2 · Le chemin DP-03 exige une déclaration share-mode. Les trois politiques du corpus sont déclarées sans ce mot-clé et leurs liaisons restent non résolues.
- `POL` · 1 · Les paramètres joints sont des propositions locales. Aucun des 15 oracles ne fournit un profil au format V1.
- `RA` · 3 · Forme positive RA halt, compte DAD initial et temporisations/préfixes RA absents. Ils ne correspondent pas tous aux fiches V1.
- `SRC` · 1 · Les 15 snapshots sont partiels et reconstruits. Écho, preuve de modèle et en-tête logiciel absents.

[Parsing](../../PARSING_GAPS.csv) · [Normalisation](../../NORMALIZATION_GAPS.csv) · [Audit](../../AUDIT_GAPS.csv)
