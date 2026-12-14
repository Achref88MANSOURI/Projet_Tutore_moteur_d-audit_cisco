# CFG-11

Bordure IPv4 avec politique anti-usurpation ciblée et voisin statique

38 lignes et 26 directives. Qualification réelle `PLATFORM_OR_RELEASE_UNQUALIFIED`. Cible hypothétique `CAPTURE_SOURCE_OR_COMPLETENESS_UNPROVEN`.

**69 sorties, aucun comparateur dans le workflow qualifié.** Le JSON inclut 0 sondes locales conditionnelles.

Vues principales acl, interface, traffic_behavior, traffic_policy, v1_traffic_class.

Occurrences par cause dans les registres, conséquences comprises.

- `ADV` · 2 · La règle IPv4 avancée sans paramètres de source et l’action permit du comportement ne sont pas extraites.
- `ARP_AUX` · 5 · Entrée ARP statique, temporisation et proxy ARP non extraits. DP-04 mesure un plafond ARP global différent.
- `GATE` · 1 · La qualification globale bloque tous les contrôles pour une ligne inconnue ou un marqueur. Elle masque aussi la raison de source secondaire et les problèmes locaux.
- `ORA` · 1 · Les prédicats locaux n’ont pas de catalog_control_id. Plusieurs examinent l’efficacité réseau ou une propriété différente de la fiche la plus proche.
- `PATH` · 2 · Le chemin DP-03 exige une déclaration share-mode. Les trois politiques du corpus sont déclarées sans ce mot-clé et leurs liaisons restent non résolues.
- `POL` · 1 · Les paramètres joints sont des propositions locales. Aucun des 15 oracles ne fournit un profil au format V1.
- `SRC` · 1 · Les 15 snapshots sont partiels et reconstruits. Écho, preuve de modèle et en-tête logiciel absents.

[Parsing](../../PARSING_GAPS.csv) · [Normalisation](../../NORMALIZATION_GAPS.csv) · [Audit](../../AUDIT_GAPS.csv)
