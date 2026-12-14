# CFG-08

Routeur multicast IPv4 avec PIM-SM et IGMP

38 lignes et 26 directives. Qualification réelle `PLATFORM_OR_RELEASE_UNQUALIFIED`. Cible hypothétique `CAPTURE_SOURCE_OR_COMPLETENESS_UNPROVEN`.

**69 sorties, aucun comparateur dans le workflow qualifié.** Le JSON inclut 0 sondes locales conditionnelles.

Vues principales interface, ospf, ospf_area, v1_pim_view.

Occurrences par cause dans les registres, conséquences comprises.

- `CAND` · 1 · Les signatures candidates gardent un état non résolu même quand leurs arguments et leur vue sont extraits.
- `GATE` · 1 · La qualification globale bloque tous les contrôles pour une ligne inconnue ou un marqueur. Elle masque aussi la raison de source secondaire et les problèmes locaux.
- `LOG` · 2 · Les destinations Syslog avec channel/facility et leur interface source ne sont pas extraites.
- `ORA` · 1 · Les prédicats locaux n’ont pas de catalog_control_id. Plusieurs examinent l’efficacité réseau ou une propriété différente de la fiche la plus proche.
- `PIM_AUX` · 1 · Le RP statique présent dans deux vues PIM reste opaque. La qualification exacte est provisoire dans le corpus.
- `POL` · 1 · Les paramètres joints sont des propositions locales. Aucun des 15 oracles ne fournit un profil au format V1.
- `SRC` · 1 · Les 15 snapshots sont partiels et reconstruits. Écho, preuve de modèle et en-tête logiciel absents.

[Parsing](../../PARSING_GAPS.csv) · [Normalisation](../../NORMALIZATION_GAPS.csv) · [Audit](../../AUDIT_GAPS.csv)
