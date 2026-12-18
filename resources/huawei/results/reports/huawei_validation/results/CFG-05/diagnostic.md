# CFG-05

Accès segmentés et NETCONF

95 lignes et 72 directives. Qualification réelle `PLATFORM_OR_RELEASE_UNQUALIFIED`. Cible hypothétique `CAPTURE_SOURCE_OR_COMPLETENESS_UNPROVEN`.

**69 sorties, aucun comparateur dans le workflow qualifié.** Le JSON inclut 6 sondes locales conditionnelles.

Vues principales aaa, acl, console, interface, vty.

Occurrences par cause dans les registres, conséquences comprises.

- `ACL` · 2 · Une règle de base nue est candidate H27 et fait rejeter toute la liaison ACL V1. Sa compatibilité avec le sous-ensemble des règles source est à arbitrer.
- `GATE` · 1 · La qualification globale bloque tous les contrôles pour une ligne inconnue ou un marqueur. Elle masque aussi la raison de source secondaire et les problèmes locaux.
- `LOG` · 3 · Les destinations Syslog avec channel/facility et leur interface source ne sont pas extraites.
- `LOG_AUX` · 3 · Sélecteurs de canal et de source de logs non extraits. Pas de verdict de livraison dans V1.
- `MIB_AUX` · 1 · Les vues MIB nommées ne sont pas extraites. MP-14 évalue privacy et ne démontre pas l’autorisation MIB.
- `NTP_AUX` · 3 · Les formes access limited, discard et kod ne sont pas extraites. La fiche MP-31 vise access peer.
- `ORA` · 1 · Les prédicats locaux n’ont pas de catalog_control_id. Plusieurs examinent l’efficacité réseau ou une propriété différente de la fiche la plus proche.
- `POL` · 1 · Les paramètres joints sont des propositions locales. Aucun des 15 oracles ne fournit un profil au format V1.
- `SRC` · 1 · Les 15 snapshots sont partiels et reconstruits. Écho, preuve de modèle et en-tête logiciel absents.
- `SSH` · 2 · Les valeurs de service SSH all et snetconf ne sont pas reconnues.

[Parsing](../../PARSING_GAPS.csv) · [Normalisation](../../NORMALIZATION_GAPS.csv) · [Audit](../../AUDIT_GAPS.csv)
