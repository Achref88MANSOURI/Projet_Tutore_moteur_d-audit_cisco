# CFG-12

IPv6 : transit sans RA, LAN avec RA, DAD désactivé volontairement sur un troisième lien

39 lignes et 31 directives. Qualification réelle `PLATFORM_OR_RELEASE_UNQUALIFIED`. Cible hypothétique `CAPTURE_SOURCE_OR_COMPLETENESS_UNPROVEN`.

**69 sorties, aucun comparateur dans le workflow qualifié.** Le JSON inclut 0 sondes locales conditionnelles.

Vues principales interface.

Occurrences par cause dans les registres, conséquences comprises.

- `GATE` · 1 · La qualification globale bloque tous les contrôles pour une ligne inconnue ou un marqueur. Elle masque aussi la raison de source secondaire et les problèmes locaux.
- `ORA` · 1 · Les prédicats locaux n’ont pas de catalog_control_id. Plusieurs examinent l’efficacité réseau ou une propriété différente de la fiche la plus proche.
- `POL` · 1 · Les paramètres joints sont des propositions locales. Aucun des 15 oracles ne fournit un profil au format V1.
- `RA` · 10 · Forme positive RA halt, compte DAD initial et temporisations/préfixes RA absents. Ils ne correspondent pas tous aux fiches V1.
- `REX` · 2 · TTP remplace les motifs avec groupes internes générés par v1_syntax par une capture générique. Des énumérations hors domaine sont acceptées.
- `SRC` · 1 · Les 15 snapshots sont partiels et reconstruits. Écho, preuve de modèle et en-tête logiciel absents.

[Parsing](../../PARSING_GAPS.csv) · [Normalisation](../../NORMALIZATION_GAPS.csv) · [Audit](../../AUDIT_GAPS.csv)
