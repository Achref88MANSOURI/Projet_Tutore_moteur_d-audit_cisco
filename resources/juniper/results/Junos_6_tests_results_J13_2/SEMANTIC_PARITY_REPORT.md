# J13.2 — parité et contrat sémantique

Chaîne conservée : lexer/AST ou adaptateur XML → faits syntaxiques natifs →
projection canonique bornée → expansion des composés → héritage et priorités →
faits normalisés et paramètres BGP effectifs → audit → export protégé.

Les règles CIS ne consomment pas de CLI brute. Le parseur AST n'est pas remplacé.

Deux triplets indépendants couvrent les trois formats :

| Triplet | Périmètre | Comparaisons |
|---|---|---|
| Syslog/SNMP | Deux hôtes info/warning; messages; fichiers firewall, authorization, interactive-commands; communauté et liste restrict/allowed; namespace XML | Égalité des chemins canoniques et états actifs; mêmes 178 verdicts/applicabilités; pointeurs publics valides. 6.12.1 PASS, 6.12.2 FAIL, 6.12.3–6 PASS, 5.3/5.4 PASS. |
| BGP/filtres/portées | Groupe appliqué, service inactif, filtre lo0 défini/attaché, voisins globaux/VRF/logical system | Faits et états équivalents; mêmes paramètres BGP effectifs hors provenance propre au format; mêmes 178 couples verdict/applicabilité; pas de clé empruntée entre portées. |

Les différences autorisées sont les lignes physiques, source_format, document_id,
native_path, rôles syntaxiques et références dépendant de l'ordre des faits.
Les neuf projections du premier XML gardent leur chemin natif, leur chemin
canonique et leurs lignes; les déclarations gardent les enveloppes originales.
Le deuxième XML conserve aussi la source de l'application et de la définition du
groupe (une même ligne physique peut porter les deux).

Les formes inconnues dans les collections couvertes produisent
UNSUPPORTED_XML_SHAPE et NEEDS_REVIEW. Une forme partiellement reconnue ne fournit
pas un inventaire vide certain. Les conflits directs de sévérité sont conservés;
la priorité locale sur les feuilles héritées est spécifique à la portée Syslog.

Les six LAB gardent les 95 unités J13.1, dont trois labels descriptifs non
comparables. Méthode initiale inchangée : parsing **81/92**, normalisation **86/92**.
Les six propriétés BGP auparavant absentes à ce stade sont désormais produites;
comparaison étendue, mêmes unités et identités : **92/92** en normalisation.
Cette extension est publiée séparément dans normalization_extended.csv; le
comparateur ne résout pas lui-même un héritage manquant.

Limites : ces triplets ne démontrent pas la parité de toute la grammaire Junos,
des 148 évaluateurs sur toute forme XML, ni du mode yang-compliant. Le schéma
historique MX/vMX 18.3R1.9 et un commit check réel ne sont pas disponibles.
Les structures supplémentaires ont été recherchées par usages et schémas publics,
avec réserve de version dans xml_scope_review.md. Les domaines non projetables
restent dans l'enveloppe native; le modèle commun n'est pas déclaré universel.
