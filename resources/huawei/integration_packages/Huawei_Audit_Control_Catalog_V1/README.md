# Huawei NetEngine 8000 — Security Audit Control Catalog V1.0

SUP’COM · projet tutoré · 14 décembre 2026 · V800R023C00SPC500

## Parcours de lecture

1. EXECUTIVE_SUMMARY.md présente les résultats et le périmètre. STATISTICS.json donne les effectifs issus des fichiers.
2. CONTROL_CATALOG.json contient une liste de fiches. Les CSV reprennent les mêmes colonnes. Les partitions par plan et classe contiennent les mêmes enregistrements.
3. REQUIRED_DATA_MATRIX.csv décrit les blocs, les clés d’objet, les déclarations, les liens, les valeurs résolues et les conditions d’incertitude. Les noms logiques ne supposent aucun contrat logiciel existant.
4. COMMAND_INVENTORY.json indexe les formes de commande par vue. Le lien command_id est stable pour une syntaxe et une vue données. POLICY_PARAMETERS.json contient les paramètres par control_id.
5. DOCUMENTARY_EVIDENCE.json distingue la source de sécurité et la preuve technique. SOURCE_REGISTRY.json donne les références des volumes. TRACEABILITY_MATRIX.csv, DEDUPLICATION_MATRIX.csv et EVIDENCE_REVIEW.csv conservent les correspondances. BACKLOG.csv conserve les exclusions.
6. Lire CONTRADICTIONS.md, LIMITATIONS.md et VALIDATION_REPORT.md avant tout développement.

## Conventions d’échange

UTF-8, CSV séparés par des virgules avec BOM. Les cellules complexes sont encodées en JSON. Les identifiants MP, CP et DP reprennent les anciens numéros quand la propriété est maintenue. Le numéro DP-03 désigne maintenant le sous-ensemble de liaison entrante. BL-DP-03 conserve l’objectif plus large. Les indices EV concernent des pièces de preuve. Les identifiants H, M, I et W renvoient au registre.

Les chevrons désignent des arguments sans valeur réelle. Les crochets marquent une portion facultative, les accolades un choix et la barre verticale une alternative. L’astérisque de grammaire représente une répétition. Les gabarits décrivent les formes reconnues ou un sous-ensemble explicite des exemples constructeur. Ils ne sont pas des configurations à charger. Les noms des vues incluent des clés à conserver. Un même gabarit peut se rencontrer dans plusieurs vues.

## Règles de décision

Valider identité, release, source et complétude avant d’interpréter les objets. Conserver séparément les états déclaré, retiré, hérité, défaut documenté, absent, inconnu, contradictoire et non collecté. Un défaut n’est jamais injecté automatiquement. Une résolution suppose que la vue exacte et tous les objets requis sont identifiés. Une absence démontrée de fonction facultative suppose une couverture structurelle complète. Une collection vide ne suffit pas.

CORE-A utilise les seules données de la configuration et les critères fixes de la fiche. Pour CORE-B, chaque paramètre préfixé par $ est résolu dans le profil validé de la cible. Un paramètre de valeur constante restreint le profil admis. Le choix des cibles reste externe. Les recommandations de DISA sont contextualisées. Les valeurs non documentées, listes tronquées ou hors vocabulaire produisent un résultat indéterminé avant toute comparaison.

| Opérateur | Définition |
|---|---|
| eq | Égalité typée, y compris pour une référence locale résolue |
| in | Appartenance de la valeur à la liste autorisée |
| subset | Tous les membres de la liste observée non vide sont autorisés |
| intersects | Une cible au moins est commune aux deux ensembles non vides |
| positive_le | Valeur strictement positive au plus égale au plafond |
| ge | Valeur supérieure ou égale au minimum |
| outside | Adresse extérieure au préfixe interdit |

Une durée de session nulle échoue explicitement pour MP-07. Dans les autres comparaisons numériques, un zéro dont la sémantique est inconnue reste indéterminé. Ne pas confondre la longueur d’un secret avec celle de son chiffré. Masquer les secrets avant stockage. Conserver les noms d’objets, l’origine et les numéros de ligne.

## Agrégation

Après contrôle de la source, résoudre chaque conflit local avant agrégation. Un FAIL indépendant avéré prévaut. Sans échec, une cible inconnue donne NOT_VERIFIABLE. PASS exige au moins une conformité démontrée et une couverture complète des objets applicables. NOT_APPLICABLE exige une exclusion prouvée de tout le périmètre. Une exigence existentielle telle que MP-19 s’évalue sur l’ensemble complet du routeur.

P1 désigne ici une protection d’accès, d’intégrité ou d’isolation prioritaire. P2 indique une mesure de limitation ou de durcissement complémentaire. Ces choix éditoriaux ne remplacent pas la sévérité source. Les gestes de remédiation nécessitent une revue du changement, notamment sur les accès distants, la continuité et le retour arrière.
