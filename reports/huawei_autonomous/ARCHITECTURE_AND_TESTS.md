# Architecture et validation V1.1

## Chaîne d’évaluation

1. TTP reconnaît les formes autorisées par vue et conserve les lignes physiques. Le prétraitement signale les marqueurs, structures opaques et captures protégées.
2. Python type les valeurs et conserve les conflits, les déclarations et les références. Les clés et mots de passe restent masqués.
3. L’index natif résout les identités à partir des vues et des déclarations qualifiées. L’inventaire VTY commence par les vues de lignes et contrôle les trous lorsque le maximum est déclaré. Les ACL de même numéro sont séparées par famille. VPN, sources d’écoute et références aux objets restent associés à leur contexte.
4. Le catalogue définit le périmètre et la règle de comparaison. Le moteur examine chaque objet disponible même en l’absence d’une politique. Les catégories historiques s’exécutent explicitement en V1.0.
5. La qualification invalide les preuves et inventaires affectés par une inconnue. Une erreur liée à une VTY ne gomme pas un échec établi sur une autre VTY. L’agrégation retient dans l’ordre FAIL, NOT_VERIFIABLE, PASS puis NOT_APPLICABLE.
6. Le rapport reprend l’exigence révisée, la limite, le profil, le verdict et les lignes. Une absence démontrée est identifiée par le motif et les déclarations disponibles dans la vue. Les champs requis non obtenus sont indiqués dans le constat lorsqu’ils sont identifiés par le résolveur.

## Choix réutilisés

Le moteur IOS/IOS XE distingue la couverture de la famille de commandes d’une valeur non conforme. Juniper distingue l’applicabilité, le statut et les preuves absentes. La V1.1 reprend ces invariants et l’agrégation Huawei existante. Les valeurs de comparaison viennent du catalogue Huawei ou des références documentaires indiquées dans la matrice.

L’API Python choisit V1.1 lorsqu’aucun identifiant ni politique n’est fourni. Le batch choisit aussi V1.1 par défaut. Un appel historique avec politique reste dirigé vers V1.0. Le CLI vérifie la compatibilité entre l’identifiant, le constructeur et le fichier de politique.

## Vérification

Le corpus initial est conservé avec ses empreintes. Ses 15 fichiers constituent une mesure de non-régression et de couverture, avec comparaison du statut JSON et du statut HTML pour chaque identifiant. Les verdicts initiaux et finaux n’ont pas toujours la même portée normative.

Les oracles indépendants sont des couples configuration et statuts attendus écrits à partir des fiches et des preuves documentaires. Les cas couvrent les situations positives, négatives, ambiguës, les références absentes et l’isolation locale. Leur passage dans le CLI de production vérifie également la structure du ZIP, la cohérence HTML et le masquage du secret synthétique. Les tests pytest exercent en plus des renommages cohérents, une permutation de blocs et des variations d’espacement. Quatre mutations locales ciblent les comparaisons, les références, le traitement de l’absence et l’agrégation.

- [Corpus et résultats attendus](../../routeur/tests/huawei_fixtures/autonomous/cases.json)
- [Résultats effectivement observés](EXPECTED_VS_ACTUAL.csv)
- [Matrice des 69 exigences](CONTROL_ANALYSIS.csv)
- [Mutations](MUTATIONS.csv)
- [Rejeu et collecteur de preuves](validate.py)
