# Validation du workflow Huawei V1.0

Les **15 snapshots** ont traversé le prétraitement, TTP, la normalisation et l’audit sans interruption. Le workflow a produit **1 035 résultats NOT_VERIFIABLE**. Les fichiers se déclarent synthétiques et partiels. Ils n’attestent ni le modèle ni un export `include-default`. La garde du catalogue bloque donc les comparateurs. **Aucun verdict de conformité de bout en bout n’est validé.**

| Mesure | Résultat |
| --- | --- |
| Corpus | 15/15 rejoués, 784 lignes physiques, 565 directives. |
| Parsing | 487/565 directives reconnues avec signature et portée cohérentes selon les vérifications décrites, 76 inconnues et 2 mal classées. |
| Couverture | 53/126 couples du catalogue repérés, dont 52 extraits. Une directive principale existe pour 34/69 fiches. |
| Normalisation | 217/217 valeurs recalculées indépendamment concordent sur le sous-ensemble vérifié. 3/20 références natives restent non résolues dans la sonde conditionnelle. |
| Qualification | 1 035/1 035 gardes source concordent avec l’attendu de qualification. Les 112 prédicats locaux ne fournissent aucun oracle V1 directement comparable. |
| Logique locale | 32/32 sondes conditionnelles concordent, avec 27 PASS et 5 FAIL sur 11 contrôles. Six contrôles ont plusieurs scénarios et trois ont les deux verdicts. |

Le lot reproduit une erreur de reconnaissance TTP qui admet `stp disable` comme protection STP et le type ND `miss` dans un groupe limité à NA, NS, RA et RS. Le moteur rejette la valeur STP hors domaine dans sa comparaison actuelle. Aucun faux verdict final n’est démontré par cette campagne. Les liaisons ACL et trafic illustrent deux autres restrictions du chemin V1. Une ACL comportant une règle nue reste candidate. Les trois politiques de trafic omettent la forme `share-mode` exigée par le résolveur.

Le registre regroupe 21 causes ou limitations distinctes, dont 13 liées au parsing. Les problèmes techniques recensés concernent potentiellement 30 contrôles. Les limites de qualification, de politique et d’oracle ont une portée plus large.

Les priorités proposées sont de verrouiller la reconnaissance des énumérations et de fournir des captures authentifiables avec des profils et oracles V1. La qualification par vue, Syslog et les références ACL/trafic viennent ensuite. Voir la [feuille de route](CORRECTION_ROADMAP.md), la [matrice des 69 contrôles](CONTROL_COVERAGE_MATRIX.csv) et les [statistiques](STATISTICS.json).

Les fichiers du corpus, les templates et le code de production ont servi de références en lecture seule. Les scripts et résultats ajoutés sont confinés à ce dossier.
