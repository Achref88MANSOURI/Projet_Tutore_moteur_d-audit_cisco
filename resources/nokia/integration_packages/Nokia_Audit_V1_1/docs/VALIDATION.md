# Validation expérimentale

Exécution locale : Python 3.13.5, bibliothèque standard `unittest`, sans accès au réseau. Les assertions sont définies indépendamment dans `tests/test_pipeline.py`.

- Fixture multi-plans construite synthétiquement avec des données fictives, utilisant les chemins documentés. Elle ne prétend pas être une configuration complète acceptée par un équipement réel.
- Petit sous-arbre BGP reconstruit d'après l'exemple JSON MD-CLI Nokia (test de structure, non export de production).
- 40 arbres JSON arbitraires générés avec graine fixe pour vérifier la préservation du natif et la correspondance des pointeurs.
- Tests de valeurs, identités, relations, contexte de groupe, namespaces, limites, secret, CLI et erreurs.
- La validation `jsonschema` porte sur l'enveloppe autonome, pas sur YANG Nokia ni RouterContractV1.

Les résultats effectivement exécutés sont dans `TEST_RESULTS.txt` (ne pas confondre nombre de cas `unittest` et nombre de configurations de routeur indépendantes).

## Non exécuté / non démontré

Pas d'export JSON détaillé de routeur physique ou de SR-SIM. Pas de qualification sur toutes les commandes Nokia ni sur les releases autres que la référence 25.7. Pas de validation exhaustive de types dérivés, contraintes YANG must/when, features, déviations ou leafref. Pas d'expansion des groupes ni de résolution complète des defaults. Pas de validation exhaustive de la protection des secrets. Pas de tests de non-régression du dépôt Cisco/Juniper/Huawei, lequel n'a pas été modifié. Pas de validation RouterContractV1.

La version indépendante est utilisable immédiatement pour produire des données structurées et construire des prédicats d'audit sur des faits observés ; une qualification supplémentaire est requise avant de rendre des verdicts automatiques de conformité pour toute la gamme Nokia.
