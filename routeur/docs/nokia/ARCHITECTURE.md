# Architecture Nokia SR OS 25.7

`nokia/operation.py` reçoit le JSON natif UTF-8, lance le décodeur et produit les faits utilisés pour l’audit dans la même opération. Le seul conteneur accepté est `nokia-conf:configure` et sa valeur doit être un objet. Le mode automatique exige une signature positive sans conflit d’alias. La sélection explicite garde les diagnostics d’alias et les traite comme de l’incertitude dans l’audit.

`core.py` conserve l’arbre natif masqué, indexe les faits par JSON Pointer et extrait les premières projections. `inventory.py`, `semantic.py` et `query.py` préservent les identités YANG reconnues, la qualification des faits et les références candidates. Le schéma indépendant est décrit dans `normalized.schema.json`. Le modèle Cisco n’intervient pas dans cette chaîne.

`audit.py` et `audit_extension.py` exécutent les prédicats sur l’arbre natif normalisé et ses résolutions locales. Les groupes non résolus, ambiguïtés d’identité et erreurs de structure reconnues bloquent les verdicts. Les défauts documentés restent dans une collection séparée.

`catalogue.py` conserve les identifiants d’origine des deux benchmarks sous le profil combiné interne `DISA_NOKIA_SR_OS_25X_V1R1`. `report.py` produit le HTML à partir des résultats masqués. `web.py` exécute la transaction HTTP dans un processus local borné. Le JSON importé dans le dashboard doit être une configuration native. Le rapport et les exports proviennent de la réponse du serveur.
