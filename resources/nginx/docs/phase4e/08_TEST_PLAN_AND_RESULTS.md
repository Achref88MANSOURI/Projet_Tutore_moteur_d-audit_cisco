# Tests et comparaison

| Vérification | Résultat |
|---|---|
| Suite de référence au commit 220cb2b | 222 réussites |
| Suite finale | 250 réussites, aucun échec ni ignoré |
| Tests HTTP exécutés séparément | 23 réussites, également incluses dans la suite |
| Corpus externe | 810 traitements TTP, contrats, audits et parités TTP/Python |
| Empreintes et faits avant/après | SHA-256 des 810 fichiers confirmés et faits strictement identiques |
| Schémas et anciens contrats | Égalité modèles/schémas, anciennes sorties ProxyContractV1 lisibles |
| Contrôle navigateur | Arrêt avant lancement, module Playwright indisponible |
| NGINX natif 1.28.x | Binaire cible indisponible dans l'environnement |

Les oracles manuels couvrent les frontières de 4.1.1, certificats statiques et dynamiques, rejet TLS, séparation des liaisons, commandes OpenSSL, gRPC, logs, tampons et délais sur ports partagés, ACL, rate, limites, politiques incompatibles et exceptions. Chaque contrôle révisé est couvert par ces nouveaux cas, la non-régression ciblée de la Phase 4 ou les oracles de campagne. Les substitutions de valeurs vérifient le comportement attendu sans dépendre des résultats antérieurs. Les tests d'intégrité vérifient références croisées, schémas et compatibilité des anciens JSON. Le test de mutation métier compare des valeurs approuvées différentes sans modifier les faits normalisés.

La première suite intermédiaire a reproduit dix assertions historiques désormais périmées. Les attentes ont été corrigées selon les critères révisés : applicabilité TLS, portée gRPC, différence préférence/protocole, format connu incomplet, remplacement de HSTS et résumé HTTP du cas faible. Ce dernier reçoit maintenant un FAIL supplémentaire pour 5.2.1 et NA pour 4.1.1 quand aucun listener clair n'existe. La comparaison API/moteur est conservée.

Le script de comparaison contrôle les empreintes du corpus externe, l'égalité de tous les faits et des oracles fondés sur les dimensions définies par le manifest et les fixtures. Ces derniers portent sur le format des logs, les topologies TLS et les routes gRPC. La parité des backends contrôle une propriété distincte. Le CSV recense individuellement les transitions statiques et finales avec la cause et les constats. Les preuves fonctionnelles ne sont pas mesurées par ces tests.

Reproduction depuis proxy/ avec les dépendances installées, en Windows UTF-8. Le répertoire externe est lu et les résultats sont écrits dans le dossier ignoré outputs/.

```powershell
$env:PYTHONUTF8 = '1'
python -m pytest -q --basetemp=outputs/phase4e/pytest
python -m pytest tests/test_webapp.py -q --basetemp=outputs/phase4e/http
python "../../nginx-corpus-810/run_tests.py" --project . --backend both --audit --save-json --output outputs/phase4e/verified
python scripts/compare_phase4e.py ../../nginx-corpus-810 outputs/phase4e/before outputs/phase4e/verified
```

`before` est produit par la même commande avec le code initial, dans un checkout distinct. La validation native antérieure en 1.26.3 ne vaut pas validation de la version cible.
