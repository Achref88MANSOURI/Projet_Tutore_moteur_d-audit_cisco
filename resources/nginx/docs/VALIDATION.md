# Validation de livraison

Environnement observé : Python 3.13.5, Pydantic 2.13.5, NGINX 1.26.3.

- `python -m pytest -q` : 29 passed, 3 skipped. Les trois cas paramétrés TTP ont été ignorés parce que la bibliothèque n'a pas pu être installée. Les tests réussis concernent le mode de référence Python, le schéma, les erreurs et la protection minimale.
- `python -m compileall -q nginx_proxy` : succès.
- `nginx -t -c "$PWD/corpus/synthetic/multifile/nginx.conf"` : succès sur NGINX 1.26.3 uniquement. Ce n'est pas une qualification de NGINX 1.28.x. Le fichier TLS référence des certificats fictifs, la fixture dynamique contient une variable non définie : ces deux fixtures servent à tester le parsing, pas le démarrage du serveur.
- Quatre exécutions CLI Python de référence : multifile (8 scopes, 30 faits, 0 diagnostic, 0 inconnue), tls (6 scopes, 23 faits, 0 diagnostic, 0 inconnue), partial (4 scopes, 2 faits, 1 diagnostic), dynamic (6 scopes, 4 faits, 1 diagnostic et 2 inconnues).
- Pas d'exécution TTP réussie, ni de campagne sur configurations tierces réelles, ni de test natif sur 1.28.x, ni de couverture exhaustive des directives ou de l'héritage.

## Critères du prochain jalon

1. Installer TTP 0.10.1 ; exécuter tous les tests et vérifier la parité des captures. Corriger uniquement des causes reproduites. Ne pas supprimer les assertions.
2. Récupérer et qualifier un corpus indépendant de configurations NGINX 1.28.x (voir SOURCES), tester les includes multiples et configurations invalides. Comparer la structure avec un parseur de référence et `nginx -t` sur les fichiers autorisés.
3. Formaliser la sémantique des directives par module, notamment l'héritage, la sélection des virtual hosts et locations, les valeurs par défaut et les références. Ajouter tests de mutations, oracles et mesures de couverture par domaine.
4. Seulement ensuite construire les règles CIS à partir du profil Proxy et des preuves séparées. Aucun verdict automatique n'est livré dans cette phase.
