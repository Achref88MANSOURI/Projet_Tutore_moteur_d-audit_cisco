# Phase 2 — qualification de l'audit statique

## Référentiel

CIS NGINX Benchmark v3.1.0 (DEU/GER), daté du 19 octobre 2026, pages imprimées 8 (cible), 13–14 (profils), 17–146 (recommandations Proxy). Le catalogue a été confronté aux sections Profile Applicability du PDF fourni : 44 recommandations au total, 40 Proxy (36 L1 + 4 L2), toutes Manual. Les quatre exclues sont 4.1.12, 5.3.1, 5.3.2, 5.3.3. Le PDF n'est pas redistribué. Les libellés et conseils dans le catalogue sont des formulations originales du projet, pas une reproduction du référentiel.

Sources techniques pour les valeurs par défaut et les règles NGINX :
- https://nginx.org/en/docs/http/ngx_http_core_module.html (75 s keepalive, 60 s send_timeout, tampons 4 8k, corps 1m)
- https://nginx.org/en/docs/http/ngx_http_ssl_module.html (protocoles, sessions, certificats)
- https://nginx.org/en/docs/http/ngx_http_proxy_module.html (en-têtes, TLS upstream)
- https://nginx.org/en/docs/http/server_names.html (sélection du serveur et limites de l'inférence statique)

Le benchmark exige TLS 1.3 exclusif pour ce profil ; cette exigence n'est pas une affirmation que TLS 1.2 est universellement interdit. La compatibilité métier et les exceptions sont à étudier.

## Couverture et interprétation

Les 40 entrées produisent un résultat. Les contrôles 2.4.3, 2.4.4 et 5.2.3 peuvent produire PASS pour un critère statique borné. 4.1.6 peut produire NOT_APPLICABLE si les contextes TLS analysés sont exclusivement TLS 1.3. Pour les autres recommandations, une preuve statique satisfaisante reste NEEDS_REVIEW en l'absence de preuve opérationnelle ou métier. Les contrôles système ne sont pas simulés. Un FAIL est une alerte de configuration, pas un constat certifié sur un serveur en fonctionnement. Les recommandations de suivi ne sont pas des remédiations exécutées automatiquement.

Les fixtures `hardened`, `weak`, `override`, `incomplete` sont originales et synthétiques. Aucun fichier tiers n'a été importé. Elles ne démontrent pas une précision générale sur les configurations de production.

| Scénario | PASS | FAIL | NEEDS_REVIEW | NOT_APPLICABLE |
|---|---:|---:|---:|---:|
| hardened | 3 | 0 | 36 | 1 |
| weak | 1 | 17 | 22 | 0 |
| override | 2 | 7 | 31 | 0 |
| incomplete | 0 | 0 | 40 | 0 |

Le scénario hardened comporte 23 critères statiques positifs, 16 indéterminés et 1 non applicable ; les 20 critères positifs supplémentaires ne reçoivent pas de PASS final. Le nom de ce scénario n'implique pas une conformité exhaustive.

## Validation exécutée

- `python -m pytest -q` : 115 réussis, 7 ignorés, 0 échec (29 tests historiques et 86 nouveaux tests d'audit réussis). Les 7 ignorés concernent TTP (3 historiques, 4 nouveaux tests de parité). Le téléchargement de ttp==0.10.1 a échoué ; aucune substitution silencieuse. Les exemples ont été générés avec python-reference.
- Les tests comprennent les mutations ciblées de paramètres, héritage/remplacement des listes, absence de preuves, versions hors périmètre, références invalides, sortie CLI et non-régression.
- `python docs/validate_native.py` : les trois fixtures adaptables réussissent `nginx -t` sur NGINX 1.26.3 après adaptation des chemins, des upstreams et de l'utilisateur local. Le premier essai de hardened avec le compte nginx a échoué (compte absent sur Debian) ; le nouvel essai emploie www-data. Le certificat synthétique ne contient pas d'URL OCSP : NGINX émet un avertissement et ignore le stapling. Cela illustre précisément pourquoi un PASS de configuration OCSP n'est pas une preuve fonctionnelle. Aucun processus serveur n'est démarré. La fixture incomplete contient volontairement un include non fourni : elle teste l'incertitude du normaliseur, pas la syntaxe native.
- Aucun test d'exécution native sur NGINX 1.28.x, ni validation indépendante sur configurations réelles ou tests fonctionnels HTTPS/mTLS/OCSP. Ne pas assimiler `nginx -t` à une validation opérationnelle.

## Limites et prochaines étapes

1. Les valeurs d'un contrat fourni sont supposées provenir du normaliseur de confiance ; une vérification des relations d'identifiants est effectuée, mais aucune signature ni preuve cryptographique du fichier n'est fournie. Les paramètres déclarés ne sont pas une preuve de l'état actif.
2. Un include non résolu, une directive inconnue, un bloc dynamique, un module tiers, une version non ciblée ou un type de proxy non qualifié peuvent suspendre toutes les conclusions. Les configurations avec `mime.types`/`map` usuelles peuvent donc être non conclusives. C'est une limite héritée du normaliseur initial, non un contrôle CIS négatif.
3. Le moteur ne simule pas la sélection des virtual hosts et des locations, les réécritures, les règles conditionnelles, les réponses backend, la négociation TLS, le système Linux ou la politique métier. Les contrôles de ces domaines restent partiels. Les règles de référence de 1.28.x doivent être confrontées à un laboratoire NGINX 1.28.x.
4. Les assertions de non-conformité s'appliquent aux paramètres observés dans le contexte analysé. Les exceptions métier ne sont pas collectées ; l'audit humain peut modifier la conclusion. Les données sensibles doivent être assainies en amont.
5. Le normaliseur initial n'a pas été modifié ; TTP doit être qualifié dans l'environnement local avant toute validation complète. Les contrôles système et de politique nécessitent une future couche d'OperationalEvidence, non livrée ici.
