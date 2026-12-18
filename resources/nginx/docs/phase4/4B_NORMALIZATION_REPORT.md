# 4B — Normalisation

## Changements et garanties

L'incertitude est calculée sur les scopes normalisés et les dépendances de
paramètres. Les directives `proxy_cache_*` inconnues restent dans unknown ; elles
affectent le cache, sans réécrire les paramètres du module HTTP core. Une extension
non identifiée reste large dans son contexte et ses descendants. `load_module`
reste global : aucun module n'est chargé. Les blocs non qualifiés restent prudents.
Un include manquant est rattaché à son occurrence et son scope exact, même lors
de l'inclusion répétée d'un fichier. Aucun fichier manquant n'est recherché sur l'hôte.

Les erreurs de valeur ciblent leur directive. Les incertitudes non contextualisées
des anciens contrats conservent une portée globale. La règle ne prétend pas
déterminer le comportement de modules tiers qui usurperaient des noms standard.

Héritages vérifiés par des attentes indépendantes : scalaire le plus proche,
remplacement local des add_header/proxy_set_header, ACL allow+deny dans l'ordre,
listes de limites et certificats, error_log depuis main. Les tableaux
proxy_hide_header/proxy_pass_header sont hérités ensemble : déclarer l'un
interrompt aussi l'héritage de l'autre. La première adaptation d'error_log a révélé
une réconciliation audit limitée à http/server/location ; étendue uniquement à
main pour error_log, sans modifier les critères CIS en 4B. Régression expliquée et résolue.

Les paramètres réservés à http/server (TLS entrant, client_header_timeout,
client_header_buffer_size, large_client_header_buffers) ne sont plus projetés
comme des valeurs de location. Une déclaration dans un contexte illégal est
signalée. Le registre ne constitue toujours pas une validation native exhaustive.

## Valeurs et contrat

Extension additive du contrat 1.0, sans nouvelle technologie ni verdict :

- Issue.scope_id et Issue.directive : optionnels, valeur par défaut None.
- Effective.default_args et default_source : optionnels, valeur par défaut None.
- ProxyContractV1.listener_groups : liste optionnelle, vide pour les anciens JSON.

Ces champs rendent l'incertitude et les relations d'écoute exploitables en aval,
sans relire le texte brut. Les huit JSON normalisés historiques restent lisibles.
Un ancien consommateur strict doit mettre à jour son schéma pour lire les nouveaux
champs ; aucune compatibilité ascendante d'un lecteur ancien n'est prétendue.
Le schéma publié et son test d'égalité ont été mis à jour.

`explicit`/`inherited` renvoient uniquement à des Fact existants. `unknown` avec
default_args désigne l'absence d'une déclaration capturée dans une chaîne complète,
avec une valeur par défaut documentée pour 1.28.x ; sans métadonnée, la valeur
reste inconnue. `unresolved` ne reçoit aucun défaut. Aucun fait implicite ni source
fictive n'est créé. Les défauts qualifiés concernent les délais core, taille du
corps, tampons, protocoles TLS et tickets, tous accompagnés d'une URL officielle.
Version absente/hors 1.28.x ou complétude non déclarée : aucun défaut injecté.

## Virtual hosts

Les groupes exacts transport/adresse numérique/port conservent les faits listen,
les membres et le default_server explicite, sinon le premier serveur dans l'ordre.
Ils incluent aussi un listen sans ssl partageant le socket TLS d'un autre serveur.
Les noms de serveur et leur provenance restent dans leurs faits originaux.

Désaccord entre paramètres de protocoles/sessions de plusieurs membres :
paramètre marqué unresolved, références originales conservées. Le choix exact
peut dépendre de SNI, de la bibliothèque TLS et de la phase de négociation ; aucune
preuve de compilation n'est disponible. Les doublons default_server, noms d'hôte
d'écoute, absence de port qualifié et recouvrements wildcard/adresse sont prudents.
Des ports distincts ne sont pas confondus. La sélection complète des requêtes,
locations, regex server_name et comportements OpenSSL n'est pas simulée.

## Validation avant 4C

177 tests réussis, aucun ignoré, y compris HTTP. 810/810 contrats et audits, aucune
exception/inconnue/diagnostic sur ce corpus, 810 parités. Distribution d'audit
inchangée par rapport à 4A (1215 PASS, 4905 FAIL, 26109 REVIEW, 171 NA).
Les cas indépendants couvrent les incertitudes ciblées/larges, includes répétés,
défauts conditionnels, surcharges, listes, contextes, sockets partagés et ambiguïtés.
Aucune régression inexpliquée. Aucun test navigateur ni nginx -t en 4B.

Sources vérifiées : [core 1.28.0](https://github.com/nginx/nginx/blob/release-1.28.0/src/http/ngx_http_core_module.c),
[upstream 1.28.0](https://github.com/nginx/nginx/blob/release-1.28.0/src/http/ngx_http_upstream.c),
[headers 1.28.0](https://github.com/nginx/nginx/blob/release-1.28.0/src/http/modules/ngx_http_headers_filter_module.c),
[SSL 1.28.0](https://github.com/nginx/nginx/blob/release-1.28.0/src/http/modules/ngx_http_ssl_module.c),
[sélection TLS 1.28.0](https://github.com/nginx/nginx/blob/release-1.28.0/src/http/ngx_http_request.c).
La documentation courante peut décrire des évolutions après 1.28 ; les sources
taguées sont utilisées pour borner cette qualification.
