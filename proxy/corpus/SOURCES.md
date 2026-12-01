# Sources de configurations publiques (consultées via recherche web)

Les fixtures sont écrites pour le projet à partir de motifs publics, avec domaines `.test`, adresses de documentation et backends locaux. Aucun fichier tiers n'est présenté comme un running-config réel ni recopié intégralement. Les versions d'origine des exemples tiers ne sont pas toutes connues. Les corpus externes restent à télécharger, épingler par commit, assainir, qualifier et tester avant d'établir des mesures de couverture.

| Source | Motifs retenus | Fixture |
|---|---|---|
| https://github.com/tolu/nginx-examples | proxy_pass, upstream, plusieurs backends | multifile |
| https://github.com/linode/docs/blob/develop/docs/guides/web-servers/nginx/use-nginx-reverse-proxy/index.md | conf.d, location, proxy_pass, X-Real-IP | multifile |
| https://github.com/nginx/nginx-tests/blob/master/proxy_next_upstream_tries.t | cibles variables, comportement proxy | dynamic (inspiration) |
| https://github.com/nginx-proxy/nginx-proxy/blob/main/docs/README.md | reverse proxy conteneurisé, conf.d, real IP et load balancing | multifile (inspiration) |
| https://docs.nginx.com/nginx/admin-guide/basic-functionality/managing-configuration-files/ | includes et contextes hiérarchiques | multifile, partial |
| https://docs.nginx.com/nginx/admin-guide/web-server/reverse-proxy/ | proxy_pass et en-têtes | multifile, tls |
| CIS NGINX Benchmark v3.1.0 (DEU/GER), PDF utilisateur | TLS, QUIC, proxy TLS, en-têtes de sécurité | tls (synthétique, non exécutable sans certificats) |

## Références de syntaxe à utiliser pour le prochain jalon

- https://nginx.org/en/docs/http/ngx_http_proxy_module.html (notamment héritage des proxy_set_header et comportement des en-têtes)
- https://nginx.org/en/docs/http/ngx_http_core_module.html
- https://nginx.org/en/docs/http/ngx_http_headers_module.html (vérifier la version : add_header_inherit apparaît après la cible 1.28)
- https://nginx.org/en/docs/syntax.html (unités)
- https://ttp.readthedocs.io/en/latest/ et https://ttp.readthedocs.io/en/latest/API%20reference.html
- https://pypi.org/project/ttp/ (dépendance épinglée à 0.10.1)

## Méthode d'extension

Pour tout fichier externe : enregistrer URL et commit, licence, date et version NGINX si connue ; exclure les secrets ; préserver séparément la version d'origine autorisée et la version assainie ; valider `nginx -t` dans un environnement isolé correspondant ; établir des oracles manuels par domaine ; mesurer les omissions, erreurs de valeur, contexte et provenance, sans confondre réussite syntaxique et fidélité métier.
