# Extensions de normalisation

Le schéma de ProxyContractV1 reste identique. Les extensions utilisent les conteneurs existants de faits avec provenance, d'héritages et de groupes de listeners. Le moteur de syntaxe et le mode TTP restent séparés. Les nouvelles lignes de template sont littérales.

| Directives ajoutées | Contextes 1.28 | Héritage utilisé |
|---|---|---|
| grpc_set_header | http, server, location | Liste locale remplace la liste parent |
| grpc_hide_header, grpc_pass_header | http, server, location | Tableaux couplés comme dans la construction du hash upstream partagé. Server est masqué par défaut dans ce module |
| grpc_ssl_protocols, grpc_ssl_ciphers, grpc_ssl_verify, grpc_ssl_verify_depth, grpc_ssl_trusted_certificate, grpc_ssl_certificate, grpc_ssl_certificate_key, grpc_ssl_name, grpc_ssl_server_name | http, server, location | Réglage le plus proche, avec on/off typé pour verify et server_name |
| ssl_conf_command | http, server | Liste complète du niveau le plus proche |
| grpc_ssl_conf_command, proxy_ssl_conf_command | http, server, location | Liste complète du niveau le plus proche |

Le code tagué des modules confirme ces contextes et merges. Les évaluations de gRPC ne réutilisent pas les valeurs proxy. En l'absence de schéma sur un grpc_pass statique, la grammaire gRPC prévoit le transport clair. L'audit accepte les anciens contrats et reconstitue les groupes d'héritage supplémentaires depuis leurs faits normalisés lorsque cela est possible. Une ancienne inconnue pertinente reste un motif de revue.

Le rapprochement log_format/access_log et zone/location passe par les références de nom dans les faits. La relation route/upstream nommée fait remonter les lacunes du groupe concerné. Les consommateurs de variables relient les maps identifiables à leur provenance. Leurs expressions gardent une valeur indéterminée.

Les groupes d'écoute notent les divergences de tampons et de durée de lecture entre candidats, même sur HTTP clair. Les arguments et valeurs de chaque serveur restent conservés. La phase TLS note les commandes OpenSSL divergentes. Un module dynamique chargé conserve une incertitude large quant à son effet. L'approbation métier d'un chemin ne qualifie pas le code chargé.

Sources taguées [gRPC](https://github.com/nginx/nginx/blob/release-1.28.0/src/http/modules/ngx_http_grpc_module.c), [upstream](https://github.com/nginx/nginx/blob/release-1.28.0/src/http/ngx_http_upstream.c), [lecture des requêtes](https://github.com/nginx/nginx/blob/release-1.28.0/src/http/ngx_http_request.c).
