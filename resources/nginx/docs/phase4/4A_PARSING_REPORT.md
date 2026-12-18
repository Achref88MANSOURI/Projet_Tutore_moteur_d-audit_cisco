# 4A — Parsing

## Causes confirmées et corrections

Les 81 configurations grpc échouaient dans `network`, avant la normalisation.
Reproduction minimale : une ligne canonique `1 http2 WyJvbiJd` produit deux groupes
TTP (`http2`, `http3`). Par défaut TTP remplace les chiffres des littéraux par `\d+`.
L'indicateur `_exact_` sur ces deux lignes conserve les chiffres. Le refus des
captures dupliquées, manquantes, inattendues ou différentes est conservé et renforcé.
Les messages indiquent domaine, identifiant de ligne canonique et catégorie
d'erreur ; aucun argument ni payload base64 n'y est ajouté. Aucun fallback.

Les entrées map/geo/types étaient confondues avec des directives ordinaires.
Elles traversent maintenant un template TTP dédié et deviennent des faits
`domain=data`, `directive=data_entry`, reliés au Scope du bloc. `args` conserve
les tokens dans l'ordre, les répétitions et la provenance des includes fournis.
Les arguments de blocs conservent les relations de variables. Les chaînes map/geo
arbitraires sont masquées hors d'une petite liste de valeurs sûres : la perte de
valeurs sensibles est explicite (`state=redacted`). Le contrat structurel est inchangé.
Ces données ne sont ni exécutées ni interprétées comme des expressions résolues.
Une déclaration map seule ne rend plus tous les paramètres indéterminés.

L'inventaire complet des inconnues du corpus ne justifie qu'un ajout de directive :
`proxy_cache_valid`, famille proxy, contextes http/server/location, codes et durée
contrôlés pour le sous-ensemble pris en charge. Les autres directives observées
de caching, WebSocket et gRPC étaient déjà reconnues. Aucun ajout massif.

## Validation avant passage en 4B

- 810/810 contrats et rapports produits ; 0 exception, 0 inconnue, 0 diagnostic.
- 810/810 parités TTP/Python hors champ backend.
- 161 tests réussis, aucun ignoré ; suite HTTP incluse, aucun test navigateur.
- Oracles manuels : toutes les 81 routes grpc ont pour arguments
  `grpc://127.0.0.1:50051`, protocole grpc, destination 127.0.0.1:50051,
  non dynamique, http2 activé et aucune capture http3 inventée ; les 81 caches
  conservent exactement les tokens 200, 10m.
- Cas indépendants map/geo/types, répétitions, ordre, inclusions, contextes invalides,
  valeurs invalides, absence de fuite du payload en diagnostic.
- Ancien test `test_map_unknown` remplacé par l'attente documentée des deux
  entrées map ; la destination dynamique demeure explicitement dynamique.

Distributions finales d'audit à ce stade : 1215 PASS, 4905 FAIL,
26109 NEEDS_REVIEW, 171 NOT_APPLICABLE. Ces nombres ne mesurent pas l'exactitude
de l'audit, encore inchangé à ce stade. Les 81 grpc restent bloqués par sa garde globale.

## Sources et limites

[TTP, indicateur exact](https://ttp.readthedocs.io/en/latest/Match%20Variables/Indicators.html)
explique le comportement numérique reproduit.
[NGINX proxy_cache_valid](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache_valid),
[source proxy 1.28.0](https://github.com/nginx/nginx/blob/release-1.28.0/src/http/modules/ngx_http_proxy_module.c),
[map](https://nginx.org/en/docs/http/ngx_http_map_module.html),
[geo](https://nginx.org/en/docs/http/ngx_http_geo_module.html) et
[types](https://nginx.org/en/docs/http/ngx_http_core_module.html#types).

Un traitement sans diagnostic n'est pas une validation native NGINX. La légalité
exhaustive des contextes/arguments et des modules n'est pas couverte. La syntaxe
de blocs de données imbriqués atypiques reste signalée. Aucune résolution des
variables, aucune validation 1.28.x par nginx -t, aucun corpus de production indépendant.
