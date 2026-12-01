# Phases 4A, 4B et 4C — Rapport final

Corrections implémentées et vérifiées sur le corpus synthétique fourni :
**810 traitements TTP, 810 contrats, 810 audits, aucune erreur ni limitation
signalée sur ce corpus ; 222 tests réussis.** Ces résultats ne prouvent ni une
validité native exhaustive sous NGINX 1.28.x, ni une conformité opérationnelle CIS.

## Résultats mesurés

| Campagne | Sans limitation | Avec limitations | Erreurs | Contrats / audits | Parité TTP/Python |
|---|---:|---:|---:|---:|---:|
| Baseline reproduite | 567 | 162 | 81 | 729 / 729 | 729 / 729 obtenus |
| Après 4A | 810 | 0 | 0 | 810 / 810 | 810 / 810 |
| Après 4B | 810 | 0 | 0 | 810 / 810 | 810 / 810 |
| Final 4C | 810 | 0 | 0 | 810 / 810 | 810 / 810 |

| Campagne | PASS final | FAIL final | NEEDS_REVIEW final | NOT_APPLICABLE |
|---|---:|---:|---:|---:|
| Baseline (729 audits) | 945 | 3771 | 24309 | 135 |
| 4A / 4B (810 audits) | 1215 | 4905 | 26109 | 171 |
| 4C (810 audits) | 1350 | 5229 | 23796 | 2025 |

Le nombre d'audits change : ces totaux ne sont pas des taux de conformité. Les NA
ajoutés prouvent l'absence de TLS dans un périmètre borné, pas la sécurité du clair.
Le CSV BEFORE_AFTER_RESULTS fournit les quatre campagnes par fichier. Toutes
les empreintes brutes sont identiques entre campagnes ; la différence LF/CRLF
avec le manifest est documentée dans la baseline, sans réécriture des originaux.

## Causes confirmées et corrections

1. **gRPC : collision TTP http2/http3**, pas des arguments grpc_pass erronés.
   Chiffres littéraux exacts ; doublons/divergences restent bloquants avec erreurs
   exploitables sans payload. Les 81 cas ont aussi des attentes manuelles de valeurs.
2. **map/geo/types : données confondues avec des directives.** Template dédié,
   faits liés aux scopes, ordre/répétitions/provenance et includes conservés ;
   minimisation explicite des valeurs sensibles, sans résoudre les expressions.
3. **Cache : proxy_cache_valid absent.** Ajout observé, documenté et testé en
   contextes/valeurs positifs et négatifs, sans ajout massif de directives.
4. **Incertitude globale excessive.** Ciblage par scope et dépendance, includes
   répétés contextualisés, cache séparé du core. Inconnues non qualifiables et
   modules chargés restent prudents ; aucun fallback TTP.
5. **Héritages incomplets.** Contextes légaux, error_log depuis main, tableaux
   hide/pass hérités ensemble, défauts documentés distincts des faits. Groupes
   d'écoute/defaults conservés ; TLS indéterminé si les preuves ne suffisent pas.
6. **Audit global et critères incomplets.** Dépendances pour les 40 contrôles,
   traitement individuel gRPC, champs de logs stricts, exceptions locales non
   inventées, identités dynamiques non prouvées, satisfy any et zones répétées
   prudents. Références et métadonnées contrôlées. Aucun parsing brut dans l'audit.

Les 40 procédures CIS ont été relues dans le PDF local exact, sans redistribution.
4.1.4 vise bien TLS entrant et upstream ; 4.1.5 ne justifie pas une liste arbitraire
de proxy_ssl_ciphers. Le rapport 4C détaille les critères et divergences de défauts
entre benchmark et NGINX 1.28. Les quatre verdicts et la distinction statique/final
restent conservés ; aucun besoin de preuve externe n'est transformé en PASS final.

## Fichiers de développement modifiés ou ajoutés

- Parsing : nginx_proxy/syntax.py, extraction.py, registry.py,
  templates/network.ttp, proxy.ttp et nouveau data.ttp.
- Normalisation : nginx_proxy/engine.py, models.py, nouveau uncertainty.py,
  schemas/proxy_contract_v1.schema.json.
- Audit : nginx_proxy/audit/engine.py, nouveau dependencies.py ; catalog.json inchangé.
- Tests : test_normalizer.py, test_audit.py et trois nouveaux test_phase4_*.py.
- Scripts : qualify_phase4.py et summarize_phase4.py.
- Documentation : README.md, docs/phase4/ ; .gitignore exclut le runtime local.

Extension additive du contrat justifiée par incertitude précise, défauts et groupes
d'écoute. Les huit JSON historiques restent lisibles ; un ancien consommateur
strict doit mettre à jour son schéma. Architecture et moteurs existants conservés.

## Tests, régressions et non-vérifications

Baseline 145 tests, 4A 161, 4B 177, final **222 réussites, aucun ignoré**.
Tests HTTP séparés : **23 réussites**, incluses dans les 222. Compilation Python,
syntaxe JavaScript et contrôle Git des espaces réussis. Régressions intermédiaires
et attentes remplacées expliquées dans TEST_RESULTS.md ; aucun nouvel échec
inexpliqué. Oracles indépendants et mutations complètent la parité et Pydantic.

NGINX 1.28.x indisponible : aucun nginx -t. Navigateur bloqué faute de Playwright :
aucune validation visuelle. Pas de corpus indépendant de production, de négociation
TLS réelle, de collecte opérationnelle ou de certification du service actif.

Changements exclusivement dans proxy/. Aucun original du corpus ni fichier
routeur/ modifié, aucun push, aucun module chargé, aucune configuration utilisateur
exécutée, aucun fichier référencé par ces configurations ouvert sur l'hôte.

Livrables : [baseline](00_BASELINE.md), [parsing](4A_PARSING_REPORT.md),
[normalisation](4B_NORMALIZATION_REPORT.md), [audit](4C_AUDIT_REPORT.md),
[dépendances](CONTROL_DEPENDENCIES.csv), [comparaison](BEFORE_AFTER_RESULTS.csv),
[tests](TEST_RESULTS.md), [limites](REMAINING_LIMITATIONS.md).
