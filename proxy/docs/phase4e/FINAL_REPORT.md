# Phase 4E

Les **810 configurations** du corpus externe produisent un contrat et un audit de **40 contrôles** avec TTP. Les 810 comparaisons avec Python de référence concordent. Aucun diagnostic ni erreur de traitement. Tous les faits normalisés du corpus et les 810 empreintes d'origine ont été comparés avant et après.

| Résultat | Référence 220cb2b | Phase 4E |
|---|---:|---:|
| Contrats et audits | 810 | 810 |
| Erreurs de traitement | 0 | 0 |
| PASS | 1 350 | 2 430 |
| FAIL | 5 229 | 6 525 |
| NEEDS_REVIEW | 23 796 | 22 995 |
| NOT_APPLICABLE | 2 025 | 450 |
| Tests réussis | 222 | 250 |

Les défauts isolés concernaient la non-applicabilité TLS déduite du seul listener clair, la préférence serveur utilisée comme critère bloquant de 4.1.5, le format de log connu traité comme indéterminé, la détection partielle des redirections, l'absence de sécurité gRPC dans les faits et la promotion uniforme des statuts statiques. La matrice trace les exigences du PDF CIS exact pour chacune des 40 recommandations Manual.

Le moteur distingue la topologie TLS entrante, le transport upstream et les preuves de PKI. La procédure 4.1.5 porte sur TLS 1.3 entrant. Une préférence serveur différente fait l'objet d'une indication et les commandes OpenSSL effectives maintiennent une revue quand leurs effets restent inconnus. Les logs et protections HTTP sont évalués dans leur portée effective. Les faits gRPC, les consommations de zones et de formats, les maps et les listeners partagés conservent leurs références.

Les critères statiques peuvent clore 2.4.3, 2.4.4, 3.1, 4.1.1, 4.1.5, 4.1.8, 4.1.11 et le cas nominal de 5.2.3. La non-applicabilité démontrée de 4.1.6 est distincte. Un contexte approuvé peut clore l'inventaire 2.4.1 et les réseaux 5.1.1 dans les cas qualifiés. Les modules, journaux, chaîne IP, méthodes, délais applicatifs et seuils nécessitent un contexte adapté. La confiance, l'authentification du pair, OCSP, les réponses HTTP et les contrôles système gardent des exigences de preuve propres.

## Transitions finales expliquées

| Transition | Nombre | Explication |
|---|---:|---|
| REVIEW → PASS | 1 080 | 270 formats détaillés, 270 redirections serveur, 180 politiques 4.1.5 et 360 configurations de tickets |
| REVIEW → FAIL | 1 053 | 270 formats combined, 99 routes HTTP simples, 360 absences HSTS et 324 constats concernant les 81 configurations gRPC sur quatre contrôles |
| REVIEW → NA | 270 | 4.1.1 lorsque les écoutes qualifiées exigent TLS |
| NA → REVIEW | 1 602 | 1 350 contrôles entrants sur fronts clairs sans topologie externe établie et 252 constats 4.1.6 sans environnement TLS 1.3 qualifié |
| NA → FAIL | 243 | 4.1.4, fronts et upstreams en clair sans configuration de protocoles TLS |

Aucun PASS final ne devient FAIL et aucun FAIL final ne devient PASS. Neuf PASS statiques de 4.1.4 deviennent REVIEW sur frontend clair avec seul upstream TLS 1.3, faute de qualification de la topologie entrante. La campagne recense **4 248 transitions finales** et **3 177 transitions statiques** avec justification par fichier dans le CSV. Les chiffres décrivent ce corpus et les preuves disponibles.

## Fichiers et validation

- Audit : `audit/engine.py`, `dependencies.py`, `policy.py`, `tls.py`, `business.py`, `context.py`, `__init__.py` et `__main__.py`.
- Normalisation : `nginx_proxy/engine.py`, `registry.py`, `templates/proxy.ttp` et `templates/tls.ttp`.
- Contrats : nouveau `schemas/proxy_audit_context_v1.schema.json`. Le schéma ProxyContractV1 est conservé.
- Tests : `test_audit.py`, `test_phase4_audit.py`, `test_phase4e.py` et `test_webapp.py`. Campagnes : `scripts/compare_phase4e.py`.
- Livrables : `docs/phase4e/`.

250 tests réussis, dont les 23 HTTP rejoués séparément. Les différences d'attentes anciennes sont documentées. Aucun échec inexpliqué. La qualification native NGINX 1.28.x reste à faire et Playwright manque pour la qualification navigateur. La campagne et les changements Git sont limités à proxy/. Aucun fichier de routeur/, configuration originale, benchmark PDF ou déploiement GitHub n'est affecté.

[Baseline](00_BASELINE.md) · [Analyse normative](01_CIS_NORMATIVE_ANALYSIS.md) · [Matrice](CONTROL_EVIDENCE_MATRIX.csv) · [Causes](02_ROOT_CAUSE_ANALYSIS.md) · [Politique](03_VERDICT_POLICY.md) · [TLS](04_TLS_CORRECTIONS.md) · [Contrôles statiques](05_STATIC_CONTROL_CORRECTIONS.md) · [Normalisation](06_NORMALIZATION_EXTENSIONS.md) · [Contexte métier](07_BUSINESS_CONTEXT.md) · [Tests](08_TEST_PLAN_AND_RESULTS.md) · [Comparaison](BEFORE_AFTER_RESULTS.csv) · [Transitions](VERDICT_TRANSITIONS.csv) · [Limites](REMAINING_LIMITATIONS.md)
