# Baseline reproduite — 1 décembre 2026

Périmètre exclusif `proxy/`, état Git initial propre. Aucun fichier `routeur/` modifié.
Lecture préalable : README, docs/VALIDATION.md, AUDIT_VALIDATION.md, UI_VALIDATION.md,
Rapport_Parsing_Normalisation_NGINX.md, corpus/validation-810/README.md et résultats historiques.

Le corpus local contient les 810 configurations synthétiques attendues. Le manifest
est vérifié avant chaque lecture. Git les a extraites en CRLF : leurs SHA-256 bruts
diffèrent des empreintes LF du manifest. Le script vérifie aussi l'empreinte après
conversion CRLF→LF en mémoire, sans modifier aucun original. Les deux empreintes
et cette différence sont consignées par fichier.

La campagne TTP historique a été retrouvée en lecture seule dans
`../../nginx-corpus-810/results_complete/summary.json` : 567 OK, 162 avec limitations,
81 erreurs, 729 contrats et audits ; distributions finales 945 PASS, 3771 FAIL,
24309 NEEDS_REVIEW, 135 NOT_APPLICABLE. Les résultats locaux reproduits sont identiques.
Les 81 erreurs sont des captures dupliquées du domaine network, pas une exception
sur les arguments grpc_pass. Les inconnues sont proxy_cache_valid (81), default
(81) et [data-token] (81) dans les map WebSocket.

## Exécution

Python absent du PATH. Le venv historique pointe vers un interpréteur absent.
Runtime officiel Python embarqué 3.12.10 installé uniquement dans `.phase4-tools/`
(ignoré par Git), avec lecture des dépendances déjà présentes du venv historique :
TTP 0.10.1, Pydantic 2.14.4, pytest 9.2.0. Aucune installation système modifiée.

```powershell
$env:PYTHONUTF8='1'
& .phase4-tools/python/python.exe -X utf8 -m pytest -q --basetemp=.phase4-tools/pytest-baseline-utf8
& .phase4-tools/python/python.exe scripts/qualify_phase4.py --stage baseline
```

**145 tests réussis, aucun ignoré**. Voir baseline_UTF8_PYTEST.txt.
Premier essai : répertoire temporaire pytest inaccessible ; basetemp local utilisé.
Second essai sans UTF-8 : 135 réussites, 10 échecs (lectures JSON et erreurs HTTP
en cp1252). Rejoués avec UTF-8 : tous réussissent sans modifier le produit ni les tests.
Les journaux d'essais sont conservés, les échecs expliqués ne sont pas masqués.

729/729 contrats obtenus sont égaux au backend Python (hors champ backend).
Cette égalité et la validation Pydantic ne sont pas une preuve sémantique indépendante.
Le corpus n'est pas un corpus indépendant de production et sa validité native
1.28.x n'est pas prouvée. NGINX absent du PATH, WSL non installé. Aucun nginx -t
exécuté, aucun fichier référencé par une configuration ouvert sur l'hôte.

Le PDF CIS exact n'est pas présent dans le dépôt ni les pièces jointes recherchées.
Le site CIS confirme l'édition 3.1.0 DEU/GER ; cette page ne fournit pas le texte
des règles. Toute exigence non vérifiable dans le texte exact sera signalée.
