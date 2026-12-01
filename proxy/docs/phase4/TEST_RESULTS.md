# Tests exécutés

Windows, Python officiel embarqué 3.12.10, TTP 0.10.1, Pydantic 2.14.4,
pytest 9.2.0. PYTHONUTF8=1 et basetemp dans proxy/. Runtime ignoré par Git ;
dépendances historiques lues sans modifier leur venv ni l'installation système.

| Étape | Tests réussis | Échecs inexpliqués | Ignorés | Corpus TTP | Parité |
|---|---:|---:|---:|---:|---:|
| Baseline | 145 | 0 | 0 | 729/810 | 729/729 obtenus |
| 4A | 161 | 0 | 0 | 810/810 | 810/810 |
| 4B | 177 | 0 | 0 | 810/810 | 810/810 |
| Final 4C | 222 | 0 | 0 | 810/810 | 810/810 |

Baseline : accès au dossier pytest système refusé, résolu par basetemp local.
Sans UTF-8, 10 échecs d'encodage ; tous repassent avec UTF-8 sans correctif produit.
4A : attente historique map inconnue remplacée par l'oracle de ses entrées.
4B : réconciliation error_log avec main initialement refusée, corrigée.
4C : attente de 40 REVIEW pour un target dynamique remplacée par les attentes
indépendantes du délai core et de l'identité upstream. Les journaux intermédiaires
sont conservés ; aucune régression inexpliquée ne subsiste.

## Couverture réelle

Capture littérale http2/http3, 81 routes gRPC et 81 tuples cache vérifiés par attentes
manuelles ; données map/geo/types, contextes invalides, ordre/répétitions/provenance,
includes multiples, erreurs sans payload sensible, héritages par module, défauts,
surcharges, virtual hosts, schéma, huit JSON historiques, intégrité et mutations.
La parité et Pydantic ne remplacent pas ces oracles sémantiques bornés.

**HTTP : 23 réussites**, aussi incluses dans les 222, à ne pas additionner.
Exécution séparée dans HTTP_TESTS.txt : formats file/bundle/nginx-T, profils 36/40,
API, erreurs et protections locales existantes.

**Navigateur : bloqué avant lancement**, ModuleNotFoundError: playwright.
Commande distincte exécutée : scripts/check_ui_browser.py ; voir BROWSER_TEST.txt.
Aucun succès visuel, interaction ou export navigateur revendiqué. Interface inchangée.

**NGINX natif : non exécuté.** Binaire absent du PATH et des emplacements runtime/
corpus recherchés ; WSL non installé. Les anciens essais 1.26.3 ne valident pas
1.28.x. Aucune configuration utilisateur exécutée, aucun service démarré.

compileall sur nginx_proxy et les deux scripts Phase 4 : succès.
node --check web/app.js : succès. git diff --check : succès.
Aucun test de charge, négociation, certificat/clé, permissions Linux, module
dynamique, preuve de compilation ou collecte opérationnelle.

## Reproduction avec Python installé

```powershell
$env:PYTHONUTF8='1'
python -m pip install -r requirements-dev.txt
python -m pytest -q --basetemp=outputs/pytest-phase4
python scripts/qualify_phase4.py --stage 4C
python scripts/summarize_phase4.py
python -m pytest tests/test_webapp.py -q --basetemp=outputs/pytest-http
python scripts/check_ui_browser.py
```

La dernière commande nécessite Playwright et son navigateur installés séparément.
`--stage` nomme une campagne, il ne restaure pas un ancien code : reproduire une
baseline historique exige le checkout initial distinct. summarize_phase4 lit les
quatre campagnes conservées et vérifie les empreintes identiques. Les scripts
Phase 4 n'exécutent pas NGINX et ne modifient aucune configuration originale.
