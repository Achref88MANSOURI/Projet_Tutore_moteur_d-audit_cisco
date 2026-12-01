# Phase 3 — Config Studio NGINX

## Référence et périmètre

Interface inspirée du fichier `web/index.html` et du README du dépôt Cisco, consultés sur la branche `main` :
https://github.com/Achref88MANSOURI/Projet_Tutore_moteur_d-audit_cisco/blob/main/web/index.html

Même design clair vert/gris, organisation verticale, import, visualisation code/arbre, KPIs, filtres, preuves détaillées, contrôles en revue et exports. Adaptation NGINX : formats fichier, dossier virtuel et dump `nginx -T`, version déclarée, complétude, backend explicite, profil Proxy L1 ou cumulatif L1+L2, verdict statique séparé. Pas de collecte de commandes show (spécifique Cisco) ni de collecte opérationnelle NGINX ; pas de score global. Pas de stockage des sessions. Aucun changement au moteur ou aux templates de la Phase 2.

## Exécution Windows

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe webapp.py --port 8001
```

Ouvrir http://127.0.0.1:8001/ (pas localhost : contrôle strict Host). Port 8001 par défaut pour éviter un conflit avec Cisco. Alternative : ` .\run_ui.ps1 ` (port configurable avec `-Port`). Arrêter avec Ctrl+C.

En cas d'absence de TTP, sélectionner explicitement Python de référence. Aucun repli silencieux. Pour le laboratoire : cliquer Faible, Durcie, Surcharges ou Incomplète, puis Analyser. La version et la complétude préremplies pour ces exemples sont déclaratives. Pour un fichier réel, renseigner la version connue et déclarer la complétude uniquement si justifiée. Pour un export nginx -T, importer uniquement stdout, avec les marqueurs de fichiers. Pour un dossier, sélectionner le dossier correspondant au répertoire racine virtuel (par défaut /etc/nginx), pas le parent. Seuls les fichiers non cachés .conf/.cfg/.txt/.types/.inc ou sans extension sont retenus ; ne sélectionner qu'un dossier de configurations autorisées et assainies. Un fichier inclus manquant n'est pas lu sur l'hôte.

## API

- GET `/api/health` : disponibilité de TTP.
- GET `/api/catalog` : 40 entrées Proxy.
- GET `/api/example/{weak|hardened|override|incomplete}` : exemples intégrés.
- POST `/api/analyze` : normalisation + audit. POST `/api/normalize` : normalisation seule.
- Corps JSON : `configuration` (texte), `format` (`file`/`dump`/`bundle`), `root` (chemin POSIX virtuel), `files` (mapping chemins absolus -> texte pour bundle), `backend`, `version`, `completeness`, `level` (1/2). Pour bundle, fournir files à la place de configuration. Réponse `{normalized, audit}` ou `{normalized}`.

Le serveur n'écoute que sur 127.0.0.1, contrôle Host/Origin, ne permet pas d'accès arbitraire aux fichiers, impose des limites et lance le moteur dans un sous-processus avec délai maximal de 45 s. Les erreurs ne réaffichent pas le texte brut. CSP et affichage textContent ; les exports HTML échappent les valeurs. CSV : protection des cellules susceptibles d'être des formules. Aucun upload n'est enregistré par le serveur. Le masquage de secrets hérité de la Phase 2 reste incomplet : les exports doivent être relus avant partage. Ce serveur de développement n'est pas conçu pour une exposition réseau ou multi-utilisateur hostile.

## Validation effectuée

- Baseline Phase 2 : 115 réussites, 7 ignorés (TTP absent).
- Suite Phase 3 : voir `UI_TEST_RESULTS.txt` (tests d'API, profil, formats, erreurs et sécurité locale, plus historique).
- `node --check web/app.js` : syntaxe JavaScript.
- Tentative Chromium/Playwright : navigation refusée par la politique de navigateur (`net::ERR_BLOCKED_BY_ADMINISTRATOR`). Aucun test visuel ou interaction navigateur n'est revendiqué comme réussi. Le script `scripts/check_ui_browser.py` est fourni pour exécution indépendante.
- TTP non installé dans l'environnement : tentative pip sans distribution disponible. Pas de validation TTP ni Windows native.

Pour reproduire le test navigateur sur un PC autorisé (optionnel) :

```powershell
.\.venv\Scripts\python.exe -m pip install playwright
.\.venv\Scripts\python.exe -m playwright install chromium
.\.venv\Scripts\python.exe scripts/check_ui_browser.py
```

Le script démarre une instance locale sur un port libre, sélectionne Python de référence, vérifie les cas faible/incomplet, les 40/36 contrôles, les filtres, les preuves, les exports, les trois formats et une syntaxe invalide. Il produit `outputs/ui-preview.png` si le navigateur autorise la navigation. Script non validé intégralement dans cet environnement.
