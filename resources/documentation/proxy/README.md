# NGINX Proxy Config Normalizer — Phase 2 : normalisation et audit statique

Projet tutoré SUP’COM — Audit et analyse de configuration de routeurs, proxies et SD-WAN.
Dépôt local autonome, sans dépendance au moteur Cisco et sans écriture GitHub.

## État courant — Phases 4A, 4B et 4C

**810/810 configurations synthétiques traitées avec TTP, 810 contrats et audits,
222 tests réussis.** Incertitudes ciblées, héritages qualifiés par module, défauts
documentés distincts des faits et audit par dépendance. Le contrat 1.0 reçoit des
champs additifs ; anciens JSON lisibles, anciens lecteurs stricts à mettre à jour.
Aucun fallback TTP. Voir [le rapport final](docs/phase4/FINAL_REPORT.md).

Les documents des phases 1–3 conservent l'historique de leurs validations initiales.
NGINX natif 1.28.x non disponible ; navigateur bloqué faute de Playwright.
Une réussite de parsing n'est pas une certification CIS opérationnelle.

## Objectif et périmètre

Transformer des configurations NGINX HTTP reverse proxy en faits structurés, contextualisés et traçables, puis en JSON `ProxyContractV1`. Préparer l'audit du CIS NGINX Benchmark v3.1.0 (édition DEU/GER, 19/10/2026), profil Proxy L1 + L2, NGINX 1.28.x sous Linux/systemd (référence du benchmark : 1.28.0, RHEL 9.0). Les 40 recommandations de ce profil sont manuelles dans le PDF : la phase 2 ajoute une évaluation statique, sans prétendre certifier la conformité opérationnelle. La version fournie en CLI est déclarative, non vérifiée.

## Installation Windows (PowerShell)

Python 3.11 ou ultérieur recommandé. Les tests livrés ont été exécutés sous Python 3.13.5 et Pydantic 2.13.5. Installation en ligne requise pour TTP.

```powershell
cd nginx-proxy-normalizer
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m nginx_proxy corpus/synthetic/multifile --format bundle --backend ttp --version 1.28.0 --completeness complete --output outputs/normalized.json
```

Le moteur TTP est sélectionné par défaut. S'il est absent ou si ses captures ne correspondent pas à l'inventaire, le programme échoue explicitement (aucun basculement automatique). TTP 0.10.1 a été qualifié sur le corpus synthétique en Phase 4 ; voir docs/phase4/TEST_RESULTS.md.

Mode de référence Python, explicitement distinct de TTP (Pydantic seul nécessaire) :

```powershell
.\.venv\Scripts\python.exe -m nginx_proxy corpus/synthetic/multifile --format bundle --backend python-reference --completeness complete --output outputs/reference.json
```

Sous Linux, remplacer `.\.venv\Scripts\python.exe` par `./.venv/bin/python`. Les scripts ne lancent pas NGINX et ne modifient aucun serveur.

## Entrées

- `--format file` : un fichier texte, seul. Les includes absents restent non résolus.
- `--format bundle` : répertoire contenant uniquement les fichiers de configuration texte fournis par l'auditeur. Les chemins relatifs sont projetés sous le répertoire virtuel du `--root` (par défaut `/etc/nginx/nginx.conf`). Les inclusions absolues hors de ce répertoire ne sont pas récupérées sur l'hôte.
- `--format dump` : sortie stdout de `nginx -T` avec ses marqueurs de fichiers. Sur la machine autorisée, capturer par exemple `sudo nginx -T > nginx-dump.txt` ; stderr est séparé. Le parseur ne lance pas cette commande. Ne pas partager de configurations sensibles.

`--completeness complete` indique une déclaration de l'auditeur, pas une preuve indépendante. Valeur par défaut `unknown`. Un fichier fourni n'est pas une preuve de la configuration utilisée par les workers.

## Architecture

```text
fichiers .conf / nginx -T
       ↓
syntax.py : inventaire lexical, arborescence, position, includes virtuels
       ↓
extraction.py + templates/*.ttp : reconnaissance par domaine
       ↓
engine.py : conversion métier, unités, références, héritages limités
       ↓
models.py : ProxyContractV1 / Pydantic
       ↓
JSON (CLI)
```

TTP travaille sur un flux canonique de directives délimitées par le tokenizer Python. Les arguments sont sérialisés en JSON et encodés en base64 pour conserver les espaces, guillemets et caractères spéciaux sans ambiguïté dans les captures. TTP reconnaît les directives connues et extrait leur identifiant et leurs arguments transportés. Python fait la reconnaissance syntaxique structurelle et l'interprétation métier. Ce n'est donc pas un parseur purement TTP : le mode Python de référence permet de mesurer séparément la fidélité de la capture TTP. Aucun résultat de benchmark de performance n'est revendiqué.

## Contrat

- `scopes` : blocs et relations parent/enfant, ordre et provenance.
- `facts` : directives reconnues, domaine, arguments, source, état, et propriétés typées pour un sous-ensemble (booléens, durée en ms, taille en octets, écoute réseau, destinations et en-têtes).
- `effective` : références vers les faits explicites ou hérités pour les groupes d'héritage implémentés. Une liste locale remplace la liste parente pour les familles sélectionnées ; `allow`/`deny` forment une famille ordonnée commune.
- `unknown`, `diagnostics`, `includes` : lacunes et résolution dans les fichiers fournis. Les directives inconnues ne sont pas supprimées silencieusement ; leurs arguments ne sont pas exportés.
- Les états `unknown`/`unresolved` ne sont ni `false` ni des verdicts d'audit. Les valeurs par défaut ne sont pas inventées. `audit_ready` reste toujours `false`.

## Contenu

`nginx_proxy/` : moteur et dix templates ; `schemas/` : JSON Schema publié ; `corpus/` : quatre scénarios synthétiques et sources publiques ; `tests/` : tests unitaires ; `examples/` : sorties réellement générées avec Python de référence ; `docs/` : décisions, cartographie CIS et validation.

## Limites à traiter avant un audit opérationnel

Le lexer n'est pas le parseur natif NGINX et ne valide ni toutes les syntaxes, ni la légalité de chaque contexte ou argument, ni les modules chargés. Les faits sont observationnels, pas une validation de l'exécution. Résolution des includes bornée aux fichiers fournis, ordre lexical des globs ; aucune authentification des captures. Les blocs dynamiques, `stream`, `mail`, `if`, `map`, les règles de sélection de locations, l'héritage exhaustif des modules et les valeurs par défaut spécifiques à la version ne sont pas qualifiés. Les directives reconnues ne sont pas toutes typées. L'héritage HTTP est une projection partielle, non une simulation NGINX. Une lacune rend prudemment la projection non résolue. La protection des secrets est partielle : ne traiter que des entrées préalablement assainies. Les chemins, noms, URI et arguments peuvent contenir des informations sensibles ; les sorties JSON restent sensibles. Les certificats, permissions Linux, comptes, état du service et tests HTTP/TLS exigent des preuves séparées. Ne pas considérer le nombre de directives reconnues comme un taux de conformité ou de précision.

Aucun PDF CIS ni texte intégral du référentiel n'est redistribué. Les identifiants de contrôles et les besoins de données sont une cartographie de conception à valider, non un catalogue officiel certifié.


## Phase 2 — audit de configuration

Le module `nginx_proxy.audit` reçoit **exclusivement** le contrat normalisé, jamais la CLI brute. La phase 2 conservait le normaliseur et ses dix templates initiaux ; la phase 4 apporte les évolutions ciblées documentées ci-dessus. Le champ historique `audit_ready: false` signifie que le contrat n'est pas une preuve d'audit opérationnel.

### Utilisation (PowerShell)

```powershell
.\.venv\Scripts\python.exe -m nginx_proxy corpus/audit/weak.conf --backend ttp --version 1.28.0 --completeness complete --output outputs/normalized.json
.\.venv\Scripts\python.exe -m nginx_proxy.audit outputs/normalized.json --level 2 --output outputs/audit.json
```

Pour reproduire les tests effectivement exécutés dans l'environnement de livraison, remplacer `--backend ttp` par `--backend python-reference`. Pour auditer un JSON déjà généré, exécuter uniquement la deuxième commande. `--level 1` sélectionne 36 recommandations ; `--level 2` inclut les 40 (L1 + L2). Le code retour 0 indique la génération correcte du rapport, pas la conformité ; 2 indique une entrée ou sortie invalide.

API Python :

```python
from nginx_proxy.audit import audit_normalized
report = audit_normalized(normalized_json, level=2)
```

Le rapport contient `summary`, `static_summary`, `controls`, des identifiants CIS, les pages de référence, les résultats par contexte, la provenance (identifiants de faits, directives, fichiers, lignes) et des recommandations de suivi rédigées pour le projet. Les valeurs brutes ne sont pas recopiées dans les preuves du rapport. `PASS` signifie uniquement que le critère statique borné est satisfait. `FAIL` indique une non-conformité statique à vérifier sur la cible (y compris exceptions éventuelles). `NEEDS_REVIEW` indique une preuve absente ou un contexte non résolu. `NOT_APPLICABLE` est utilisé pour les paramètres DH dans le cas TLS 1.3 exclusif. Tous les contrôles conservent la classification CIS `Manual` ; aucun score de conformité globale n'est calculé.

Le champ `static_status` distingue les indices techniques observés de la conclusion `status` : une vérification de paramètres satisfaisante peut rester `NEEDS_REVIEW` si une preuve système, fonctionnelle ou métier est indispensable. Les résultats sont conditionnés par la déclaration de version 1.28.x et de complétude, la résolution des includes, l'absence de diagnostics/directives inconnues et le périmètre HTTP reverse proxy simple. Une entrée hors périmètre peut rendre l'intégralité des contrôles non conclusifs. Ce choix conservateur limite les faux positifs de conformité au prix d'une couverture réduite.

`docs/AUDIT_VALIDATION.md` documente les limites, la couverture et les résultats. Les fichiers `examples/audit/*.audit.json` sont des rapports réellement produits sur les fixtures synthétiques. Les certificats de test natif sont temporaires et ne sont pas inclus.

## Phase 3 — Interface web Config Studio (NGINX)

L'interface locale reprend l'organisation du dashboard Cisco. Elle utilise les moteurs existants, sans modification du parsing, de la normalisation ou de l'audit. Importer un fichier, coller un export `nginx -T` (stdout) ou sélectionner un dossier de fichiers de configuration. Les résultats comprennent le JSON normalisé (code/arbre), les compteurs et filtres CIS, le détail des preuves, les contrôles restant en revue et les exports JSON, CSV et HTML.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe webapp.py --port 8001
```

Ouvrir http://127.0.0.1:8001/ (Cisco peut rester sur le port 8000). Arrêter avec Ctrl+C. En cas d'absence de TTP, sélectionner explicitement le backend Python de référence dans l'interface. Les résultats ne sont pas une certification CIS. Voir [UI_VALIDATION.md](docs/UI_VALIDATION.md) pour les limites, l'API et les tests reproductibles. L'interface n'a pas encore été validée visuellement dans Chromium : politique locale bloquant la navigation.
