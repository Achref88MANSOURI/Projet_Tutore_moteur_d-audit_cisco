# Corpus de validation NGINX — 810 scénarios de laboratoire

**Important :** 810 configurations originales synthétiques, pas 810 captures de production. La compatibilité cible NGINX 1.28.x est visée, non vérifiée nativement. Aucune prétention de conformité CIS.

## Contenu
- `configs/`: 810 fichiers complets monofichiers, 10 architectures × 81 combinaisons (transport, durcissement, journalisation et limites de trafic). Les adresses sont de laboratoire, les certificats et les répertoires sont des références à provisionner.
- `manifest.csv`: identité, paramètres et SHA-256 de chaque fichier.
- `validation.csv`: résultat nginx -t, nombre de faits, directives inconnues, diagnostics et distribution des verdicts du moteur Phase 3 par fichier.
- `validation_summary.json`: synthèse de la campagne effectivement exécutée.
- `generate.py`: génération déterministe.
- `validate.py`: validation native de **ces seuls fichiers synthétiques** et mapping optionnel via le projet Phase 3. Linux, nginx, openssl et compte www-data requis. Les chemins et certificats sont adaptés dans un répertoire temporaire. Aucun service démarré.
- `collect_public.py`: collecteur de fichiers publics distinct du corpus synthétique. Non exécuté contre GitHub dans cet environnement. Nécessite GitHub CLI `gh` authentifié, accès internet et quotas. N'exécute aucune configuration publique. Le nombre collecté peut être inférieur à l'objectif. La licence de dépôt est un filtre préliminaire, pas une garantie de droits sur chaque fichier.

## Reproduction
Depuis Linux (avec les dépendances Python du projet installées) :

```sh
python generate.py
python validate.py --project /chemin/vers/nginx-proxy-normalizer --backend python-reference
```
Pour tester TTP, installer les dépendances du projet et choisir `--backend ttp`. TTP n'a pas été testé dans cette campagne.

## Collecte publique (sur votre PC)
```powershell
gh auth login
python collect_public.py --target 810 --output public_unreviewed
```
Les sources récupérées sont des **candidats**, parfois des fragments. Vérifier individuellement la version (Dockerfile, documentation, export nginx -V associé), la complétude des includes, les droits de réutilisation et l'absence de secrets. Ne pas lancer nginx -t sur les configurations non fiables sur l'hôte : utiliser un environnement isolé, sans accès réseau ni secrets. Ne pas déduire qu'un fichier publié est effectivement déployé.

Sources méthodologiques et pistes publiques :
- https://github.com/califio/ngxray (collecte GitHub et extraction de configurations)
- https://github.com/nginx/nginx (configuration officielle, tags de version)
- https://github.com/nginx/nginx-tests (tests officiels, pas captures de production)
- https://github.com/nginx-proxy/nginx-proxy (génération de reverse proxies Docker)
- https://github.com/vercel/next.js/discussions/82785 (exemple utilisateur)
- https://github.com/nginx/nginx/issues/778 (exemple utilisateur)
- https://github.com/nginx/nginx/issues/817 (exemple utilisateur)

Aucun contenu public tiers n'est inclus dans ce ZIP. Les scénarios sont originaux, et le collecteur est livré séparément. La campagne de mapping utilise le code Phase 3 non modifié et le backend Python de référence. Les verdicts ne sont pas comparés à une vérité terrain indépendante.
