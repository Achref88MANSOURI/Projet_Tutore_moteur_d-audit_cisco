# Rejouer la réception IOS 15

PowerShell depuis la racine du dépôt Windows. Le dossier local tmp/ios15-policy contient les preuves privées de cette réception. Les dossiers de sortie doivent être nouveaux pour éviter l'écrasement. Les exemples utilisent les outils déjà disponibles.

```powershell
$root = (Get-Location).Path
$d = "$root/tmp/ios15-policy"
$py = "$root/routeur/.venv/Scripts/python.exe"
$env:PYTHONPATH = "$root/routeur"
$env:PYTHONUTF8 = '1'
$env:PYTHONDONTWRITEBYTECODE = '1'
$env:NODE_PATH = "$HOME/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules"
Set-Location routeur
& $py -m pytest -q --tb=short -p no:cacheprovider tests/test_ios15_policy.py tests/test_ios15_policy_acl.py
```

Les commandes des rejeux finaux lancées sur des serveurs distincts ont été les suivantes. Utiliser d'autres noms de sortie pour un nouveau rejeu.

```powershell
& $py tests/ios15_policy_acceptance.py --out "$d/receipt-api" --mode api
& $py tests/ios15_policy_acceptance.py --out "$d/receipt-ui" --mode browser
```

Le mode par défaut exécute les deux campagnes. Pour utiliser un serveur local de confiance déjà lancé, ajouter par exemple `--url http://127.0.0.1:8123` avec le port réel. Le script vérifie sa disponibilité, enregistre les requêtes et réponses, contrôle les oracles, rejoue les parcours Chrome, vérifie les exports et produit summary.json. Une exception ou une assertion fait échouer la commande. Les tests nécessitent Python sans optimisation, la venv du projet, Node, Playwright et le canal Chrome installé. Les serveurs dédiés sont arrêtés en fin d'exécution.

## Entrées privées

* tests/ios15_policy_cases.py et tests/ios15_policy_oracle.json sont autonomes pour les données synthétiques. Le fichier cis.json de P0 constitue la référence indépendante du nouveau calcul pour les contrôles officiels. Si ce fichier manque, le pilote effectue une requête témoin sans politique à chaque entrée valide. Ce mode ne remplace pas une baseline avant modification.
* Depuis routeur, le navigateur utilise ../../IOS15_VALIDATION_METIER_5_CAS/cas. Les trois LAB sont sous ../tmp/ios15-consolidation/pack/campaigns. Les trois requêtes historiques supplémentaires sont relues dans ../tmp/ios15-policy/before/test_results/p2. Vérifier leurs chemins et empreintes dans CORPUS_COVERAGE_MATRIX.csv. Ces ressources ne sont pas redistribuées.
* Le rejeu historique local utilise les scripts de ../../multivendor_integration_diagnostic/scripts, les références de ../tmp/ios15-orch, les références LAB A–F du répertoire de téléchargements et les pilotes des deux packs ci-dessus. Commandes effectivement exécutées avant les changements et au jalon final, respectivement `& $py "$d/block.py" before` et `& $py "$d/balance.py"` suivi de `& $py "$d/final_block.py" after`. Après correction de l'export, le même pilote équilibré a été relancé avec un répertoire de sortie distinct par `& $py "$d/replay.py" replay`. Ne pas rejouer la création de before sur le code modifié. Le répartiteur équilibre quatre lots par les durées mesurées. Les fichiers *.run.json conservent les arguments détaillés et les codes retour. Les archives sont référencées, sans modification des originaux.
* Pour le contrôle final des résultats et des empreintes sur cette machine, le pilote local `& $py "$d/block.py" P8` puis `& $py "$d/receipt.py"` relit les preuves, exige la stabilité des versions et des tests, et produit les matrices. Le manifeste SHA-256 exclut son propre fichier. Aucune configuration réelle ni sortie show ne doit être publiée.
