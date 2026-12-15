# Auditer un fichier Huawei

Le profil par défaut est `huawei-netengine-v2.0`. L’entrée est le texte intégral de `display current-configuration include-default`. Le périmètre du référentiel est NetEngine 8000 M4/M8/M14 sous VRP8 V800R023C00SPC500. Le programme ne vérifie ni l’identité de l’équipement ni l’intégralité physique de la capture. Aucune métadonnée ni politique externe à fournir.

## PowerShell à la racine du dépôt

Pour une configuration, choisir un répertoire de sortie neuf.

```powershell
.\.venv\Scripts\python.exe .\routeur\audit_cli.py .\capture.cfg --output .\resultat-huawei --os-family huawei_vrp8 --benchmark huawei-netengine-v2.0
```

Pour tous les fichiers `*.cfg` de `test-huwei` et de ses sous-dossiers, utiliser la commande suivante.

```powershell
.\.venv\Scripts\python.exe .\run_huawei_batch.py
```

Pour ne traiter que les dix déploiements, utiliser cette variante.

```powershell
.\.venv\Scripts\python.exe .\run_huawei_batch.py --input ".\test-huwei\Huawei_R023_Deployment_Corpus_10\configs" --output ".\huawei_batch_results"
```

Le lanceur `.\run_huawei_batch.ps1` délègue à Python si les scripts locaux sont autorisés. La politique Windows de cette session empêche son exécution directe. La commande Python fonctionne dans le même terminal.

## Résultats

La CLI écrit une archive `Audit_*.zip`. Le batch crée un dossier horodaté et son ZIP, avec `summary.json` et `summary.csv`. Voir sous `results` le journal `execution.json`, le ZIP de production et ses trois membres.

- `normalized.json` contient les déclarations, les références et les valeurs résolues. Chercher `semantic_resolution` et `inherited_facts`.
- `audit.json` contient les constats par objet, les preuves, les mesures et `technical_errors`. Vérifier `profile.benchmark` et `metrics.without_verdict`.
- `report.html` peut être consulté hors ligne. Déplier le contrôle pour rapprocher les lignes, l’origine et la valeur attendue. Une valeur native n’a pas de ligne source.

Une exécution réussie indique que le traitement et l’export ont abouti. Consulter séparément les non-conformités et les erreurs. Les rapports contiennent des identités et des adresses réseau même après occultation des secrets. Les conserver localement avec les mêmes précautions que la capture.

## API et interface

Depuis `routeur` ou avec ce dossier dans le chemin Python, appeler l’opération publique.

```python
from pathlib import Path
from huawei import analyze_configuration

operation = analyze_configuration(Path("capture.cfg").read_text(encoding="utf-8-sig"))
print(operation.audit.profile["benchmark"], operation.audit.counts)
print(operation.audit.metrics, operation.audit.technical_errors)
```

Lancer `.\.venv\Scripts\python.exe .\routeur\webapp.py` puis ouvrir [Config Studio local](http://127.0.0.1:8000/). Sélectionner **Huawei NetEngine 8000 — V2.0**, charger le fichier et lancer l’analyse. Le serveur reçoit la configuration brute par `POST /api/analyze` avec `os_family=huawei_vrp8` et le champ `configuration`. Le seul benchmark Huawei admis par ce parcours Web est V2. Le traitement serveur reconstruit les preuves. Les trois exports proviennent de la même opération.

Les identifiants historiques `huawei-netengine-v1.0` et `huawei-netengine-v1.1` restent sélectionnables explicitement par CLI, batch et API Python. Un fichier `--policy` du batch sélectionne le parcours V1.0 historique si le benchmark est omis. Les imports directs de `huawei.audit_v1` restent historiques.

Pour les tests et les prérequis du rejeu, voir le [rapport de régression](REGRESSION_REPORT.md).
