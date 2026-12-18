# Audit Huawei V1.1

Depuis la racine du dépôt.

```powershell
.\.venv\Scripts\python.exe routeur\audit_cli.py config.cfg --output resultat --os-family huawei_vrp8 --benchmark huawei-netengine-v1.1
.\.venv\Scripts\python.exe run_huawei_batch.py --input test-huwei --output huawei_batch_results
```

Le résultat individuel est un ZIP contenant `normalized.json`, `audit.json` et `report.html`. Le répertoire de sortie individuel doit être nouveau. Le batch crée un répertoire et un ZIP horodatés. Le script PowerShell transmet les mêmes options au batch Python.

```python
from huawei.audit_v1 import analyze_configuration

result = analyze_configuration(text)
print(result.audit.counts)
```

Utiliser `revision.requirement`, `revision.classification` et `revision.boundary` pour interpréter le verdict. En cas d’exigence contextuelle, les faits normalisés restent accessibles par la clé et les lignes figurant dans le résultat.

Pour un audit historique avec politique approuvée, sélectionner `--benchmark huawei-netengine-v1.0 --huawei-policy profil.json`.
