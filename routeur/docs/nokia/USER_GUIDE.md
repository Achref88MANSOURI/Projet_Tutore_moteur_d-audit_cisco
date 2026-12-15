# Utiliser Nokia SR OS 25.7

Depuis `routeur/`, dans l’environnement Python du projet, exécutez les commandes suivantes avec un JSON détaillé dont la racine est `nokia-conf:configure`.

```powershell
python cli.py tests/nokia_fixtures/audit_input.json --os-family nokia_sros --output tmp/nokia-normalized
python audit_cli.py tests/nokia_fixtures/audit_input.json --os-family nokia_sros --benchmark DISA_NOKIA_SR_OS_25X_V1R1 --output tmp/nokia-audit
```

La première commande écrit `normalized.json`. La seconde crée un nouveau répertoire avec une archive contenant `normalized.json`, `audit.json` et `report.html`. Les commandes natives `python -m nokia` et `python -m nokia.audit` restent utilisables.

En Python, appelez `nokia.operation.analyze_file(path)` ou `analyze_configuration(json_text_or_bytes)`. Le résultat expose `.normalized`, `.audit`, `.catalogue` et `.as_dict()`.

Lancez `python webapp.py` et ouvrez `http://127.0.0.1:8000`. Sélectionnez **Nokia SR OS 25.7 — DISA STIG V1R1**, importez le fichier JSON et cliquez sur **Analyser la configuration**. Les filtres agissent sur les prédicats. Ouvrez un résultat pour lire ses preuves et la remédiation de référence. Les boutons de téléchargement fournissent le JSON normalisé, le rapport JSON, le HTML et le ZIP.

Pour HTTP, utilisez `POST /api/normalize` ou `POST /api/analyze` avec `Content-Type: application/json`. Envoyez `os_family: "nokia_sros"` et `configuration` contenant le texte JSON natif. Le benchmark facultatif est `DISA_NOKIA_SR_OS_25X_V1R1` et le mode est `configuration_only`. La réponse d’analyse contient `normalized`, `audit` et `html`, utilisables directement comme exports. Les GET `/api/catalog?benchmark=DISA_NOKIA_SR_OS_25X_V1R1` et `/api/manifest?benchmark=DISA_NOKIA_SR_OS_25X_V1R1` décrivent respectivement les exigences et les prédicats.
