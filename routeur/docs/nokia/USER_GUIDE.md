# Utiliser Nokia SR OS 25.7

L’audit V1.4 évalue le fichier fourni sous l’hypothèse d’une configuration complète SR OS 25.7. Vérifiez cette hypothèse avant d’interpréter un FAIL pour configuration absente. Le rapport expose la provenance des valeurs résolues et la raison des revues. [Contrat d’entrée](INPUT_CONTRACT_V1_3.md) · [Limites](LIMITATIONS.md)

Depuis `routeur/`, dans l’environnement Python du projet, exécutez les commandes suivantes avec un JSON détaillé dont la racine est `nokia-conf:configure`.

```powershell
python cli.py tests/nokia_fixtures/audit_input.json --os-family nokia_sros --output tmp/nokia-normalized
python audit_cli.py tests/nokia_fixtures/audit_input.json --os-family nokia_sros --benchmark DISA_NOKIA_SR_OS_25X_V1R1 --output tmp/nokia-audit
```

La première commande écrit `normalized.json`. La seconde crée un nouveau répertoire avec une archive contenant `normalized.json`, `audit.json` et `report.html`. Les commandes natives `python -m nokia` et `python -m nokia.audit` restent utilisables.

En Python, appelez `nokia.operation.analyze_file(path)` ou `analyze_configuration(json_text_or_bytes)`. Le résultat expose `.normalized`, `.audit`, `.catalogue` et `.as_dict()`.

Lancez `python webapp.py` et ouvrez `http://127.0.0.1:8000`. Sélectionnez **Nokia SR OS 25.7 — DISA STIG V1R1**, importez le fichier JSON et cliquez sur **Analyser la configuration**. Les filtres agissent sur les prédicats. Ouvrez un résultat pour lire ses preuves et la remédiation de référence. Les boutons de téléchargement fournissent le JSON normalisé, le rapport JSON, le HTML et le ZIP.

Pour HTTP, utilisez `POST /api/normalize` ou `POST /api/analyze` avec `Content-Type: application/json`. Envoyez `os_family: "nokia_sros"` et `configuration` contenant le texte JSON natif. Le benchmark facultatif est `DISA_NOKIA_SR_OS_25X_V1R1` et le mode est `configuration_only`. La réponse d’analyse contient `normalized`, `audit` et `html`, utilisables directement comme exports. Les GET `/api/catalog?benchmark=DISA_NOKIA_SR_OS_25X_V1R1` et `/api/manifest?benchmark=DISA_NOKIA_SR_OS_25X_V1R1` décrivent respectivement les exigences et les prédicats.

Le catalogue fournit les 132 exigences dans `controls` et les quatre entrées de durcissement local dans `local_controls`. Le manifest agrège les 50 prédicats actifs. Le rapport associe chacun à sa source dans `control_source` et indique les compteurs par source dans `summary_by_source`. Le filtre **Durcissement local** du dashboard sélectionne les contrôles `NOK-HARD-*`.
