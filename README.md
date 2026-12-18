# Audit de configurations réseau

Le dépôt analyse des configurations fournies localement. Le projet [routeur](routeur/) prend en charge Cisco IOS 15, Cisco IOS XE 17, Juniper Junos, Huawei VRP8 et Nokia SR OS. Le projet [proxy](proxy/) traite NGINX. Chaque application relie le parsing, la normalisation, les observations disponibles et l’audit aux preuves et aux exports. Une analyse statique ne garantit pas le comportement d’un équipement réel.

## Installation et lancement

Exécuter les commandes PowerShell depuis la racine avec Python 3.12. Les commandes d’installation sont à utiliser pour initialiser un environnement neuf. Le routeur dispose de ses roues locales dans `routeur/wheelhouse`.

```powershell
.\routeur\setup.ps1
.\routeur\run_ui.ps1
```

L’interface routeur écoute sur [127.0.0.1:8000](http://127.0.0.1:8000). Pour lancer NGINX dans une autre console, utiliser son environnement dédié.

```powershell
py -3.12 -m venv proxy/.venv
.\proxy\.venv\Scripts\python.exe -m pip install -r proxy/requirements-dev.txt
.\proxy\run_ui.ps1
```

L’interface proxy écoute sur [127.0.0.1:8001](http://127.0.0.1:8001). Si PowerShell bloque les scripts, les points d’entrée Python sont `routeur/webapp.py` et `proxy/webapp.py`, à lancer avec l’interpréteur du produit. Les options CLI sont accessibles avec `routeur/cli.py --help`, `routeur/audit_cli.py --help` et, depuis proxy, `python -m nginx_proxy --help`.

## Vérification

```powershell
$py = ".\routeur\.venv\Scripts\python.exe"
& $py resources/tools/run_tests.py routeur
& .\proxy\.venv\Scripts\python.exe resources/tools/run_tests.py proxy
& $py resources/tools/run_tests.py juniper
```

Les suites utilisent des interpréteurs séparés. Les autres sélections sont `cisco`, `huawei` et `nokia`. La commande `all` convient à un environnement de test qui possède les dépendances des deux produits.

## Ressources

[Le guide des ressources](resources/README.md) recense les tests, corpus, rapports et campagnes. Conserver `resources/nginx/corpus/audit/` avec le proxy pour ses quatre exemples web. Les catalogues du moteur se trouvent dans les packages produits. Les données de travail privées restent exclues de Git. Voir le [rapport de migration](resources/manifests/CLEANUP_REPORT.md).
