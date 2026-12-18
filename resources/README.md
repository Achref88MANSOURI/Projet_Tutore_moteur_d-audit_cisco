# Guide des ressources

Les chemins ci-dessous partent de `resources/`. Le [plan de migration](manifests/TRACKED_PATHS.csv) permet de retrouver les anciens noms suivis. Les rapports datés et les archives conservent leurs liens et empreintes historiques. Utiliser les chemins et les commandes de ce guide pour les nouveaux essais.

|Famille|Ressources principales|
|---|---|
|[Cisco IOS 15](cisco/ios15/)|[Réception v4](cisco/ios15/documentation/final_consolidation/MASTER_CONSOLIDATION_REPORT.md), [politique contextuelle](cisco/ios15/documentation/contextual_policy/), démonstration, références CSV et campagne Cisco_Contextual_Audit_results|
|[Cisco IOS XE 17](cisco/iosxe17/)|Rapports de consolidation, démonstration et trois packages d’intégration conservés séparément|
|[Cisco commun](cisco/)|Les templates et les deux inventaires JSON de l’empreinte d’analyse XE restent dans routeur/templates.|
|[Huawei](huawei/)|Deux corpus dont H27, rapports et lots, validation FINAL_VALIDATION et V2_0_1, outils de mesure, cinq packages historiques. Les six JSON actifs sont sous routeur/huawei/data.|
|[Juniper](juniper/)|Référence locale à diffusion restreinte, documentation, corpus Junos_6_tests et J14, résultats J13 et J13.2. La matrice active est sous routeur/juniper/data.|
|[Nokia](nokia/)|Corpus 02_adapted, référence indépendante Nokia_Audit_V1_1, documentation et séries de résultats séparées par date|
|[NGINX](nginx/)|Documentation, exemples, scripts et corpus audit, synthetic et validation-810. Les quatre démonstrations web utilisent directement corpus/audit.|
|[Tests routeur](tests/routeur/) et [tests proxy](tests/proxy/)|Modules pytest, données de test, oracles et pilotes associés|
|[Documentation transversale](documentation/)|Ancien README, documents proxy et routeur, preuves opérationnelles, rapports et schémas de restitution|
|[Codex](codex/)|Mission historique SHOW. Les AGENTS.md et profils actifs restent dans le dépôt à leurs emplacements de découverte.|
|[Outils](tools/)|Lanceurs, mesures et verrou des dépendances d’analyse documentaire|
|[Manifestes](manifests/)|[État initial](manifests/BASELINE_REPORT.md), [dépendances](manifests/RUNTIME_DEPENDENCIES.csv), [comparaison](manifests/NON_REGRESSION_REPORT.md), [arborescence](manifests/FINAL_REPOSITORY_TREE.md) et [réception](manifests/CLEANUP_REPORT.md)|

## Commandes depuis la racine

```powershell
$py = ".\routeur\.venv\Scripts\python.exe"
& $py resources/tools/run_tests.py routeur
& $py resources/tools/run_tests.py proxy
& $py resources/tools/run_tests.py cisco
& $py resources/tools/run_tests.py huawei
& $py resources/tools/run_tests.py juniper
& $py resources/tools/run_tests.py nokia
& $py resources/tools/run_tests.py ios15-api
& $py resources/tools/run_tests.py ios15-browser
& $py resources/tools/run_tests.py interfaces
```

Les tests de constructeur sont sélectionnés par nom de module. La sélection Cisco inclut les modules communs. Pour un test précis, se placer dans le dossier du produit et lancer `python -m pytest -q --tb=short ../resources/tests/routeur/test_ios15_final.py` en remplaçant le chemin pour le proxy. Les deux webapp.py doivent être importés dans des processus différents. Les campagnes navigateur requièrent Node, Playwright accessible à Node via sa résolution habituelle ou NODE_PATH, et Chrome installé. L’interpréteur des campagnes croisées doit réunir les dépendances des deux projets.

Les originaux facultatifs de Cisco peuvent être indiqués par CISCO_FIXTURES. La campagne IOS 15 utilise le corpus voisin `../IOS15_VALIDATION_METIER_5_CAS/cas` depuis la racine du dépôt et les entrées privées sous `resources/private/tmp/ios15-consolidation` et `ios15-policy`. La commande interfaces charge aussi les huit requêtes conservées sous `resources/private/tmp/ios15-final-consolidation/pro_after`. Les scripts génèrent de nouveaux résultats dans le dossier privé et affichent son emplacement. La procédure des trois figures de la réception Cisco est décrite plus bas.

## Rejouer les campagnes

```powershell
& $py resources/tools/replay.py cisco
& $py resources/tools/replay.py juniper
& $py resources/tools/replay.py huawei
& $py resources/tools/run_huawei_batch.py
& $py resources/tools/run_nokia_batch.py
& $py resources/huawei/validation/benchmark.py --sizes 100 --repeats 1
& $py resources/tests/routeur/huawei_fixtures/h27/verify_corpus.py
```

Les anciens pilotes écrivent leurs rapports à côté de leurs entrées. Le lanceur replay.py leur prépare une copie isolée sous `private/runs` avec l’arborescence qu’ils attendent. Aucun oracle de cette copie n’est chargé par le produit en exploitation. La commande cisco construit la matrice. Les campagnes Juniper J13.2 et Huawei V2.0.1 emploient les scripts fournis, avec leurs références Git ou résultats privés requis. Les variantes `juniper-j131` et `huawei-v2` permettent de reproduire les incompatibilités historiques détaillées dans la réception. Ne pas exécuter directement dans une archive un pilote qui écrit ses résultats à côté de son code.

Les batchs Huawei et Nokia acceptent aussi des entrées explicites via `--input` ou `--input-dir`. Leurs sorties par défaut sont privées. Le contrôle H27 vérifie l’intégrité des six cas. Les assertions de parsing sont dans les tests Huawei.

## Accès local et conservation

* Le dossier ignoré `private/tmp` contient les campagnes antérieures, les archives de réception et les trois figures sous `ios15-final-consolidation/figtest`. Les données des dossiers initiaux outputs, test, routeur/tmp, proxy/outputs et des campagnes privées J14 sont regroupées sous `private` avec leur nom d’origine.
* Les résultats locaux non publiés de Nokia et les entrées privées vMX restent exclus de Git à côté de leurs campagnes. Ne pas publier de configurations, d’archives privées ou de documents CIS.
* Les fichiers complets `manifests/REPOSITORY_INVENTORY.csv` et `manifests/MIGRATION_MAP.csv` sont locaux, car ils répertorient aussi des chemins privés. La table TRACKED_PATHS.csv couvre les anciens fichiers suivis.
* Les preuves de migration se trouvent dans `private/reorg`. Les deux dossiers before et after séparent les journaux, les réponses et les exports. Les fichiers d’origine des scripts ayant nécessité une adaptation sont conservés dans previous.

## Reproduire les figures Cisco

Depuis la racine, avec le même environnement que pour les tests navigateur, exécuter `& $py resources/tools/run_tests.py figures`. La commande crée un dossier frère neuf de l’archive sous `private/tmp`, copie les pilotes et les références du navigateur puis lance une seule fois chaque étape. Les trois PNG et les requêtes originales y restent privés. Le rejeu requiert aussi `private/tmp/figures_ios15_travail` et le corpus PRO voisin. Cette commande remplace les anciens chemins imprimés dans la réception v4, dont les deux appels consécutifs vers la même sortie auraient provoqué une collision.
