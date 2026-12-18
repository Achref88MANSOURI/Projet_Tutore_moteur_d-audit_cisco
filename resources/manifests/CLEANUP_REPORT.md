# Réception de la réorganisation multiconstructeur

**ACCEPTED_WITH_DOCUMENTED_LIMITATIONS** · 18 décembre 2026 · base locale `fee11ea327a6c4ac8c583065959ad669a271d8ec`

## A. Bilan

|Mesure|Valeur|
|---|---:|
|Fichiers de départ, hors administration Git|44 096|
|Dossiers inventoriés|7 981|
|Fichiers déplacés|31 968|
|Dossiers transférés, descendants compris|6 580|
|Fichiers transférés sous resources|31 961|
|Volume initial de ces ressources, hors nouveaux essais et manifestes|2 166 386 197 octets, soit 2,17 Go|
|Données extraites vers la production|7|
|Fichiers produits, démarrage et installation|370, dont 332 routeur et 38 proxy|
|Fichiers existants adaptés|57, dont 50 déplacés et sept sur place|
|Déplacements de fichiers à empreinte identique|31 918|

Les comptes ne confondent pas les chemins transférés avec les nouveaux pilotes, guides, journaux et copies de tests. L’ancien README est préservé intégralement sous documentation/README.initial.md. Le nouveau README de racine est une création. Les 17 fichiers de configuration de développement de départ, les environnements et les caches hors périmètre de déplacement sont exclus du compte produit.

[Inventaire local](REPOSITORY_INVENTORY.csv) et [carte locale des déplacements](MIGRATION_MAP.csv) incluent les ressources ignorées. Ils sont exclus de Git. La [table des chemins suivis](TRACKED_PATHS.csv) est réutilisable sans les entrées privées. Le dossier temporaire vide _juniper_cli_ observé durant la référence a été libéré par le test qui l'avait créé. Il est tracé et exclu du décompte des dossiers transférés. Aucun fichier historique perdu ou remplacé. Les 1 950 empreintes de la réception IOS 15 initiale restent conformes, ainsi que le ZIP de réception dont le SHA-256 est `2aecc70ecd4d89c9b883130e09d5e88d61c33fa25600444764e9d9921ffd6efa`.

## B. Architecture

Voir [l’arborescence à trois niveaux](FINAL_REPOSITORY_TREE.md) et le [guide de rejeu](../README.md). Les deux applications sont indépendantes. Les tests, outils et archives sont classés par usage puis par constructeur. Les groupes de résultats restent séparés par campagne. L’outil de mesure Huawei et le calcul de couverture réservé aux tests ont quitté le moteur. Les CSV de travail Cisco et le verrou de lecture PDF sont dans les ressources. Les inventaires catalogue_upstream.json et catalogue_coverage.json sont restés en production après vérification de leur rôle dans l’empreinte IOS XE. Les modèles actifs, les schémas, les manifestes utilisés, les templates TTP et les roues hors ligne restent dans les produits.

## C. Dépendances

Les [dépendances d’exécution](RUNTIME_DEPENDENCIES.csv) sont inventoriées par chemin. Les sept fichiers suivants ont conservé exactement leurs octets.

|Origine|Destination et fichier|
|---|---|
|routeur/docs/juniper|routeur/juniper/data/CIS_CONTROL_MATRIX.json|
|Huawei_Audit_Control_Catalog_V1|routeur/huawei/data/audit_v1/CONTROL_CATALOG.json|
|Même dossier|routeur/huawei/data/audit_v1/POLICY_PARAMETERS.json|
|Même dossier|routeur/huawei/data/audit_v1/COMMAND_INVENTORY.json|
|Huawei_Audit_Control_Catalog_V1_1|routeur/huawei/data/audit_v1_1/CONTROL_CATALOG.json|
|Huawei_Audit_Control_Catalog_V2|routeur/huawei/data/audit_v2/CONTROL_CATALOG.json|
|Même dossier|routeur/huawei/data/audit_v2/HUAWEI_DEFAULTS_REGISTRY.json|

Les changements de production se limitent à la résolution des chemins de juniper/catalog.py, huawei/audit_v1/catalogue.py, huawei/audit_v2/catalogue.py et proxy/webapp.py. La liste blanche des démonstrations reste intacte. Les quatre configurations NGINX restent nécessaires à la fonction exemple, dans resources/nginx/corpus/audit. Les catalogues Cisco, Nokia et NGINX restent chargés localement. Aucun changement des règles de décision, des contrats, des oracles ou des configurations.

## D. Validation

[Référence avant déplacement](BASELINE_REPORT.md) et [protocole avec résultats par famille](NON_REGRESSION_REPORT.md). Chaque état donne 1 683 succès routeur, 261 succès proxy, aucun échec et un test ignoré. Les 1 945 identifiants ont le même statut. Les six chaînes et leurs exports ont été vérifiés dans les serveurs réels. Aucun écart fonctionnel inexpliqué sur les pièces comparées. Les trois figures Cisco ont également été régénérées sur une copie de travail.

## E. Réserves

* Le ZIP facultatif RSA/SSH manque dans les deux états. Les campagnes étendues Cisco requièrent les données privées locales et le corpus métier voisin.
* Les pilotes Juniper J13.1 et Huawei V2 présentent chacun une incompatibilité historique, reproduite sur les sources des deux états. Les campagnes J13.2 et Huawei V2.0.1 passent. Voir les diagnostics dans le rapport de non-régression.
* Le répertoire tmp de racine conserve uniquement le chemin menant à l’environnement virtuel de l’instantané j132-baseline. Les deux environnements principaux et le Python auxiliaire de proxy/.phase4-tools restent en place. Les scripts et rapports historiques de ce dernier dossier ont rejoint private/proxy. Les caches locaux ne sont pas publiés.
* Installation hors ligne vérifiée en simulation. Aucun système neuf provisionné. Les commandes Python ont servi à lancer les applications sur ce poste. Le proxy ne possède pas encore son propre environnement local.
* Les anciens documents, matrices et archives restent datés et conservent leurs anciens noms de fichiers. La carte de migration et les commandes actuelles remplacent ces chemins pour tout nouveau rejeu. Les anciens pilotes qui produisent des fichiers dans leur propre dossier doivent être exécutés via le lanceur isolé.

## F. Décision et conservation

Les résultats autorisent la réception avec ces limites. Le contrôle Git des 31 968 chemins déplacés a retrouvé les 2 961 sources suivies sous des destinations non ignorées. Les 28 516 fichiers locaux auparavant ignorés et les 491 fichiers Nokia auparavant non suivis restent exclus de la publication. La modification préalable du lanceur Huawei est conservée avec ses seules adaptations de chemin. Les changements ne sont ni indexés, ni commités, ni envoyés. L’état Git présente donc les anciens chemins comme supprimés et les nouvelles destinations comme non suivies. Les deux ensembles font partie de la même migration.
