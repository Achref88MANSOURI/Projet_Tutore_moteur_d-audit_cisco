# R10 · Non-régression avant et après réorganisation

## Tests

Les deux exécutions sur la base locale fee11ea ont utilisé routeur/.venv avec Python 3.12.14, les 57 modules routeur et les huit modules proxy. Les projets s’exécutent dans des processus distincts. Quatre lots disjoints divisent la suite routeur. Le premier essai de collecte après déplacement a signalé cinq imports de tests.original_fixtures. Les trois lots correspondants ont été relancés après correction du chemin. Les diagnostics initiaux sont conservés avec le suffixe collection dans private/reorg/after.

|Modules|Réussites avant|Réussites après|Échecs avant et après|Ignorés avant et après|
|---|---:|---:|---:|---:|
|Cisco et communs|564|564|0|1|
|Juniper|403|403|0|0|
|Huawei|553|553|0|0|
|Nokia|163|163|0|0|
|NGINX|261|261|0|0|
|Total|1 944|1 944|0|1|

La [comparaison par identifiant](TEST_COMPARISON.csv) conserve le produit, le module, la classe éventuelle et l’empreinte SHA-256 du paramétrage. Les identifiants complets sont comparés avant masquage et restent dans les journaux privés. Aucun test disparu, ajouté ou nouvellement ignoré. L’unique test ignoré, test_supplied_zip_examples_are_data_not_independent_oracles, dépend de PHASE4_EXEMPLES_RSA_SSH.zip. Les exemples disponibles ne permettent pas de le remplacer.

## Services et navigateurs

Chaque application a réellement été démarrée sur la boucle locale, avec résolution du catalogue, parsing, normalisation et audit. Les réponses comprennent les preuves, besoins, diagnostics, motifs et compteurs exposés. Les six parcours Chrome 159 indépendants ont sélectionné les familles, importé les données et téléchargé les exports. La [table des 60 pièces](SERVICE_COMPARISON.csv) distingue 30 fichiers identiques, 25 équivalents hors métadonnées et cinq ZIP comparés membre par membre. Les 26 téléchargements sont inclus dans ces 60 pièces.

|Chaîne|Configuration de référence|Décisions avant et après par analyse|Exports vérifiés par passage|
|---|---|---:|---:|
|Cisco IOS 15|PRO01 et sept variantes originales, requêtes enrichies|90 + 8 supplémentaires|4|
|Cisco IOS XE 17|xe_17_9.cfg|84|4|
|Junos|enriched.conf avec capture de version dans la requête HTTP|178|4|
|Huawei VRP8|synthetic_basic.cfg|61|5|
|Nokia SR OS|audit_input.json|63|5|
|Proxy NGINX|Exemple weak, backend TTP|40|4|

Les nombres concernent ces entrées et profils. Les autres parcours, dont les observations IOS XE et les entrées incomplètes, sont couverts par les modules pytest correspondants. Les deux points de terminaison catalogue et manifeste du routeur, les pages, les assets du proxy et les quatre démonstrations weak, hardened, override et incomplete ont été vérifiés. Le proxy n’a pas de route manifeste équivalente au routeur. Les téléchargements comprennent JSON, HTML, ZIP pour les routeurs et JSON, HTML, CSV pour le proxy.

Le comparateur privé parity.py vérifie récursivement les valeurs et l’ordre des listes. Les seules différences neutralisées sont les durées, les dates de génération, les identifiants techniques de document et d’opération et les empreintes de transaction qui en dépendent. Les exports HTML sont comparés après neutralisation des champs de temps. Les ZIP sont ouverts, contrôlés et comparés sur leurs noms et le contenu de chaque membre. La liaison entre les identifiants de la politique et des preuves et l’identité des données exportées sont vérifiées séparément.

## Cisco IOS 15

* Les huit requêtes originales enrichies conservent les 720 décisions officielles et les 64 évaluations complémentaires. Les compteurs restent à 87 automatisés et trois manuels. La comparaison porte sur les réponses entières et ne renouvelle pas l’arbitrage normatif des campagnes antérieures.
* Le test test_exhaustive_first_match a exercé les 600 listes déterministes. Les [130 vérifications](CISCO_130.csv) comprennent 128 lignes API et deux constats de conflit D12 et E12 avec revue conservée. Les 13 mutations et les six paires ont été rapprochées.
* Le second pilote navigateur Cisco a vérifié les 12 parcours historiques, 27 transactions, 19 comparaisons directes et les exports intégrés. Le pilote des trois figures et son contrôle des téléchargements ont été rejoués dans un répertoire distinct de la réception initiale.

## Autres campagnes

* Cisco a reconstruit sa matrice de contrôles dans un dossier de travail séparé.
* Juniper J13.2 a rejoué six laboratoires, 85 correspondances d’audit et 92 faits comparables après extension BGP. Les 21 fichiers du corpus et les 125 fichiers Git J13.1 ont passé les contrôles d’identité de ce checkout.
* Huawei V2.0.1 a obtenu 130 attentes conformes sur 130. Les campagnes conservées et leurs anciens fichiers JUnit ont été vérifiés séparément. Les chiffres JUnit historiques affichés par ce pilote ne sont pas ceux de la suite actuelle. Le contrôle H27 confirme les six empreintes de cas. Le programme de mesure a terminé un essai de 100 lignes.
* Les deux lanceurs Python de lots ont traité une configuration de test chacun. Nokia a vérifié 63 identifiants. Les applications et les exports sont qualifiés par leurs résultats, indépendamment des statistiques des archives.

## Dépendances et limites

La résolution hors ligne de requirements.lock avec pip en mode simulation a trouvé ses 24 dépendances dans wheelhouse. Aucune installation effectuée. L’environnement proxy/.venv est absent sur ce poste. Les essais proxy ont utilisé le Python existant du routeur dans des processus dédiés. Les lanceurs PowerShell sont conservés et analysés statiquement. Leur exécution directe n’est pas qualifiée sous la stratégie Restricted de ce poste.

Deux incidents reproduits dans les deux arborescences sont indépendants des chemins. Une copie des sources initiales a été reconstituée à partir des originaux contrôlés par SHA-256 pour cet essai supplémentaire. Le comparateur Juniper J13.1 bloque le LAB-06 sur la comparaison des chemins de preuves après masquage. Le comparateur J13.2 utilise la projection publique et passe les six cas. L’ancien validateur Huawei V2 refuse la présence de la chaîne NOT_VERIFIABLE dans l’ensemble HTML et audit, même si cette étiquette figure dans les libellés de présentation communs. Sa ligne 110 échoue dans les deux exécutions. Les assertions historiques sont intactes. Les journaux legacy-* et replay-* de private/reorg documentent ces résultats. Les conclusions ne valent que pour les campagnes exercées.

## Vérification de l’empreinte IOS XE

Un essai supplémentaire de rangement de catalogue_upstream.json et catalogue_coverage.json après la première passe a changé analysis_revision. Le calcul xe17_analysis_revision inclut récursivement les JSON de templates. Ces deux fichiers sont revenus dans routeur/templates avec leurs octets d’origine. La révision a retrouvé sa valeur de référence. Ce champ n’a jamais été neutralisé dans le comparateur. Le dernier rejeu intégral des interfaces vers une sortie neuve est rapproché de la référence dans [la comparaison finale](FINAL_SERVICE_COMPARISON.csv). Sur les 60 pièces, 28 sont identiques, 27 concordent hors métadonnées et les cinq ZIP sont équivalents membre par membre. Les empreintes de la première passe sont conservées dans SERVICE_COMPARISON.csv. Les exports de l’essai intermédiaire restent privés dans le dossier de rejeu interfaces-jdrirje3.

Le contrôle des 1 950 empreintes du manifeste de la réception IOS 15 antérieure a donné 1 950 concordances après déplacement. La validation de l’identité des fichiers complète les essais fonctionnels. Aucun déploiement ni aucune installation sur un système vierge n’a été réalisé.
