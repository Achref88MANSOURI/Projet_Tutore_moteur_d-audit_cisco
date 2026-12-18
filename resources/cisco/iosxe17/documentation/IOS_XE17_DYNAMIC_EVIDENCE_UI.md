# Phase 6 — Audit enrichi dynamique IOS XE 17

Le workspace était propre au démarrage sur `b25806906ad7f917d7827361cf605dc54d21bd66`. Le rapport précédent documentait un rapprochement Python facultatif. Le dispatch, les requêtes et la validation HTTP empêchaient encore les captures dans le parcours XE. L’interface dépendait de la présence d’un lot opérationnel pour afficher les besoins.

## Parcours et qualification

1. L’analyse initiale prend la sortie non filtrée de `show running-config all` et retourne le rapport configuré, le JSON normalisé et les besoins structurés. Elle fonctionne sans capture complémentaire.
2. L’actualisation envoie le fichier original et les captures TXT conservées en mémoire. Le worker reconstitue les preuves dans une nouvelle opération scellée. Le client peut fournir du texte brut et ses métadonnées de capture. Les faits calculés au préalable et le contexte métier XE sont refusés.
3. Le résolveur et le générateur de besoins partagent les mêmes lacunes. Le catalogue indique les champs reconnus, les champs utilisés, la destination de la preuve et les limites existantes. Les besoins concernent uniquement les contrôles en revue et les commandes utilisables. Le générateur regroupe les contrôles par cible, tient compte des captures existantes et limite les propositions aux emplacements disponibles.
4. Les résolutions exigent une configuration scellée avec nom et version couverts, un `show version` concordant et une identité compatible pour chaque capture utilisée. Une version compatible seule ne suffit pas. Les horodatages différents de commandes distinctes n’empêchent plus le rapprochement. Une capture rejetée, des sorties contradictoires du même type et les divergences entre sources restent signalées. Le regroupement des fichiers ne démontre pas leur fraîcheur ni leur simultanéité.
5. Le parent HTTP vérifie le registre, l’identité de l’opération, les liens entre captures et constats, le périmètre 84/51/33 et la qualification run-all. Il compare aussi le rapport configuré au rapport actualisé. Le normalisé et les preuves de configuration sont conservés.

## Commandes et décisions

| Commandes | Contrôles et conditions |
| --- | --- |
| `show version` | Prérequis commun quand une preuve opérationnelle utile est attendue. Vérifie la cohérence de la plateforme et du nom issu de la configuration avec la capture. |
| `show ip ssh` | 2.1.1.1.4 · Un délai de 1 à 60 secondes sur SSH actif peut conclure. De 61 à 120 secondes, le seuil demeure une ambiguïté. 2.1.1.1.5 · Compare les tentatives au maximum de 3. 2.1.1.2 · Constat technique séparé sur la version, contrôle manuel. |
| `show crypto key mypubkey rsa` | 2.1.1.1.3 · Taille décodée d’une clé générale unique correspondant à la sélection configurée. L’usage effectif reste à confirmer. Contrôle manuel et aucune sélection automatique d’une autre clé. |
| `show snmp community`, `show snmp group`, `show snmp user` | 1.5.2–1.5.3 · Un témoin actif de catégorie interdite peut suffire à constater l’écart. Un PASS par absence exige un inventaire qualifié complet. 1.5.9 · Vérifie la confidentialité des groupes SNMPv3 actifs. 1.5.10 · Constat technique manuel à partir du chiffrement observé. Les catégories et pseudonymes préservent le masquage. |
| `show line`, `show line N` | 1.2.6 et 1.2.8 · Délais AUX et VTY à partir des identifiants absolus observés. La confrontation aux plages configurées respecte leurs identifiants relatifs. Le PASS global exige un inventaire complet et des délais qualifiés pour toutes les lignes concernées. Une absence d’AUX qualifiée peut écarter 1.2.3 et 1.2.6. Le type console est reconnu et 1.2.7 reste en revue pour ambiguïté normative. |
| `show ip http server status`, `show ip http server secure status` | 1.1.5, 1.2.9 et 1.2.10 · Activation, méthode, connexions et délai. Les deux services explicitement désactivés dans une même capture peuvent satisfaire ces contrôles. L’observation AAA exige une liste et des dépendances qualifiées dans la configuration pour conclure. |
| `show logging` | 2.2.3 et 2.2.5 · Compare les états et niveaux de console et de trap. Le niveau trap debugging reste soumis à l’arbitrage du benchmark. Le parseur ne qualifie pas l’inventaire des destinations de journalisation. |
| `show ntp associations` | 2.3.2 · Association joignable à un serveur IP configuré, identifié hors adresse du routeur et hors VRF. L’authentification NTP et les clés restent à vérifier séparément. |
| Autres projections | `show snmp` et `show cdp` permettent un constat manuel d’état si fournis. Les hôtes et moteurs SNMP, le détail IP d’interface, l’aperçu ACL et WebAuth restent des données de revue. Les captures d’interface ne qualifient pas leur rôle dans la topologie. Le registre n’expose aucun adaptateur EIGRP. |

Les trois contrôles topologiques 3.1.4, 3.2.1 et 3.2.2 restent en revue. Les exceptions métier potentielles restent distinctes des violations techniques constatées. L’interface regroupe ces motifs hors des cartes d’import et ne demande aucun questionnaire XE. Un format accepté qui ne contient pas le champ recherché ne provoque pas de demande en boucle. Une disposition encore nécessaire sur plus de 16 captures peut rester non concluante avec le lot autorisé.

Les seuils et classifications utilisés ont été relus dans le PDF local du CIS v2.2.2. Pour les formats et paramètres, voir [Cisco, SSH XE](https://www.cisco.com/c/en/us/td/docs/routers/ncs5xx/ncs520/configuration/guide/sec-usr-ssh/17-1-1/b-sec-ur-ssh-xe-17-1-1-ncs520.pdf#page=23), [Cisco, paramètres HTTP](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/https/command/nm-https-cr-book/nm-https-cr-cl-sh.html) et [Cisco, associations NTP](https://www.cisco.com/c/en/us/support/docs/technical-details/220303-verify-ntp-status-with-the-show-ntp-asso.html).

## Interface et exports

Les cartes XE affichent la commande, la copie, les contrôles, les champs, le motif, l’état et les diagnostics. Le remplacement et le retrait sont possibles. L’interface signale les captures modifiées tant que le dernier rapport réussi ne les inclut pas. Un changement de fichier ou de système invalide les rapports, annule les requêtes côté navigateur et vide les captures. L’écart de verdict et les constats techniques sont visibles dans le détail et dans les exports. Le JSON distingue le rapport configuré et le lot opérationnel. HTML et CSV incluent la comparaison pour le rapport actualisé. Les paramètres métier et les formats d’export historiques d’IOS 15 sont conservés.

## Fichiers

- Ajouté · `show_parsers/xe17_needs.py`.
- Audit et résolution · `audit/catalog/xe17_loader.py`, `audit/cis.py`, `audit/configuration_facts.py`, `audit/models.py`, `audit/resolvers/xe17_local.py`, `audit/rules/xe17.py`.
- Entrée, scellement et API · `cis_operation.py`, `xe17_local_operation.py`, `schemas/operational_evidence_v1.py`, `show_parsers/xe17_inputs.py`, `show_parsers/transaction.py`, `web_analysis.py`, `webapp.py`.
- Interface et mémoire · `web/index.html`, `docs/DEVELOPMENT_STATE.md`.

## Contrôles techniques et validation manuelle

- Compilation de 14 modules Python, imports, modèles Pydantic, signatures et registres vérifiés sous `.venv`. Le catalogue XE, sa matrice et les 84 identifiants concordent. Le schéma RouterContractV1 généré correspond au schéma publié. Syntaxe JavaScript et `git diff --check` réussis.
- Serveur réel en HTTP 200 pour l’interface, la santé et les catalogues et manifestes IOS 15 et XE. Deux requêtes de raccordement sur le même fichier existant `tests/fixtures/iosxe17/xe_17_6.cfg` donnent HTTP 200 en configuration seule et en mode enrichi sans capture. Elles vérifient le périmètre 84/51/33, les besoins initiaux, l’identité de l’opération et la forme des exports.
- Le worker final a été revérifié avec le même fichier et les deux modes sans capture. Le modèle de requête refuse les preuves préconstruites et le contexte métier envoyé pour XE.
- Aucun fichier Cisco ni sortie show n’a été créé. Aucun verdict ni rapprochement avec une capture show réelle n’a été validé. Le parcours interactif et les téléchargements dans le navigateur restent à vérifier.

Depuis la racine, lancer `.\.venv\Scripts\python.exe webapp.py`, puis ouvrir `http://127.0.0.1:8000`. Choisir IOS XE 17 et analyser une sortie réelle de `show running-config all`. Vérifier les besoins, importer les seules captures proposées en conservant l’invite, puis actualiser. Comparer les rapports configuré et actualisé, vérifier les exports, puis remplacer ou retirer une capture pour vérifier l’état affiché et le recalcul.
