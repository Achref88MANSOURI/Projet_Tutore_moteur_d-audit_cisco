# Audit contextualisé Cisco IOS 15 · rapport de référence

## 1. Historique de la méthodologie

La chaîne de traitement Cisco séparait déjà les faits configurés des observations importées. Une première extension a ajouté les déclarations SNMP et la classification des interfaces pour 1.5.1, 1.5.7 et 3.1.4. Les registres RC01–RC15 et RC16–RC28 conservent les décisions de consolidation et de gestion des contradictions. Le nouveau travail part de la référence locale suivante.

# P0 · référence mesurée

HEAD 76f0f6401e2d7ec024f8a318d24e4ef81926003c, branche main. Fichier Huawei et sorties Nokia préexistants conservés. Python 3.12.14 de routeur/.venv, TTP 0.10.1, Pydantic 2.14.1. Serveur de référence PID 18656, 127.0.0.1 port 54363. Versions, empreintes et état initial dans tmp/ios15-policy/before.json et before/manifests. Quatre lots disjoints de fichiers pytest, 1592 réussites, 4 échecs, 5 tests ignorés (before/test_results/junit.json). Les exceptions sont identifiées individuellement dans NON_REGRESSION_REPORT.md.

Les huit parcours PRO ont reproduit 121/121 statuts, 118/118 applicabilités notées et 15/15 comparaisons. Les campagnes P1 et P2 ont retourné respectivement 45 et 224 assertions réussies avec un indicateur diagnostique en P2. Les entrées PRO03 et PRO04 sont chacune identiques dans leurs deux variantes pour le fichier de configuration. La topologie ou les observations changent. PRO05 change de configuration. Le corpus d'agence ne dispose pas d'une destination activée. Une configuration synthétique indépendante complète donc les cas métier pour tester l'ordre des filtres et l'isolation causale.

Les sources originales et la dernière archive sont indexées dans CORPUS_COVERAGE_MATRIX.csv. Les variantes indépendantes sont définies dans tests/ios15_policy_cases.py et tests/ios15_policy_oracle.json. Leurs empreintes sont figées dans frozen.json avant toute modification du moteur. cis.json enregistre à part les sorties historiques sans politique sur les requêtes dédupliquées, y compris le refus du snapshot périmé. Ces sorties contrôlent uniquement la stabilité des verdicts historiques.

## 2. Justification

Une ACL présente et une destination configurée répondent à des questions de structure. Les adresses de gestion autorisées, les réseaux internes et les notifications attendues dépendent du déploiement. Le protocole compare deux politiques sans modifier le texte ni les preuves, afin de mesurer cette contribution séparément.

## 3. Étude normative


Source locale consultée intégralement pour ces rubriques, CIS Cisco IOS 15 Benchmark v4.1.1, fichier de tmp/ios15-consolidation/pack/reference. Pagination imprimée. Les deux derniers contrôles conservent la décision humaine. Les comparaisons métier sont des constats supplémentaires.

|ID|Titre CIS|Page et classement|Audit du benchmark et limite du constat ajouté|
|---|---|---|---|
|1.2.4|Create 'access-list' for use with 'line vty'|40 L1 Automated|show ip access-list, vérifier les origines de gestion, contenu de toutes les listes référencées|
|1.2.5|Set 'access-class' for 'line vty'|42 L1 Automated|show run section vty, vérifier chaque plage et la liaison entrante. La cohérence CIS de la liste reste vérifiée séparément|
|1.5.5|Set the ACL for each 'snmp-server community'|77 L1 Automated|show run include snmp-server community, vérifier chaque association de communauté|
|1.5.6|Create an 'access-list' for use with SNMP|79 L1 Automated|show ip access-list, confronter les permissions aux gestionnaires approuvés, distinguer les principaux v3|
|1.5.7|Set 'snmp-server host' when using SNMP|81 L1 Automated|show run include snmp-server, présence si notifications requises. Approbation de chaque adresse en supplément|
|1.5.8|Set 'snmp-server enable traps snmp'|83 L1 Automated|même extrait, activation et catégories demandées si pertinentes|
|3.2.1|Set 'ip access-list extended' to Forbid Private Source Addresses from External Networks|158–159 L2 Manual|show ip access-list, examiner les sources internes et réservées, l'ordre et les exceptions|
|3.2.2|Set inbound 'ip access-group' on the External Interface|160 L2 Manual|show run section interface, vérifier l'entrée des frontières déclarées|

Pour 3.2.1, le constat retient comme socle conservateur les plages de l'exemple de remédiation p.159 (0/8, 10/8, 127/8, 169.254/16, 172.16/12, 192.0.2/24, 192.168/16, 224/3). Ce choix technique explicite ne transforme pas l'exemple en nouvelle obligation CIS. Ajouter les réseaux internes déclarés. Les exceptions et l'examen du moindre privilège restent humains.

### Références de plateforme

* [Cisco IOS 15S, IP Access List Overview, IP Access List Process et Wildcard Masks](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/sec_data_acl/configuration/15-s/sec-data-acl-15-s-book/sec-access-list-ov.html). Première correspondance, refus implicite en fin de liste effective, masque bit à bit. Les ACL standard portent sur la source. Exiger une liste IPv4 étendue pour le contenu frontalier. Une wildcard discontinue n'est pas un préfixe.
* [IOS 15SY, Controlling Access to a Virtual Terminal Line, Restrictions](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/sec_data_acl/configuration/15-sy/sec-data-acl-15-sy-book/sec-cntrl-acc-vtl.pdf#page=1). Restreindre la qualification VTY aux numéros standard. La seule chaîne de version 15 ne qualifie pas toutes les images nommées.
* [IOS 15S, Creating or Modifying Access Control for an SNMP Community](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/snmp/configuration/15-s/snmp-15-s-book/nm-snmp-snmpv1.html). Distinguer la vue MIB de l'ACL des gestionnaires.
* [IOS 15S, SNMP Version 3, Configuring SNMP Version 3](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/snmp/configuration/15-s/snmp-15-s-book/nm-snmp-snmpv3.html). Les options access existent au groupe et à l'utilisateur. Sans preuve de priorité, identité et exhaustivité, ne déduire ni union ni intersection.
* [IOS 15.0S, Configuring SNMP Support, Configuring the Router to Send SNMP Notifications](https://www.cisco.com/en/US/docs/ios-xml/ios/snmp/configuration/15-0s/nm-snmp-cfg-snmp-support.html). Hôte traps ou informs, port, catégories et commande globale sont distincts. Évaluer l'activation déclarée, sans garantie de transport ni de réception.

## 4. Architecture initiale

La transaction historique produit le contrat normalisé unique, un audit configuré selon le profil, la qualification des observations et les besoins. Le catalogue IOS 15 comprend 90 contrôles dont 87 Automated et 3 Manual en mode enrichi. Le mode configuration seule en conserve 88. Les contrôles manuels ne changent pas de classification.

## 5. Architecture finale


Le chemin initial reliait inventaire, parsing TTP, RouterContractV1, preuves scellées, résolveurs de configuration et d'observations, puis rapport CIS et besoins historiques. Un verdict de présence d'ACL ne répondait pas à la question des adresses autorisées par l'organisation. La topologie et les réponses SNMP devaient pouvoir garder leur sens initial.

```mermaid
flowchart LR
  A[Configuration locale] --> B[Normalisation unique]
  B --> C[Contrat V1 et faits scellés]
  V[Captures brutes] --> D[Transaction IOS]
  T[Contexte lié au snapshot] --> D
  C --> D
  D --> E[Rapport CIS et besoins]
  A --> F[Qualification des lacunes]
  C --> F
  F --> G[Évaluation supplémentaire]
  D --> G
  E --> G
  P[Politique optionnelle] --> G
  G --> H[Validation publique]
  E --> H
  H --> I[Tableau de bord et exports]
```

* `web_analysis.validate_request` accepte la politique sur IOS enrichi. `SecurityPolicy.bind` contrôle le SHA-256 de la configuration après retrait du BOM. `show_parsers.transaction.bind_context` vérifie le rattachement des interfaces et fixe le snapshot. Une sélection de rôles et de risques est conservée. La décision uRPF conserve ses critères propres. La frontière peut inclure une interface déclarée arrêtée ou sans adresse locale.
* `web_analysis.analyze_request` et `cis_operation.analyze` appellent `analyze_transaction` puis le producteur commun `audit.ios15_policy.produce`. Le document déjà validé reste dans sa transaction. Aucun parsing TTP supplémentaire. La vérification de l'empreinte privée précède l'exploitation de la couverture. Le résolveur de plateforme et les conflits qualifiés du moteur historique servent de veto. Une capture rejetée ne sert jamais à prouver un PASS.
* `parser.policy_coverage.qualify` inspecte les frontières de blocs de `inventory`, y compris la distinction entre liaisons v4 et v6, négations et suffixes de destinataire. Le contrôle reçoit des indicateurs et des références, sans CLI. Le schéma V1 et les templates sont inchangés. Cette passe conservatrice n'est pas un interpréteur de sessions de configuration.
* `audit.resolvers.policy_scope.border` croise noms, entrée, sortie, projection des associations, provenance et unicité de définition. `resolve` isole l'IPv4. `audit.resolvers.acl_policy.compare` calcule l'ensemble des permissions sur un domaine qualifié. `sources`, `destinations` et `notifications` adaptent ces faits au consommateur. Le calcul est limité à la configuration fournie. L'identité des utilisateurs, la livraison et les droits MIB restent séparés.
* `audit.ios15_policy.evaluate` produit la projection canonique. Le modèle TechnicalResult d'une fiche officielle ne porte pas tout le contexte, les besoins indépendants et les contre-exemples. Une projection sœur évite deux évaluations du même constat. Les deux contrôles Manual restent dans le rapport initial. `validate_ios_needs` reste inchangé.
* `webapp.analyze` isole le producteur. `validate_public_response` et `audit.ios15_policy.verify` vérifient les identités, le benchmark, l'opération et le document, puis recalculent les résultats et les besoins depuis la requête serveur et la réponse du processus autorisé. Les chemins sont déréférencés. Le condensat d'intégrité est un contrôle de cohérence, sans authentification. La confiance repose sur la transaction locale, les validations et la provenance du processus enfant. Les DTO publics réimportés ne sont pas des preuves scellées.

### Interface et exports

Dans `web/index.html`, `policyInput` collecte les cinq familles, `renderClassification` utilise la même carte des interfaces et `changed` invalide les données d'un autre équipement. `markCapturesDirty` retire les décisions visibles et suspend les téléchargements. `runNormalize` compare le numéro de version et le numéro de requête avant de publier le résultat. Les champs sont verrouillés pendant l'évaluation. `policyHTML` sert à la fois aux fiches et au rapport autonome. `auditJson` ajoute contextual_policy et security_context aux téléchargements JSON d'audit et de preuves. Le rapport officiel de l'API garde sa structure. Le ZIP reprend les quatre fichiers et la date de la dernière réponse réussie. Le JSON normalisé reste identique.

### Besoins

Un besoin contient evaluation_id, kind, reason, field, prerequisite, capture et resolution. Les familles context, conflict, boundary et manual sont séparées. Le type capture reste disponible. Aucune commande supplémentaire ne prouve à elle seule les approbations de l'organisation ni la compatibilité des ACL nommées. Le mécanisme historique conserve la collecte show et réutilise les imports liés à la session. Les besoins indépendants de contexte subsistent en présence d'un conflit. Une revue manuelle des contrôles 3.2.x reste requise même si le constat technique est positif.

## 6. Modèle de contexte

security_context porte snapshot_id, snmp_required, snmp_notifications_required, external_interfaces, high_risk_interfaces et interface_classification_complete. security_policy accepte la version 1.0.0 et cinq familles facultatives. Les noms exacts sont protected_internal_prefixes, authorized_vty_sources, authorized_snmp_sources, approved_snmp_destinations et required_snmp_notifications. Chacune possède values et complete. Une demande sans extension reproduit le contrat historique.

## 7. Résolveur sémantique


`audit/resolvers/acl_policy.py` applique un premier match sur des intervalles IPv4 semi-ouverts. Une source hôte donne un intervalle de longueur un. Une wildcard W est contiguë si W et W+1 n'ont aucun bit à un en commun. Dans ce cas, la borne inférieure annule les bits variables et la borne supérieure vaut la dernière adresse possible plus un. Les masques discontinus restent indéterminés. La valeur sentinelle 2³² évite le débordement sur la dernière adresse.

L'union des bornes des ACE et des réseaux demandés sépare des intervalles sur lesquels chaque test d'appartenance est constant. Une seule adresse par intervalle suffit. Les extrémités extérieures à toutes les règles n'autorisent aucune source. Une règle jamais atteinte est masquée. Seule une ACL existante, non vide et qualifiée autorise le refus implicite. Les remarques n'ont pas d'effet. Les séquences explicites doivent être strictement croissantes. Une liste sans numéros garde l'ordre de l'export. Toute ambiguïté de séquence bloque la décision.

Pour une liste d'autorisation A et les permissions P, un excès appartient à P privé de A. Pour les préfixes protégés B, le témoin appartient à l'intersection de P et B. Les ACL de source standard et les ACL étendues ip vers any sont distinguées. Le témoin indique la source, l'entrée gagnante et la portée de correspondance. Il ne décrit aucune session effective. Un masque ou une clause non qualifiée entraîne une revue conservatrice de toute la liste.

Limites par comparaison de 256 règles, 128 entrées de politique plus le socle technique, 800 bornes et 250 000 tests théoriques de couverture. Au-delà, motif LIMIT. L'API rejette à l'entrée une liste dépassant 128 valeurs. Les plafonds de transaction s'ajoutent à ces limites. Aucune énumération complète d'IPv4.

`tests/test_ios15_policy_acl.py::test_exhaustive_first_match` tire 600 listes avec la graine 321. Il énumère les 32 adresses du domaine de chaque liste et compare inclusion, validité du témoin et nombre de règles masquées. Le calcul indépendant utilise les quotients entiers de blocs. Les 19 200 couples liste/adresse servent au calcul des 600 oracles. `test_boundaries` couvre absence, limite, refus implicite, séquences, ports, protocole, destination, fragments, clauses inconnues et wildcards. Les variantes B et C ajoutent une vérification après parsing. Les tests de ces deux fonctions ont réussi au jalon P3.

### Sondes de frontière complémentaires

Dix sondes locales de caractérisation supplémentaires sont conservées dans guardrails/summary.json. Une remarque est neutre. L'homonymie IPv4 et IPv6 passe en revue. La sortie seule ne démontre pas le filtrage de source. La présence d'une ACL sur un groupe v3 ne prouve pas l'héritage pour chaque utilisateur. Un port non standard empêche d'identifier le destinataire au sens de cette politique. La négation d'une liaison VTY empêche une conclusion positive. Plusieurs objets configurés après une déclaration d'arrêt sont examinés comme objets persistants, sans affirmation d'exposition.

Pour trois sondes, l'hypothèse exploratoire de recevoir une revue en aval ne s'est pas réalisée. Une clause opaque, une séquence dupliquée et la forme dynamique essayée échouent avant décision, dans le contrôle de provenance. Les trois rejets HTTP 400 sont confirmés dans guardrails/http.log. Cette limite identifiée en P0 empêche une analyse partielle de ces entrées. Ces sondes hors du sous-ensemble accepté ne sont pas comptées comme des décisions réussies ni ajoutées à la matrice d'oracles figée.

## 8. Tables de décision


Activation explicite dans IOS 15 enrichi. Absent signifie historique. Objet vide signifie collecte. Un champ absent reste à fournir, null marque l'inconnu. Une liste exige values et complete. Lier les valeurs par security_context.snapshot_id (SHA-256 UTF-8 sans BOM initial, corrélation seule). Une déclaration incohérente ou périmée est refusée. Un agent arrêté malgré une obligation déclenche un blocage. Une classification déclarée complète sur extrait reste insuffisante.

|ID|Portée applicable|PASS|FAIL certain|Revue ou hors périmètre|
|---|---|---|---|---|
|3.2.2|interfaces externes déclarées y compris shutdown|toutes les références IPv4 entrantes résolues|entrée absente, sortie seule|famille ambiguë, référence vide, topologie partielle. N/A si ensemble vide qualifié|
|3.2.1|mêmes interfaces|aucune intersection des permits avec le socle et les obligations complètes|source protégée permise|association absente ou contenu non qualifié. N/A si aucune frontière|
|1.2.4|listes VTY référencées|permissions incluses|source permise en excès|liste manquante ou nommée, couverture insuffisante|
|1.2.5|toutes les plages VTY|liaisons entrantes et inclusion|excès certain|absence d'association insuffisante pour prouver l'accès effectif|
|1.5.5|communautés persistantes|inclusion par ACL|excès établi|sans ACL, revue de l'accès effectif, contrôle minimal CIS indépendant|
|1.5.6|restrictions réseau SNMP|même preuve étendue aux principaux qualifiés|excès établi|composition v3 inconnue|
|1.5.7|hôtes configurés|tous approuvés|adresse non approuvée|VRF, DNS, port ou identité non qualifiés|
|1.5.8|activation globale par catégorie|obligations exhaustives satisfaites|catégorie manquante ou désactivée|générique ou restriction d'envoi incertaine. N/A si aucune obligation|

Pour les autorisations, une liste partielle suffit à prouver l'inclusion mais jamais un excès. Vide complète interdit toute permission. Pour les obligations, une seule violation connue suffit même avec une liste partielle. Vide complète conserve le socle frontalier. Aucune approbation n'impose la présence d'une destination ni l'accès d'une source. N/A seulement si périmètre vide qualifié. Une déclaration d'arrêt ne suffit pas à conclure à l'effacement des objets. Les conflits de version bloquent l'exploitation de preuves liées à l'équipement. Une violation indépendante certaine prime sur les autres inconnues. Une entrée partielle ne qualifie aucune absence. Les huit résultats ne participent jamais au score.

### Représentation et limites

Pour une liste fournie, les attributs values et complete sont obligatoires. Le modèle vérifie la casse des cinq catégories et la forme canonique des réseaux. Les listes ont une borne individuelle de 128 valeurs et les groupes de permissions sont dédupliqués par référence. Les valeurs non prises en charge dans la politique sont refusées. Une propriété hors couverture dans une configuration analysable provoque une revue explicite. Une absence de provenance exploitable peut empêcher l'analyse entière.

Le statut applicable accompagne toute conclusion PASS ou FAIL. NO_EXTERNAL, NO_REQUIREMENT et NO_OBJECT donnent NOT_APPLICABLE sur les deux axes. TOPOLOGY, INCOMPLETE et CONFLICT donnent NEEDS_REVIEW avec applicabilité inconnue. Les autres motifs de revue visent un périmètre applicable dont la propriété n'est pas établie. La portée est celle des objets configurés fournis, avec déclaration de complétude, sans promesse sur les objets cachés par un équipement. Un conflit de plateforme ou une lacune de couverture affectant la preuve est traité avant une conclusion. Les exclusions locales sont conservatrices.

Pour 1.5.8, le test porte sur les catégories SNMP de la configuration globale. Une catégorie connue explicitement désactivée ou absente d'un inventaire complet qualifié donne un écart. Une activation générique, une composition positive et négative contradictoire ou une restriction d'hôte non qualifiée empêche la conclusion positive. Pour 1.5.7, seule l'adresse de traps sur l'instance et le port standards est comparée. La version de sécurité du destinataire ne fait pas partie de l'approbation d'adresse.

## 9. Fonctionnement par contrôle

3.2.2 croise liaisons et définitions avant toute sémantique de contenu. 3.2.1 étudie le recouvrement avec les sources protégées sur ces mêmes liaisons. 1.2.4 examine les listes de gestion référencées, 1.2.5 leur application à chaque plage. Leur calcul partage une preuve conservatrice de contenu et de liaison. 1.5.5 confronte chaque communauté à sa restriction de source. 1.5.6 ajoute la qualification des principaux et bloque une inclusion non démontrée. 1.5.7 teste le plafond des destinataires et 1.5.8 l’obligation d’activation de chaque catégorie. Le tableau de résultats au chapitre 17 indique les occurrences contrôlées pour chaque identifiant.

## 10. Relations avec les contrôles historiques

La nécessité SNMP de 1.5.1 et la présence de destinataires de 1.5.7 sont préservées. Les nouvelles approbations ne leur fournissent aucun booléen implicite. Le risque élevé utile à 3.1.4 ne détermine pas la frontière de 3.2.x. Le même inventaire peut donc produire des applicabilités différentes.

## 11. Orchestration

Les besoins historiques gardent leurs propres cibles. Le motif supplémentaire est associé à un identifiant IOS15- suivi du numéro. Un conflit de version qualifié suspend les décisions concernées. Une donnée contextuelle indépendante reste demandable. Après remplacement, le serveur recalcule entièrement la transaction.

```mermaid
flowchart TD
  I[Import] --> C[Qualification]
  C --> M{Données suffisantes}
  M -->|Non| N[Motif et besoin]
  N --> R[Révision du contexte ou capture]
  R --> C
  M -->|Oui| S[Décision hors score]
  S --> E[Rapports cohérents]
```

## 12. API

POST /api/analyze reçoit configuration, os_family ios, benchmark CIS_IOS15_V4_1_1, audit_mode enriched et input_completeness. Activer avec security_policy vide, puis recopier le snapshot retourné dans operational_evidence.security_context. Exemple de fragment à envoyer après cette liaison.

```json
{"security_policy":{"version":"1.0.0","authorized_vty_sources":{"values":["10.1.0.0/24"],"complete":true}}}
```

La réponse ajoute contextual_policy.results et contextual_policy.needs au même niveau que audit. Le moteur refuse les champs non reconnus et les résultats fournis par un client. Les preuves sont des pointeurs, les motifs et besoins sont structurés.

## 13. Interface


Chrome 159.0.8154.108, Playwright, fenêtre 1920 × 1080. Serveur 15944 sur http://127.0.0.1:56112. Chargements limités à cette origine. Les 27 requêtes de référence du navigateur incluent 19 évaluations avec politique. Le pilote renseigne les sélecteurs et les listes, importe les fichiers, confirme la classification et actualise. Après la version d'identification, seules les commandes demandées et disponibles sont importées, sans réimporter indéfiniment une commande non concluante.

* UI01 et UI02 conservent PRO01 et ses observations. Les sources et destinations deviennent incompatibles. Les verdicts officiels restent identiques. La liste nommée VTY reste en revue.
* UI03 réutilise la configuration de PRO03 en passant de partenaire à interne. UI04 applique une politique restrictive à PRO02.
* UI05 remplace la version périmée de PRO04. D12 et E12 qualifient le blocage. UI06 compare les fichiers distincts avant et après remédiation PRO05.
* UI07 retire un champ, UI08 change de fichier, UI09 passe sur XE et UI10 revient à IOS. UI11 corrige une IPv4 invalide. UI12 simule séparément une erreur 503 puis reçoit une vraie analyse réussie. Une réponse réelle supplémentaire retenue jusqu'au changement de fichier ne rétablit ni carte ni export. Ces deux essais de transport restent hors des oracles métier.

Le contrôle compare chaque fiche visible au résultat de l'API et relit la projection détaillée JSON du tableau de bord et du HTML. L'appel direct compare l'intégralité du contrat normalisé, de l'audit, des observations et des résultats avec le serveur sur les 19 requêtes à politique. L'identifiant d'opération et le condensat associé varient entre deux transactions indépendantes. La liaison interne est contrôlée à chaque fois. Les trois séries UI01-show1, UI02, UI12-recovered vérifient chacune le JSON normalisé, le rapport, les preuves, les 90 contrôles HTML, la politique, le CRC du ZIP et l'identité binaire de chacun de ses quatre membres. Les heures d'export sont stabilisées à la réponse. Aucun échec JavaScript.

### Index des captures

Sous tmp/ios15-policy/receipt-ui/browser. Pour chaque ligne, le préfixe identifie les fichiers -request.json et -response.json. Les saisies en cours sont reliées à leur première soumission. Les images originales sont locales. Les panneaux de texte brut et de normalisation sont masqués si visibles.

|PNG|Préfixe de transaction|
|---|---|
| 01-initial.png | UI01-initial |
| 02-topology.png | UI01-input |
| 03-policy.png | UI01-input |
| 04-input.png | UI01-input |
| 05-input.png | UI01-input |
| 06-input.png | UI01-input |
| 07-input.png | UI01-input |
| 08-input.png | UI01-input |
| 09-capture.png | UI01-input |
| 10-association.png | UI01-show1 |
| 11-prefix.png | UI11 |
| 12-vty.png | UI11 |
| 13-vty-excess.png | UI12-recovered |
| 14-snmp.png | UI01-show1 |
| 15-destination.png | UI02 |
| 16-notification.png | UI12-recovered |
| 17-review.png | UI01-show1 |
| 18-official.png | UI02 |
| 19-final.png | UI12-recovered |
| 20-exports.png | UI12-recovered |

## 14. Guide utilisateur


1. Depuis routeur, lancer `.\.venv\Scripts\python.exe webapp.py` en local. Dans le tableau de bord, sélectionner Cisco IOS 15 et importer la configuration UTF-8. Préciser si l'inventaire est complet. Analyser. Les décisions CIS sont disponibles indépendamment de l'extension.
2. Ouvrir **Compléter l'audit** puis **Politique de sécurité organisationnelle**. Classer le rôle et le risque séparément pour chaque interface. Confirmer uniquement si le périmètre est exhaustif. Une interface interne à haut risque peut relever de 3.1.4 sans être une frontière. Une réponse vide non confirmée ne déclare aucune absence.
3. Indiquer si SNMP et les notifications sont nécessaires. Fournir les listes connues. Une valeur illustrative n'est jamais préremplie.

|Champ|Exemple|Décision visée|
|---|---|---|
|Préfixes internes|203.0.113.0/24|3.2.1, sources supplémentaires à bloquer en entrée|
|Sources VTY|10.1.0.0/24|1.2.4 et 1.2.5, origines autorisées pour l'administration|
|Sources SNMP|10.1.0.20|1.5.5 et 1.5.6, supervision autorisée|
|Destinations|192.0.2.1|1.5.7, adresses de traps approuvées|
|Notifications|authentication, linkup|1.5.8, activation globale des catégories demandées|

Séparer par des espaces ou virgules. Saisir une IPv4 ou un réseau CIDR canonique pour les sources. La destination est une adresse IPv4 seule. Catégories acceptées, authentication, linkup, linkdown, coldstart et warmstart. Maximum 128 valeurs distinctes par liste. Une même adresse avec et sans /32 est un doublon. Les réseaux qui se chevauchent sont admis. Les exceptions, IPv6, DNS, ports et VRF ne sont pas des entrées du formulaire.

**Non fourni / Retirer** efface la déclaration. **Inconnu** conserve un inconnu explicite. **Partielle** déclare un sous-ensemble certain. **Complète** déclare la liste exhaustive. Vide complète interdit toute permission pour les trois listes d'autorisation, conserve le socle technique des préfixes à bloquer et signifie aucune catégorie requise pour les notifications. Corriger les réponses SNMP contradictoires avant actualisation.

4. Importer seulement les commandes show demandées et disponibles, avec leur invite et leur niveau de complétude. Une capture de version incohérente doit être remplacée ou retirée. Actualiser l'audit. Le snapshot relie les données à ce texte. Il ne garantit ni provenance de l'équipement ni fraîcheur.
5. Lire **Constats complémentaires**. PASS établit la propriété dans le périmètre affiché. FAIL indique un écart, avec témoin quand disponible. NEEDS_REVIEW distingue donnée manquante, conflit et limite technique. NOT_APPLICABLE requiert une absence qualifiée. Les motifs NAMED et PRINCIPALS appellent respectivement une qualification de plateforme et une vérification des principaux v3. Les références de preuve désignent des chemins du JSON normalisé et d'éventuels identifiants de capture. Une liste autorisée n'implique pas que ces sources ou destinations soient joignables.
6. Modifier ou retirer une liste puis actualiser. Décocher la section pour retrouver le comportement historique. Changer de fichier ou de constructeur efface le contexte. En cas d'erreur, corriger puis actualiser avant export. Conserver localement le rapport JSON, les preuves JSON, le HTML et le ZIP car ils contiennent les adresses déclarées. Les résultats supplémentaires sont exclus du score CIS.

## 15. Corpus et variantes

Le pack contextuel fournit LAB01, LAB02 et LAB03. Les cinq cas PRO fournissent huit scénarios. PRO01 illustre la politique nominale et ses écarts, PRO02 les restrictions insuffisantes, PRO03 le rôle métier, PRO04 le conflit, PRO05 la remédiation. Les variantes dédiées utilisent un équipement DEMO, une interface déclarée externe, EDGE en entrée et la liste standard 12 pour VTY et SNMP. La matrice de couverture donne les fichiers et leurs SHA-256.

## 16. Oracles

Les attentes figées sont dans tests/ios15_policy_oracle.json. L’oracle par énumération utilise une logique distincte du calcul par partitions. Les témoins officiels proviennent des exécutions sans politique. Les statuts, applicabilités et motifs sont contrôlés séparément. Aucune conclusion universelle de fiabilité ne découle de l’absence d’erreur dans ces essais.

## 17. Résultats


Le protocole fait varier les nouveaux champs à texte et captures constants, puis modifie délibérément des propriétés de configuration dans les tests techniques. Les exemples métier originaux n'ont pas été réécrits. Les textes dérivés isolent des ACL numérotées et des règles simples qui permettent les deux conclusions. L'oracle de politique a été fixé avant les prédicats. Le témoin CIS est l'exécution historique à politiques omises. Les motifs et statuts historiques ne servent pas à déterminer les attentes de politique.

Les 95 requêtes A à G génèrent 128 vérifications ciblées. PRO04 fournit deux vérifications supplémentaires D12 et E12, sur la même transaction. Les 130 lignes de la matrice correspondent à 32 empreintes de texte distinctes. Les 7 lignes de rejet et 2 témoins sans extension sont des assertions de transport. Les colonnes d'identité de résultat y sont sans objet. Les 121 autres lignes concernent des décisions supplémentaires, toutes conformes aux attentes. Aucun faux PASS, faux FAIL ou faux N/A dans cet échantillon.

|Contrôle|Vérifications|Décisions|PASS|FAIL|Revue|N/A|Rejet|Historique|
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 1.2.4 | 22 | 20 | 6 | 4 | 10 | 0 | 1 | 1 |
| 1.2.5 | 22 | 20 | 6 | 4 | 10 | 0 | 1 | 1 |
| 1.5.5 | 12 | 12 | 3 | 3 | 5 | 1 | 0 | 0 |
| 1.5.6 | 12 | 12 | 3 | 3 | 5 | 1 | 0 | 0 |
| 1.5.7 | 13 | 13 | 4 | 3 | 5 | 1 | 0 | 0 |
| 1.5.8 | 15 | 13 | 2 | 4 | 5 | 2 | 2 | 0 |
| 3.2.1 | 19 | 17 | 6 | 5 | 5 | 1 | 2 | 0 |
| 3.2.2 | 15 | 14 | 1 | 3 | 7 | 3 | 1 | 0 |

Les conclusions PASS ou FAIL sont au nombre de 15 pour les deux constats techniques et 45 pour les six politiques organisationnelles. Les N/A restent distincts. Ces nombres concernent les occurrences ciblées par l'oracle. Le moteur renvoie huit décisions par requête activée. Les totaux complets de chaque campagne, y compris répétitions et contrôles non ciblés, figurent dans acceptance.json sous metrics.all_results. Aucune de ces populations ne modifie les dénominateurs du CIS.

### Six comparaisons causales

|Paire|Variantes|Transitions supplémentaires|Verdicts officiels modifiés|
|---|---|---|---|
| H01 | A01 / A02 | 3.2.2 PASS → NOT_APPLICABLE, 3.2.1 PASS → NOT_APPLICABLE | CIS-3.1.4 |
| H02 | B01 / B02 | 3.2.1 PASS → FAIL | inchangé |
| H03 | C01 / C02 | 1.2.4 PASS → FAIL, 1.2.5 PASS → FAIL | inchangé |
| H04 | D01 / D02 | 1.5.5 PASS → FAIL, 1.5.6 PASS → FAIL | inchangé |
| H05 | E01 / E02 | 1.5.7 PASS → FAIL | inchangé |
| H06 | F01 / F02 | 1.5.8 PASS → FAIL | inchangé |

Les cinq paires à politique seule produisent 7 transitions de statut et conservent les 90 couples officiels à chaque comparaison. H01 modifie le rôle historique et agit sur 3.1.4. Le témoin A09 donne un FAIL uRPF avec un besoin frontalier encore actif. Les détails, empreintes et chemins sont dans CONTEXT_VARIANTS_MATRIX.csv et transitions.json. Les entrées et réponses complètes permettent de relire contexte, preuves et besoins des deux côtés.

Dans le navigateur, PRO01 entraîne 3 transitions supplémentaires à configuration et observations constantes. Une destination configurée peut avoir un PASS officiel et un FAIL organisationnel. Sur PRO04, seul show_outputs change entre UI05-stale et UI05-fixed. On observe 4 changements de statut, avec rétablissement des décisions prouvables. Les motifs des autres revues sont réévalués. PRO05 combine remédiation et évolution du contexte. Cette dernière comparaison n'est pas attribuée au seul contexte.

### Robustesse et mutations

Les 22 contrôles supplémentaires couvrent 17 rejets, deux LAB et trois situations historiques T11, T24 et T25. Les refus couvrent types, format réseau, doublons, dépassement, IPv6, port, DNS, champ ou version hors contrat, null global, quatre plateformes, snapshot, données de résultat client et commande non recevable. L'agent contradictoire reste bloqué et la capture invalide ne justifie aucun résultat positif. D12 et E12 vérifient la version périmée. Les notifications non prises en charge et les deux exceptions B11 et B12 sont refusées explicitement.

Les treize mutations sont observées sur le contrôle ciblé avec transition de statut conforme à l'oracle. Aucune mutation manquée, équivalente ou exclue dans cette série. La liste complète est dans receipt-api/cases/mutations.json. Certaines variantes de masquage modifient plusieurs lignes de l'ACL. Leur interprétation porte sur la priorité effective. Les comparaisons de contexte seul sont réservées à H et aux paires navigateur identifiées plus haut.

## 18. Comparaisons causales

Par exemple, la liste 12 permet 10.1.0.0/24. En réduisant la liste approuvée à 10.1.0.0/25, la source 10.1.0.128 devient un témoin d’excès. La même liste déclarée partielle ne suffit plus à démontrer cet excès. À l’inverse, un préfixe protégé connu et permis suffit à prouver une violation même sur politique partielle. Les six comparaisons et les transitions de PRO04 sont quantifiées au chapitre précédent.

## 19. Anomalies et corrections


**P0.** Les règles officielles, les propriétés requises et les pertes de projection ont été étudiées avant les prédicats. Voir NORMATIVE_QUALIFICATION, DATA_DEPENDENCY_MATRIX, CORPUS_COVERAGE_MATRIX, BASELINE_REPORT et DECISION_CONTRACT. Un corpus dérivé indépendant fixe les chaînes de règles à comparer. Le fichier tests/ios15_policy_oracle.json contient les attentes, les paires et les mutations, avec une empreinte P0. Le correctif de la fixture A07 conserve le snapshot et n'ajoute aucune déclaration de rôle. La requête historique sans topologie est comparée en neutralisant cette seule clé de corrélation. La première fixture reste dans cases_v1.py.

**P1 à P3.** Le modèle est strict et versionné. Les booléens et listes sont vérifiés sans coercition. Une version omise désigne 1.0.0. La sérialisation conserve la différence entre champ absent et null. P1 a exercé dix tests. P2 a ajouté la résolution de frontière et ses cas de topologie avant le calcul d'ensembles. P3 a introduit le résolveur par partitions et son oracle borné indépendant.

**P4 et P5.** Les sept autres prédicats ont été testés d'abord hors API. Le premier essai de P4 a isolé deux motifs VTY insuffisamment précis sur C17. Après correction, les neuf tests ciblés sont passés. La transaction et la validation publique ont ensuite été activées. Le test de transport P5 vérifie treize mutations du DTO, y compris une preuve sensible, une opération étrangère, une altération de complétude et un compteur gonflé. Les tests comparent aussi le document normalisé et la totalité du rapport sans politique avec l'évaluation enrichie.

**P6 à P8.** Les tests de l'ancienne interface ont été exécutés avant la campagne réelle. Les fiches et les exports sont issus du même objet. Le détail des corrections intermédiaires figure dans ROOT_CAUSE_TRACEABILITY.csv. Les résultats de développement sont séparés des preuves finales. Les empreintes de production et des tests sont déposées dans tmp/ios15-policy aux jalons before, P0 à P7, P7fix, after, P8fix, replay et P8. Le tableau de réception utilise uniquement les résultats du rejeu final pour les propriétés modifiées.

### Surface de changement

Quatre fichiers existants de routeur sont modifiés, cis_operation.py, web_analysis.py, webapp.py et web/index.html. Les modules supplémentaires sont schemas/ios15_policy.py, parser/policy_coverage.py, audit/resolvers/policy_scope.py, audit/resolvers/acl_policy.py et audit/ios15_policy.py. Les fixtures, oracles, tests et pilotes de réception portent le préfixe ios15_policy ou test_ios15_policy dans tests. Les sous-projets, règles CIS, templates historiques et références restent intacts.

Le détail des champs facultatifs et de la validation figure dans ARCHITECTURE.md. Le changement est borné à la demande IOS enrichie. L'utilisateur reste responsable de la déclaration de complétude et de la qualification des données d'entreprise.

**Correctif de réception.** Le passage after a signalé un cinquième échec dans test_dashboard_uses_detailed_report_for_json_download. Après reproduction isolée, la fonction de téléchargement a repris son entrée historique. La composition optionnelle du JSON intervient dans auditJson. Le test original passe sans modification. Le navigateur télécharge désormais aussi le rapport historique de l'analyse initiale avant d'activer la politique. Les campagnes receipt-api, receipt-ui et replay constituent le dernier passage sur trois instances dédiées après arrêt des précédentes.

| Anomalie | Cause | Réponse |
| --- | --- | --- |
| filtre IPv6 ressemblant à IPv4 | famille perdue sur la liaison | qualification indépendante par bloc |
| liaison supprimée encore projetée | projection positive persistante | veto si négation |
| ordre explicite incohérent | projection conservant l'ordre source | vérifier la monotonie |
| suffixe de destinataire absent du modèle | notification_types vide malgré restriction | contrôle de couverture avant activation |
| motif VTY imprécis | nom et forme étendue simultanés | priorité au type incompatible |
| topologie absente rejetée | fixture A07 retirait aussi le snapshot | conserver uniquement la clé de corrélation |
| motif générique perdu | veto de couverture plus général | identifier explicitement la commande générique |
| horodatages HTML différents | date recalculée à chaque export | réutiliser la date de réponse lorsque la politique est active |
| masque dépassant le panneau | masquage du contenu défilant | masquer le cadre borné de la configuration |
| requête de métadonnées annulée | retour IOS immédiat pendant le chargement XE | attendre la fin réelle du chargement XE pour tester le parcours |
| validation du transport incorrecte | test appliquant le mode Python à des tableaux JSON | utiliser la désérialisation JSON réelle |
| régression de l'appel historique d'export | composition avant sérialisation | passer le rapport détaillé original et enrichir dans auditJson |

## 20. Non-régression


Le même environnement a exécuté tous les fichiers de test, répartis en quatre lots disjoints. Les lots finaux sont équilibrés en fonction des durées du premier passage. Comparaison par nom complet de test. Aucun état modifié sur 1601 tests existants. Les 23 nouveaux tests sont réussis. Les fichiers suite*.xml, suite.csv et junit.json permettent la vérification individuelle.

|Population|Avant|Après|
|---|---|---|
|Suite générale|1592 réussites, 4 échecs, 5 ignorés|1615 réussites, 4 échecs, 5 ignorés|
|Juniper|403 réussites|403 réussites|
|Huawei|553 réussites|553 réussites|
|Nokia|163 réussites|163 réussites|
|IOS XE 17|15 réussites|15 réussites|
|IOS 15, fichiers nommés ios15|19 réussites|42 réussites|
|Opérationnel|169 réussites, 2 échecs, 1 ignoré|169 réussites, 2 échecs, 1 ignoré|

Ces sous-ensembles par nom ne s'additionnent pas. Les trois versions XE 17.6, 17.9 et 17.12 dans les deux modes conservent chacune 84 résultats et les six empreintes de référence. Les quatre autres profils ont été protégés par le rejet des requêtes de politique hors profil. Les problèmes multiconstructeurs du diagnostic antérieur restent en dehors de cette réception.

Les deux campagnes historiques ont réussi 45 et 224 assertions. Le drapeau T08 sur l'absence de cibles IPv4 reste une revue prudente. Les 528 couples des LAB A–F sont identiques. La comparaison fixe porte sur 43 requêtes PRO, 26 requêtes P2 et 11 requêtes P1. Les 7200 couples verdict et applicabilité, ainsi que les documents normalisés, concordent avec la référence. Ce nombre est un ensemble de couples, sans double comptage des deux exécutions. Les 43 requêtes PRO conservent également la totalité du rapport et les besoins (pro-parity.csv). Les 47 revues automatisées restent structurées. Les oracles PRO retrouvent 121 statuts, 118 applicabilités et 15 comparaisons dans les deux campagnes. La propriété functional_passed vaut vrai. Le script PRO utilise le commit 6e8b2dc746be5739b59086d41a8d7a819df59318 comme référence d'identité, différent du HEAD actuel. Ses indicateurs accepted_reference et accepted restent faux dans les deux exécutions. Aucune modification des références.

### Quatre échecs présents avant et après

* tests.test_aaa_ntp_lab_reliability · test_group_source_overrides_global_and_missing_interface_fails[iosxe]
* tests.test_cis_targeted_reliability · test_ios_specific_syslog_default_requires_a_qualified_release_and_inventory
* tests.test_operational_ios_services · test_trap_reset_guards_and_conflicting_severity
* tests.test_operational_ios_services · test_unqualified_defaults_and_partial_negative_witness

Le cas AAA sur IOS XE retourne PASS au lieu de la revue attendue. Les trois cas de journalisation et de services IOS lèvent BenchmarkMismatch avec l'exigence de version XE 17. Les symptômes sont inchangés. Les tests et contrôles concernés n'ont pas été modifiés.

### Cinq ignorés présents avant et après

* tests.test_aaa_ntp_lab_reliability · test_lab_a_reproduction_if_available
* tests.test_routing_semantic_coverage · test_supplied_lab_c_reproduction_when_available
* tests.test_snmp_ipsec_lab_reliability · test_lab_f_if_available
* tests.test_bgp_ospf_audit_resolution · test_lab_e_expected_routing_results_if_available
* tests.test_operational_rsa_ssh · test_supplied_zip_examples_are_data_not_independent_oracles

Ces tests recherchent des fixtures facultatives spécifiques. Le comparateur LAB A–F dispose de sa propre recherche des fichiers. Son succès ne transforme aucun test ignoré en réussite.

## 21. Frontières fonctionnelles et réception


**ACCEPTED_WITH_DOCUMENTED_LIMITATIONS** pour l'extension IOS 15 v1.0.0 au HEAD 76f0f6401e2d7ec024f8a318d24e4ef81926003c avec les modifications locales inventoriées. Les 50 critères sont reliés aux essais de ACCEPTANCE_MATRIX.csv. Les 130 vérifications de la matrice sont conformes, les 13 mutations détectées et les 12 parcours Chrome vérifiés. La vérification des besoins porte sur toutes les réponses supplémentaires rejouées. Les compteurs officiels restent séparés.

**Portée.** Les synthèses qualifient le comportement sur les données fournies. La satisfaction du socle technique et des règles d'entreprise ne constitue pas une certification CIS. La réception ne qualifie pas la livraison des notifications, l'accès administratif réel ou la disponibilité d'un équipement.

* Information manquante. Les listes ou rôles inconnus et les inventaires partiels conservent une revue lorsque nécessaires.
* Frontière fonctionnelle. Les filtres IPv4 statiques de source constituent le domaine calculé. Les ACL conditionnelles, dynamiques ou à masque discontinu, les exceptions et les identités DNS, VRF, informs ou ports spécifiques ne sont pas qualifiés.
* Compatibilité. L'image exacte pour les VTY nommées reste à vérifier. Les ACL v3 de groupe et d'utilisateur nécessitent une règle de composition établie. Les catégories génériques et les restrictions par hôte ne prouvent pas une activation exploitable.
* Blocages externes. Cinq tests facultatifs ignorés et identité de référence historique PRO différente. Le protocole ne les comptabilise pas comme succès.
* Dette logicielle. Quatre échecs préexistants hors de l'extension. Aucun nouvel échec observé. Les limites ci-dessus entraînent une revue ou un rejet explicite. Les anomalies multiconstructeurs précédemment diagnostiquées restent hors de cette mission.

Le manifeste local et le fichier acceptance.json identifient les artefacts et les versions. Aucun envoi, commit, push ou installation. Les fichiers de travail antérieurs sont conservés.

## 22. Perspectives

Qualifier image par image les liaisons nommées et les priorités SNMPv3, puis développer des oracles de paquets indépendants pour les protocoles et destinations spécifiques. Documenter les observations requises avant toute extension à la livraison effective. Conserver les mêmes comparateurs de non-régression et les jeux de politiques à variables contrôlées.
