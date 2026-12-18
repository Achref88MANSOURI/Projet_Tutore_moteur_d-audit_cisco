# Architecture de la transaction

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

## Interface et exports

Dans `web/index.html`, `policyInput` collecte les cinq familles, `renderClassification` utilise la même carte des interfaces et `changed` invalide les données d'un autre équipement. `markCapturesDirty` retire les décisions visibles et suspend les téléchargements. `runNormalize` compare le numéro de version et le numéro de requête avant de publier le résultat. Les champs sont verrouillés pendant l'évaluation. `policyHTML` sert à la fois aux fiches et au rapport autonome. `auditJson` ajoute contextual_policy et security_context aux téléchargements JSON d'audit et de preuves. Le rapport officiel de l'API garde sa structure. Le ZIP reprend les quatre fichiers et la date de la dernière réponse réussie. Le JSON normalisé reste identique.

## Besoins

Un besoin contient evaluation_id, kind, reason, field, prerequisite, capture et resolution. Les familles context, conflict, boundary et manual sont séparées. Le type capture reste disponible. Aucune commande supplémentaire ne prouve à elle seule les approbations de l'organisation ni la compatibilité des ACL nommées. Le mécanisme historique conserve la collecte show et réutilise les imports liés à la session. Les besoins indépendants de contexte subsistent en présence d'un conflit. Une revue manuelle des contrôles 3.2.x reste requise même si le constat technique est positif.
