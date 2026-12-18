# Contrat de décision v1.0.0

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

## Représentation et limites

Pour une liste fournie, les attributs values et complete sont obligatoires. Le modèle vérifie la casse des cinq catégories et la forme canonique des réseaux. Les listes ont une borne individuelle de 128 valeurs et les groupes de permissions sont dédupliqués par référence. Les valeurs non prises en charge dans la politique sont refusées. Une propriété hors couverture dans une configuration analysable provoque une revue explicite. Une absence de provenance exploitable peut empêcher l'analyse entière.

Le statut applicable accompagne toute conclusion PASS ou FAIL. NO_EXTERNAL, NO_REQUIREMENT et NO_OBJECT donnent NOT_APPLICABLE sur les deux axes. TOPOLOGY, INCOMPLETE et CONFLICT donnent NEEDS_REVIEW avec applicabilité inconnue. Les autres motifs de revue visent un périmètre applicable dont la propriété n'est pas établie. La portée est celle des objets configurés fournis, avec déclaration de complétude, sans promesse sur les objets cachés par un équipement. Un conflit de plateforme ou une lacune de couverture affectant la preuve est traité avant une conclusion. Les exclusions locales sont conservatrices.

Pour 1.5.8, le test porte sur les catégories SNMP de la configuration globale. Une catégorie connue explicitement désactivée ou absente d'un inventaire complet qualifié donne un écart. Une activation générique, une composition positive et négative contradictoire ou une restriction d'hôte non qualifiée empêche la conclusion positive. Pour 1.5.7, seule l'adresse de traps sur l'instance et le port standards est comparée. La version de sécurité du destinataire ne fait pas partie de l'approbation d'adresse.

