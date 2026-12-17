# Consolidation de la démonstration Cisco IOS 15

La chaîne TTP, RouterContractV1, les templates, le catalogue et le scellement de la transaction sont conservés. Les faits opérationnels restent liés à l'analyse. Aucun accès à un équipement. Les modules de règles ne reçoivent aucun texte de commande à interpréter. Les sources locales sous licence, captures et archives ne font pas partie des livrables suivis.

## Composants

- **Décision** — audit/cis.py, audit/rules/cis_scope.py et show_parsers/needs.py réutilisent ServiceAssessment pour transporter résultat, sources, besoin et présence de cible. Finding expose le motif détaillé et, si nécessaire, le code de revue existant. EvidenceNeed conserve sa contrainte de cible. L'agrégation distingue commande, condition, motif et champs. Les dépassements du nombre de champs, de demandes et de captures génèrent RESOURCE_LIMIT. Les contrôles liés restent identifiés.
- **SNMP** — audit/resolvers/snmp.py, audit/rules/snmp.py et cis_relations.py séparent activité et inventaires. Les identités v3 se comparent uniquement par transformation commune. La présence d'un secret v1/v2c ne permet aucune comparaison de sa valeur avec un affichage expurgé. L'autorisation du destinataire, la disponibilité du compte et la livraison restent à vérifier. Le besoin métier ne modifie ni les observations ni la configuration.
- **uRPF** — audit/resolvers/urpf.py, audit/rules/cis_level2_remaining.py, show_parsers/transaction.py et web/index.html traitent le même ensemble IPv4. Le formulaire ne propose pas de confirmation sans candidat. L'API peut transporter une déclaration vide ou une sélection existante inéligible pour expliquer le blocage. Aucune des deux n'établit seule une exclusion. La couverture par famille est conservatrice sur les interfaces, faute de granularité par port. Une lacune peut donc bloquer plusieurs ports.
- **Restitution** — web/index.html explique le besoin global, les limites, les conflits et les sources, et conserve les chemins JSON de la preuve dans le HTML IOS. Les compteurs utilisent le périmètre exécuté. Le score utilise PASS / (PASS + FAIL). Les manuels restent des revues. Les actions manuelles d'import et de réévaluation sont conservées. Pas de nouvel endpoint, ni de champ obligatoire, ni d'extension des autres catalogues.

## Migration

Les anciennes réponses non/oui à SNMP et notifications demandent désormais clarification. Pour un besoin de notifications seul, répondre oui/oui ou inconnu/oui. La déduction apparaît dans le motif, jamais dans les valeurs déclarées. Les booléens SNMP historiques restent utilisables sans snapshot. Toute classification probante nécessite l'empreinte SHA-256 UTF-8 de la configuration courante. Une ancienne indication sans inventaire ni qualification reste opaque et sans effet. L'empreinte ne garantit ni l'origine ni la fraîcheur.

En mode configuration seule les deux exclusions historiques sont conservées. Les résultats sur les communautés décrivent exclusivement l'inventaire déclaré et couvert. En enrichi leur absence opérationnelle exige davantage de preuves. Les déclarations SNMP et la classification restent hors du JSON normalisé. Les règles manuelles, VTY nommées et l'ambiguïté SSH 61–120 s sont hors modification.

## Essai local

Depuis routeur, lancer `.venv/Scripts/python.exe webapp.py` sur un port loopback libre via CONFIG_STUDIO_PORT. Importer tests/fixtures/ios15_context/demo.cfg, analyser et ouvrir le panneau complémentaire. Classer la première interface externe à risque et la seconde interne sans risque. Confirmer, déclarer SNMP et notifications inutiles puis actualiser. Importer show-snmp.txt pour l'état actif. Le remplacement par show-snmp-disabled.txt établit l'arrêt si aucune preuve contraire ne subsiste. Une réponse de désactivation donnée en parallèle par la commande de communautés et une observation active doivent produire un conflit. Télécharger les résultats puis modifier la configuration et vérifier la remise à zéro.

Les commandes de validation et limites figurent dans [la réception](ACCEPTANCE_REPORT.md). La [table de décision](IOS15_CONTEXTUAL_DECISION_TABLES.md) prévaut sur les exemples de démonstration antérieurs pour les cas consolidés.
