# Contrat de décision — IOS 15 enrichi

## De la capture à la restitution

1. ConfigurationEvidence lie les faits de configuration au document, à l’opération et à une durée de validité interne. OperationalTransaction.from_raw contrôle les tailles, lie la déclaration à l’empreinte du texte et appelle normalize_captures. Le registre associe chaque cible à un adaptateur. Les diagnostics de preflight précèdent tout décodage. project vérifie les deux scellements et l’identité d’opération.
2. EffectiveConfiguration.build distribue des observations typées aux résolveurs. Un rejet ne fournit pas de valeur. Une configuration indépendante reste exploitable. Les observations manuelles n’ont aucune garantie d’origine ou de fraîcheur. Le snapshot permet uniquement de détecter un changement du texte.
3. Les évaluateurs conservent leur résultat, leurs chemins de preuve, la cible identifiée et leurs états spécialisés. Dans audit_cis_normalized, plan_review adapte leurs revues à ReviewPlan. Les identifiants opérationnels restent sur le finding, avec le texte du diagnostic et les pointeurs configurés existants. Une source citée dans une revue peut expliquer le rejet. Elle ne justifie jamais un PASS.
4. Le plan est privé à l’appel. primary donne le motif principal, needs les besoins explicites, derive_requests permet la recherche ciblée de propriétés manquantes, rsa_state conserve le diagnostic RSA et missing_lines les numéros de détail TTY. Le mapping associe un contrôle à ce plan entier. Le producteur de besoins ne consomme aucun texte CLI ni mot-clé d’une explication.
5. evidence_needs ajoute les cibles exploitables, les revues humaines et les limites. validate_ios_needs contrôle le DTO produit dans la branche IOS enrichie. L’interface montre chaque besoin et conserve les imports. Une nouvelle analyse reconstruit résolution et besoins à partir des entrées courantes. Aucun cumul entre opérations.

## Priorités et dépendances

| Condition sur une revue | Motif et preuve | Suite autorisée |
|---|---|---|
| Exception de l’évaluateur | INTERNAL_ERROR dans les besoins, raison publique générique, aucun détail d’exception. Le champ review_reason n’admet pas cette valeur. | Diagnostic interne seul |
| Ambiguïté explicite du référentiel | NORMATIVE_AMBIGUITY | Aucune capture arbitraire |
| Version/configuration divergentes, familles incompatibles ou sorties différentes de même cible | SOURCE_CONFLICT, identifiants des versions, diagnostic VERSION_MISMATCH, FAMILY_MISMATCH ou CONFLICTING_OUTPUTS | Corriger le prérequis. Conserver les questions indépendantes |
| Doublon identique ou équipement étranger | EVIDENCE_INSUFFICIENT avec DUPLICATE ou DEVICE_MISMATCH et tous les identifiants concernés | Retirer les répétitions ou remplacer la source |
| Version absente, sortie illisible ou inconnue isolée | Aucun veto additionnel. Le statut INVALID, UNSUPPORTED ou PARTIAL et les diagnostics restent sur la capture | Aucune valeur extraite d’une capture rejetée. Conserver la politique configurée |
| État spécialisé de propriété | Motif local de l’évaluateur, y compris SOURCE_CONFLICT ou INVENTORY_INCOMPLETE | Ne suspendre que la propriété concernée |
| Déclaration requise | CONTEXT_REQUIRED | Champs métier ou topologiques portés par le besoin |
| Observation manquante ou remplaçable | EVIDENCE_INSUFFICIENT sur le constat, CAPTURE_REQUIRED avec cible et propriétés. Un état spécialisé peut compléter la demande | Import ou remplacement |
| VTY nommé, seuil Syslog masqué, sélection RSA indéterminée, autre limite sans source exploitable | EVIDENCE_INSUFFICIENT avec explication de l’évaluateur | Revue humaine sans boucle |
| Autre tuple automatisé indéterminé | Secours EVIDENCE_INSUFFICIENT sans invention d’une cause précise | Conserver texte et chemins. Aucune commande issue du seul secours |
| Contrôle manuel | MANUAL_CONTROL | Reste en revue |

Une revue de plateforme domine la collecte technique qui en dépend. La déclaration SNMP peut à elle seule établir une exclusion avant cette étape. Un témoin indépendant concluant reste inchangé. Seuls les contrôles encore en revue passent dans l’adaptateur. La sélection de la priorité ne supprime pas la classification indépendante.

| Propriété | Source et condition | Limite |
|---|---|---|
| Inventaire physique et identité | show line, puis show line N si numéro identifié et transport AUX ou Idle EXEC TTY manque | Pas de réimport du résumé complet. Un détail contradictoire est distingué d’un détail à remplacer |
| RSA | show crypto key mypubkey rsa selon RSAState.needs_capture | Conserver une sélection inconnue ou ambiguë en revue. Taille incohérente, DER inexploitable ou inventaire partiel peuvent justifier un remplacement |
| SSH | show ip ssh, uniquement activation, version, délai ou tentatives manquants | Inactivité établie, contradiction de propriété ou ambiguïté normative ne se résolvent pas par le même import |
| Services | show cdp ou show logging pour la propriété inconnue | Une destination suspendue peut masquer le seuil. BOOTP et source routing n’ont pas d’adaptateur complémentaire ici |
| SNMP | Déclarations puis commandes de l’agent, communautés, groupes, utilisateurs, moteurs ou hôtes selon les faits | Une destination non démontrée par un inventaire complet reste en revue. L’arrêt ne prouve pas l’absence persistante de communauté |
| uRPF | Noms IPv4 éligibles et adressage qualifié, formulaire à trois champs si incomplet ou sélection inéligible | Sous conflit la cible reconnue permet APPLICABLE avec REVIEW. Le blocage persiste. T08 reste INVENTORY_INCOMPLETE. Une classification vide ne prouve rien sur un inventaire vide |

## Agrégation et publication

La clé associe cible complète, condition, motif et, sans commande, ensemble des propriétés. L’union des champs d’une commande compatible conserve chaque contrôle, les identifiants de contrôle sont triés. La liste des demandes reste ordonnée selon le parcours déterministe des évaluateurs. Les références de capture sont positionnelles dans une requête. Lors d’une permutation, comparer les observations référencées plutôt que les numéros seuls.

Les limites du schéma restent 16 captures, 16 champs par besoin, 90 contrôles par besoin et 128 besoins. À saturation une cible existante peut être remplacée. Une nouvelle cible non transportable, un excédent de détails ou de champs, ou un dépassement du nombre de besoins donne RESOURCE_LIMIT avec les identifiants affectés. Les commandes ne sont pas exécutées par le moteur. Les exclusions historiques en configuration seule demeurent en dehors de la validation enrichie.

La validation publique vérifie le catalogue, l’exécution manuelle ou automatique, les motifs et la couverture des revues, les commandes du registre, leurs champs par contrôle, les détails de lignes et les associations opérationnelles. Elle ne reconstruit pas de preuve cryptographique à partir de JSON. Les garanties d’intégrité sont celles du producteur.
