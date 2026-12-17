# Rapport d’implémentation

Les chemins sont relatifs à routeur. Les phases suivantes ont conservé le modèle public et les deux opérations scellées. Les contrôles, seuils, exigences et règles manuelles restent inchangés.

| Fichier et fonction | Avant et correction | Interaction et réception |
|---|---|---|
| audit/resolvers/terminal_lines.py, resolve_platform et resolve_terminals | Le premier identifiant et un booléen confondaient rejets et contradictions. Diagnostic de preflight ou de comparaison et conservation des versions et détails contradictoires. | RC21/22, OR02–05/21. Le veto de qualification reste conservateur |
| audit/resolvers/ios_services.py, ios_eligible, _compare, logging et aux | Les messages servaient à distinguer des inconnues. Resolution.blocker distingue conflit, absence AUX et limite intrinsèque. | RC17/24, OR10/22 et tests locaux AUX/Syslog |
| audit/resolvers/rsa_ssh.py et audit/resolvers/snmp.py, resolve_rsa_ssh et resolve_snmp | Garde de plateforme dupliquée remplacée par ObservedPlatform.blocked. | RC17/21, OR01–04. Aucun défaut ajouté |
| audit/resolvers/effective_configuration.py, build | Index privé des imports rejetés au moment de la projection pour éviter une association positive abusive. | RC22/28, OR04/15. Aucune mutation du contrat normalisé |
| audit/rules/ios_services.py, evaluate et ServiceAssessment | Décision de collecte fondée sur blocker. Le résultat peut aussi porter des besoins indépendants. | RC16/19/24, OR06/10 |
| audit/rules/terminal_lines.py, evaluate_tty | Distinction du conflit, du détail rejeté et du résumé partiel. Les numéros manquants restent disponibles. | RC16/22/24, OR08/09 et tests TTY |
| audit/rules/rsa_ssh.py, evaluate | Explicitation du défaut de couverture, du conflit et du rejet. RSAState reste intact. | RC16/17/24, OR10/11 |
| audit/rules/snmp.py, evaluate | Une liste complète d’hôtes non probante ne provoque plus une nouvelle demande identique. | RC18/24, campagnes SNMP |
| audit/rules/cis_level2_remaining.py, strict_urpf | Sortie au conflit complétée par la demande topologique si l’inventaire le permet. | RC19, OR06/07. La détermination de la cible reste indépendante |
| audit/cis.py et audit/review.py, audit_cis_normalized et plan_review | Conversion homogène des retours, conservation des besoins multiples et des sources décisives. Les limites VTY et les erreurs internes restent distinctes. | RC16/17/19/20, OR01/05/11/12/18 |
| cis_operation.py, construction du rapport | Le plan transporte les détails TTY au lieu d’un second ensemble mutable. | RC16/19/28, OR09/15 |
| show_parsers/needs.py, evidence_needs et aggregate_needs | Découplage de la présence d’un motif et du droit de collecter. Préservation des limites et tri des identifiants. | RC18/19/23, OR08/09/16/17 |
| show_parsers/needs.py et web_analysis.py, validate_ios_needs et validate_public_response | Vérification sémantique locale de la projection enrichie. | RC23/28, OR14/15. Les branches XE et Juniper restent séparées |
| web/index.html, renderSupplement et rapport HTML | Remplacement de la seconde fusion par les entrées de l’API. Distinction des captures conservées, commandes actives, rejets et conflits. Guidage du remplacement. Motifs et besoins dans le rapport détaillé. | RC25/26, OR13/20/24 |
| tests/test_ios15_orchestration.py, tests/ios15_orchestration.cjs et tests/ios15_orchestration_acceptance.py | Oracles comportementaux, mutations, parcours Chrome et API, contrôle de l’archive et matrices à preuve constante. | RC27/28 et campagne complète |

### Checkpoints

- O0, matrice enregistrée, 6 tests de caractérisation en échec et 2 réussis sur la référence.
- O1, 10 tests de conflits réussis, un échec Syslog déjà présent. Aucun changement du référentiel.
- O2, 26 plans observés à l’entrée de la collecte sur PRO04 intake, dont deux besoins simultanés pour 3.1.4. L’état RSA est conservé.
- O3, quatre propriétés séquentielles et de provenance ciblées réussies. Sur le groupe élargi, 21 réussites et une association indue d’un résumé illisible. Le correctif conserve ce rejet dans le dossier sans le citer comme fait TTY.
- O4, 14 réussites ciblées incluant la reprise du cas précédent et les mutations du DTO. Le premier essai Playwright devait déplier le sélecteur facultatif. Correction du pilote et vérification réelle du remplacement, du retrait et des quatre fichiers de l’archive.
- O5, voir le [rapport de réception](ORCHESTRATION_ACCEPTANCE_REPORT.md) et les compteurs de la campagne définitive.
