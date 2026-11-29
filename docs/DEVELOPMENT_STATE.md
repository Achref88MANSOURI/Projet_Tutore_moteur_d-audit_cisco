# DEVELOPMENT_STATE — Cisco Audit Engine

> Checkpoint vivant, mis à jour le 2026-11-29 après la Phase 3B G/H/I/L. Corrections ciblées et vérifications techniques terminées ; validation indépendante réservée à l'équipe. Phase 4 non commencée.

## 1. Objectif et sources de vérité
- Workspace : `C:\Users\achre\tutoré\network-config-normalizer-ttp`.
- Objectif : audit déterministe Cisco IOS 15, enrichi par des sorties show importées manuellement ; CIS IOS 15 v4.1.1, niveaux 1+2.
- Règles permanentes : `AGENTS.md`. Spécification : `MISSION_CODEX_AUDIT_SHOW.md` (racine). Lire uniquement la section utile.
- HEAD actuel vérifié : `2a80593` — `Add operational evidence parsing and enhance CIS audit with`. Workspace propre au début de 3B : les livraisons précédentes sont committées. Changements 3B locaux uniquement, détail au §7 ; aucun commit/push automatique.

## 2. Carte technique (présence vérifiée ; relire les contrats si touchés)
- Configuration brute → TTP → `RouterContractV1` + `ConfigurationEvidence`.
- Captures show → `show_parsers/` → `schemas/operational_evidence_v1.py` → `OperationalEvidenceV1`.
- Contexte métier déclaré et faits scellés → `audit/resolvers/effective_configuration.py` → `audit/cis.py:audit_cis_normalized` → rapport CIS.
- `cis_operation.py`, `web_analysis.py`, `webapp.py` : orchestration, contrat API, worker isolé et HTTP. `web/index.html` : interface et exports historiques.
- `show_parsers/{platform,terminal,registry,preflight,transaction,needs}.py` : parsing plateforme/TTY, validation, scellement et besoins.
- `audit/resolvers/terminal_lines.py`, `audit/rules/{terminal_lines,cis_scope,cis_relations}.py` : résolution et contrôles concernés par Phase 2.
- `show_parsers/snmp.py`, `audit/{resolvers,rules}/snmp.py` : adaptateurs, corrélation et prédicats opérationnels SNMP ; `docs/phase_show_evidence/PHASE_3_SNMP.md` : sources, formats, limites et procédure.
- `tests/test_operational_tty.py`, `tests/test_operational_evidence.py`, `tests/test_ios_evidence.py` : tests ciblés. `docs/phase_show_evidence/compare_labs.py` : comparateur des LAB, selon rapport Phase 1.

## 3. État des phases
| Phase | Statut | Résultat |
|---|---|---|
| 1 Infrastructure | Implémentée, validation rapportée | Contrat séparé, registre 12 commandes de base, prétraitement, besoins structurés, transaction scellée. 273 tests réussis, 3 ignorés puis réussis séparément ; 528/528 non-régression rapportée. |
| 2 Plateforme/TTY | Implémentée, validation indépendante en attente | `show version`, `show line`, `show line N`, intégration CIS 1.1.5/1.2.8. 22 tests ciblés réussis (36,59 s), 48 désélectionnés ; HTTP 200 et PASS/FAIL/REVIEW rapportés. Pas de campagne 528 en Phase 2. |
| 2B Lacunes opérationnelles | A1/A4/B3 confirmés par l'équipe (information utilisateur) | C3/C7 : erreurs HTTP signalées sur le serveur déjà lancé, diagnostic en 2C. C6 : résolution individuelle vérifiée ponctuellement, sans changement. |
| 2C HTTP C3/C7 | Incident local corrigé, vérifications minimales réussies | Ancien schéma chargé par le serveur, nouveaux diagnostics émis par le worker ; redémarrage local, puis HTTP 200 / REVIEW / diagnostics attendus. Aucun code applicatif modifié en 2C. |
| 2D Besoin C3 | Correction livrée, validation indépendante à réaliser | Selon l'équipe : C7 entièrement validé, C3 HTTP/diagnostic/verdict corrects mais besoin absent. Ajout du détail rejeté aux besoins manquants : `show line 2` pour 1.2.8. |
| 6A UI minimale (ancienne proposition 2.1) | Implémentée, validation ciblée réussie | Besoins structurés, imports TXT dynamiques, complétude, captures conservées, réaudit et exports actualisés ; voir §5. |
| 3 SNMP | Implémentée, vérifications techniques ciblées réussies | Six adaptateurs, preuves typées/scellées, contrôles SNMP enrichis et contexte métier ; enrichi 89 contrôles, configuration seule 88. Validation indépendante non réalisée. |
| 3B G/H/I/L | Corrections livrées, vérifications ciblées réussies | Ports BOOTP, type/code ICMPv4 et suppression exacte d'ACE, DSCP IPv4, qualification des politiques BGP indépendantes du mot de passe. Pas de campagne V2 complète. |
| 4 RSA/SSH | À faire | Voir mission §6. |
| 5 Interfaces/ACL | À faire | Voir mission §7. |
| 6 Intégration finale | Partielle : 6A livrée, adaptations SNMP livrées avec Phase 3 | Autres travaux de mission §8 différés ; RSA reste exclu. |
| 7 Validation finale | À faire | Équipe : oracles, cas limites et non-régression. |

## 4. Invariants et décisions déjà prises
- `configuration_only` (défaut) : 88 contrôles (85 automatiques + 3 manuels), 1.5.1 et RSA 2.1.1.1.3 exclus. `enriched` : 89 (86 automatiques + 3 manuels), 1.5.1 réintégré uniquement via transaction opérationnelle valide ; RSA toujours exclu. Catalogue normatif inchangé.
- Ne pas fusionner les deux contrats par écrasement, ni parser la CLI dans les règles CIS. Reconstruire les preuves côté serveur à chaque requête ; ne pas faire confiance aux faits précalculés du client. Le HMAC interne n'authentifie pas un routeur.
- `show line` : inventaire qualifié complet sans TTY → N/A pour 1.1.5/1.2.8 ; inventaire partiel ne prouve pas l'absence. Distinguer TTY, VTY et numéros absolus/relatifs. Idle EXEC de 1 à 600 s conforme ; 0/never ou >600 s non conforme si preuve qualifiée. Contradictions à examiner.
- 2B / CIS 1.1.5 enrichi : l'absence qualifiée d'association explicite est FAIL même avec une liste `default`. Ce défaut CIS ne prouve pas l'absence d'authentification effective. Console, VTY et mode configuration seule inchangés.
- 1.2.4/1.2.5 ACL VTY nommées : NEEDS_REVIEW tant que compatibilité non qualifiée ; version exacte seule insuffisante. Ne pas inventer une matrice Cisco.
- Protéger secrets et captures ; ne pas journaliser/exporter de CLI brute sensible. Préserver le mode historique. Aucune connexion SSH automatique.
- SNMP : identité utilisateur = pseudonyme + Engine ID, aucun moteur distant écarté implicitement ; privacy manquant ≠ NONE. Groupe priv ≠ preuve AES. Inventaire incomplet ≠ absence. Contexte SNMP requis distinct du besoin de notifications ; aucun usage métier déduit des compteurs.

## 5. Phase 6A — UI minimale livrée
- Audit initial via `/api/analyze`, mode `enriched`, zéro capture ; besoins issus de `operational_evidence.needs`. Mode API `configuration_only` inchangé.
- `web/index.html` : section « Compléter l'audit », commandes/contrôles associés, imports TXT UTF-8 et complétude déclarée inconnue par défaut, remplacement/retrait. Besoins sans parser affichés sans import ; cibles `show line N` générées par le moteur.
- `webapp.py` : `/api/catalog.operational_input` expose les commandes ayant un adaptateur dans le registre et les limites existantes. Aucun parser, normaliseur, règle CIS ou contrat routeur modifié ; futurs adaptateurs reconnus sans liste de commandes dans le JavaScript.
- Captures en mémoire seulement, renvoyées à chaque analyse, effacées au changement de configuration/famille. Affichage du statut de parsing, de la complétude qualifiée et des diagnostics ; aucun affichage de CLI show brute. Exports historiques alimentés par les résultats actualisés ; dernier résultat conservé sur erreur HTTP.
- Procédure manuelle : lancer `.\.venv\Scripts\python.exe webapp.py`, importer une configuration et analyser ; dans « Compléter l'audit », importer `show line`, déclarer sa complétude et relancer ; importer les détails `show line N` demandés puis relancer et exporter. Vérifier remplacement/retrait et remise à zéro après nouvel import de configuration.
- Limite : navigateur automatisé indisponible dans la session ; rendu visuel et sélecteur de fichiers natif non vérifiés. Harnais JavaScript avec DOM simulé relié au serveur/worker réel ; validation approfondie par l'équipe.

## 6. Reprise des tests indépendants
- LAB-A : répertoire `C:\Users\achre\Downloads\LAB-A_PHASE2_SHOW` repéré lors de la recherche ciblée des sources Phase 3 ; contenu non validé ni utilisé dans cette mission. À la reprise des validations, refaire l'audit config seul ; référence historique corrigée : 71 PASS, 0 FAIL, 8 REVIEW, 9 N/A. Anciens exports 59/1/19/9 à ne pas utiliser comme baseline finale.
- Avec inventaire qualifié sans TTY : 1.1.5 et 1.2.8 → N/A ; 1.2.4 et 1.2.5 restent REVIEW si compatibilité inconnue. Projection si seuls ces deux verdicts changent : 71/0/6/11. Vérifier, ne pas présumer.
- Ensuite : captures tronquées et contradictoires, TTY présentes (AAA et timeout), limites 600/601 s, inventaire partiel. Campagne A–F au jalon, via comparateur déterministe, non via analyse LLM de 528 lignes.
- Lancement rapporté : `.\.venv\Scripts\python.exe webapp.py` (exécutable présent, serveur non lancé pendant l'initialisation). API `POST http://127.0.0.1:8000/api/analyze`, champs `configuration`, `os_family`, `input_completeness`, `audit_mode`, `show_outputs` (command/output/declared_completeness) et `security_context` facultatif ; transport et contrat confirmés par lecture ciblée.

## 7. Dernière tâche — Phase 3B G/H/I/L
- Git : HEAD `2a80593`, workspace initial propre. Travaux précédents préservés ; aucun commit/push, sous-agent ni dépendance ajoutée. Historique Phase 3 dans `docs/phase_show_evidence/PHASE_3_SNMP.md` ; aucune validation indépendante complète revendiquée.
- Corpus V2 : `C:\Users\achre\Downloads\PHASE3_VALIDATION_G_L_V2_AUTOMATISE\PHASE3_VALIDATION_G_L_V2`, seuls les running-config G/H/I/L sont lus pour les vérifications ciblées. Aucun oracle ou fichier du corpus modifié, aucune campagne V2 complète relancée.
- Causes reproduites : G/H/L → IncompleteReferenceError ; ports BOOTP inconnus, option ICMP reconnue par TTP mais non représentée/qualifiée, DSCP IPv4 sans règle. I → lignes 90/91/93 UNRECOGNIZED sans indépendance, bloquant le prédicat BGP existant.
- ACL : alias UDP bootpc/bootps 68/67, validations des ports conservées ; ACLEntry étendu de icmp_type/icmp_code StrictInt 0–255, omis si absents, schéma JSON régénéré. Décodeur ICMPv4 fermé, code absent non inventé, options qualifiées seulement après décodage complet. Suppression par prédicat complet, bindings survivants et historique des seules ACE complètes effectivement supprimées conservés.
- QoS : règle source-numbered advanced_qos_match_dscp_ipv4, scope root:class-map et parent immédiat vérifié ; projection dscp/ef/ipv4 avec validation/dispatcher existants. match dscp historique et contrat QoS inchangés ; statistiques historiques des 20 configurations non recalculées.
- BGP : seules les deux formes exactes de politique demandées sont qualifiées, sur voisin/groupe déjà identifié et contexte direct/AF reconnue ; opérandes validés, MAX qualifié conservativement jusqu'à 2147483647. UNRECOGNIZED reste visible ; suffixes, authentification, héritages et voisins dynamiques inconnus restent bloquants via relevant_gap/résolveur existants, inchangés.
- Résultats : STUDENT-IN conserve ses cinq ACE, ports source eq 68 / destination eq 67 et association ; INTERNET-IN conserve quatre ACE dont type 0 sans code inventé ; VOICE/WAN-QOS, priority percent 20, fair-queue et service-policy output conservés. LAB-I : voisin 198.51.100.1 activé avec secret absent confirmé, CIS 3.3.4.1 FAIL / APPLICABLE.
- Fichiers : `normalizer/domains/{acl,qos}.py`, `parser/{routing_coverage,run_ttp,validation}.py`, `schemas/router_contract_v1.{py,schema.json}`, `templates/cisco_ios/advanced/qos.ttp`, `templates/rule_metadata.json`, `tests/test_phase3b_targeted.py`, ce checkpoint et `docs/phase_show_evidence/PHASE_3B_GHIL.md`. PortMatch, TTP ACL, gates de publication/références, catalogue CIS et interface graphique inchangés.
- Vérifications : sélection principale G/H/I/L + égalité schéma publié → 24 réussites (28,03 s) ; après préservation du domaine historique time-range → 8 tests ICMP réussis (15 désélectionnés, 2,48 s) ; deux témoins SNMP/TTY → réussis (6,57 s) ; confirmation explicite du voisin LAB-I → 1 réussite (4,93 s). HTTP/worker réel sur L, réponses strictes, objets/références et exports validés dans les deux modes 88/89. Compilation/imports et diff-check réussis ; commandes exactes dans le rapport 3B.
- Limites / prochaine action : validation indépendante G/H/I/L par l'équipe ; aucun autre domaine ni Phase 4 commencé. Noms ICMPv4 uniquement, aucune extrapolation ICMPv6 ; variantes BGP non qualifiées restent prudentes. Redémarrer un éventuel ancien serveur après modification du contrat pour éviter l'incident de parent HTTP obsolète rencontré en 2C.

Règle de maintenance : conserver ce fichier court (objectif 80–120 lignes maximum), remplacer les informations obsolètes plutôt qu'ajouter des journaux. Écrire un checkpoint après chaque sous-tâche fonctionnelle, avant une campagne longue et avant de terminer. Réconcilier avec Git et le code ciblé au démarrage. Archiver les rapports détaillés ailleurs et les référencer plutôt que les recopier. Ne pas consigner les secrets ni les sorties CLI brutes. Ne pas démarrer la phase suivante sans demande.
