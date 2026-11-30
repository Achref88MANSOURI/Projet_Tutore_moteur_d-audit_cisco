# DEVELOPMENT_STATE — Cisco Audit Engine

> Checkpoint vivant, mis à jour le 2026-11-30 après l’intégration de l’audit local XE 17 sur running-config all.

## 1. Objectif et sources de vérité
- Workspace : `C:\Users\achre\tutoré\network-config-normalizer-ttp`.
- Audit déterministe des configurations selon CIS IOS 15 v4.1.1 et CIS IOS XE 17.x v2.2.2, niveaux 1 et 2. IOS 15 accepte les sorties show importées manuellement.
- Règles permanentes : `AGENTS.md`. Spécification : `MISSION_CODEX_AUDIT_SHOW.md` (racine). Lire uniquement la section utile.
- HEAD vérifié `9b6be0a820f6847fa78cb1343b198467e4e66247` (ios 17 cis interface). Seul le package local `xe17_runall_local_update/` était non suivi avant intervention.

## 2. Carte technique (présence vérifiée ; relire les contrats si touchés)
- Configuration brute → TTP → `RouterContractV1` + `ConfigurationEvidence`.
- Captures show → `show_parsers/` → `schemas/operational_evidence_v1.py` → `OperationalEvidenceV1`.
- Contexte métier déclaré et faits scellés → `audit/resolvers/effective_configuration.py` → `audit/cis.py:audit_cis_normalized` → rapport CIS.
- `cis_operation.py`, `web_analysis.py`, `webapp.py` : orchestration, contrat API, worker isolé et HTTP. `web/index.html` : interface et exports historiques.
- `show_parsers/{platform,terminal,registry,preflight,transaction,needs}.py` : parsing plateforme/TTY, validation, scellement et besoins.
- `audit/resolvers/terminal_lines.py`, `audit/rules/{terminal_lines,cis_scope,cis_relations}.py` : résolution et contrôles concernés par Phase 2.
- `show_parsers/snmp.py`, `audit/{resolvers,rules}/snmp.py` : adaptateurs, corrélation et prédicats opérationnels SNMP ; `docs/phase_show_evidence/PHASE_3_SNMP.md` : sources, formats, limites et procédure.
- `show_parsers/{rsa,ssh}.py` et `audit/{resolvers,rules}/rsa_ssh.py` traitent les preuves et verdicts RSA/SSH. Le rapport `docs/phase_show_evidence/PHASE_4_RSA_SSH.md` documente les formats, les arbitrages et la vérification.
- `show_parsers/{cdp,logging,terminal}.py` et `audit/{resolvers,rules}/ios_services.py` traitent CDP, Syslog, AUX, BOOTP et IP Source Routing. Le rapport `docs/phase_show_evidence/PHASE_5_CDP_LOGGING_AUX.md` détaille les décisions.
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
| 3 SNMP | Livrée | Six adaptateurs, preuves typées et scellées, contrôles SNMP enrichis et contexte métier. |
| 3B G/H/I/L | Validation indépendante réussie selon l’équipe | V2 après correction. 24/24 scénarios, 42/42 requêtes HTTP et 3 927 assertions satisfaites. |
| 4 RSA/SSH | Implémentée et testée par l’équipe | V2 sur `49ce71b` donne 63/73 scénarios, 91/91 réponses HTTP 200 et 9 504/9 516 assertions. Les 12 écarts ciblés concernent les verdicts et les besoins. |
| 4B RSA/SSH | Validation indépendante réussie | Rejeu V2 archivé `RESULTATS_PHASE4_GL_V2_20261129_200658_823453`. 73/73 scénarios, 91/91 HTTP 200 et 9 516/9 516 assertions. |
| 5 CDP, Syslog, AUX, BOOTP et IP Source Routing | Implémentée. Campagne V1 consultée | 110/125 scénarios, 143/143 HTTP 200, 12 102/12 118 assertions et 1 345/1 345 assertions CIS. Les 16 écarts sont des attentes du harnais. |
| 5B Diagnostic et corrections | Vérifications ciblées réussies | P46, remises au défaut trap. Contradictions AUX entre inventaire et détail ou entre sélection configurée et `all` observé. Rejeu indépendant à réaliser par l’équipe. |
| 6 Intégration finale | Partielle, 6A livrée | Adaptations SNMP et RSA/SSH disponibles dans l’interface dynamique. Autres travaux au §8 de la mission. |
| 7 Validation finale | À faire | Équipe : oracles, cas limites et non-régression. |

## 4. Invariants et décisions déjà prises
- `configuration_only` (défaut) compte 88 contrôles, dont 85 automatiques et 3 manuels, avec 1.5.1 et 2.1.1.1.3 exclus. `enriched` compte 90 contrôles, dont 87 automatiques et 3 manuels, avec 53 Level 1 et 37 Level 2. Une transaction opérationnelle valide définit le mode enrichi.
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

## 7. Phase 4B RSA/SSH

- Reproduction locale des quatre causes sur R04, R05, R20, R21, R22, R32 et R34 à partir du corpus indépendant V2 en lecture seule. Détail des règles, fichiers, tests et instructions dans `docs/phase_show_evidence/PHASE_4B_RSA_SSH.md`. Les sources normatives et formats restent décrits dans `PHASE_4_RSA_SSH.md`.
- `2.1.1.2` conserve le FAIL d’une version 1 configurée et qualifiée sans capture SSH. Le finding sépare le réglage et l’activation du service. Les captures rejetées et les contradictions restent à examiner.
- `2.1.1.1.3` traite comme contradiction une clé sélectionnée absente de l’inventaire complet alors que SSH est observé actif. Une clé faible individuelle qualifiée reste un FAIL même avec inventaire partiel. Le PASS et l’absence déduite restent soumis à la complétude. Une syntaxe inconnue avant les données empêche d’utiliser une clé en preuve individuelle. R29 sans `Key type` reste qualifié.
- Les états privés du résolveur pilotent la demande RSA. Ils écartent la redemande d’un inventaire déjà qualifié quand la liaison SSH reste indéterminée. Schémas, seuils CIS et limites de 16 captures, 256 Kio par capture et 1 Mio cumulé sont conservés.
- Vérifications locales réussies. 55 tests pytest ciblés, 1 ignoré pour ZIP facultatif absent, trois réponses HTTP 200, exports 88/90 et témoins SNMP/TTY. Les oracles ciblés de 12 variantes RSA/SSH, trois étapes LAB-H et deux mutations SNMP correspondent. Les 88 findings et le document normalisé LAB-H en configuration seule correspondent à la référence archivée. Compilation et `git diff --check` réussis.
- Rejeu indépendant V2 confirmé par `synthese.json` dans l’archive `RESULTATS_PHASE4_GL_V2_20261129_200658_823453`. L’archive indique un workspace avec modifications sur `49ce71b`.

## 8. Phase 5 CDP, Syslog et AUX

- Corrélation des observations qualifiées pour 2.1.2, 2.2.1, 2.2.3, 2.2.5 et 1.2.11. Les captures Syslog projettent les paramètres typés de l’en-tête. Le buffer et les destinations n’entrent pas dans le contrat public.
- Résolution de la dernière commande couverte et des défauts IOS 15 pour 2.1.2, 2.1.3 et 3.1.1. CDP exige un modèle qualifié pour appliquer l’exception Cisco 10000. BOOTP traite séparément le serveur BOOTP et l’ignorance des requêtes par DHCP. Le document normalisé reste la représentation de la configuration.
- Les besoins structurés regroupent les contrôles par commande et ciblent AUX par numéro absolu résolu. Les conflits qualifiés expliquent une revue avec les sources disponibles. L’interface montre les champs recherchés et les observations publiques pertinentes.
- 42 tests ciblés réussis, dont HTTP, exports 88/90 et témoins RSA/SSH/SNMP/TTY. Rejeu final de 11 tests après le dernier ajustement Syslog, compilation, rendu JavaScript avec DOM simulé et `git diff --check` réussis. Comparaison en configuration seule de LAB-G et LAB-H avec l’archive Phase 4B. Les documents normalisés correspondent et trois verdicts évoluent, tous pour BOOTP ou IP Source Routing.

## 9. Phase 5B

- P46 a reproduit `logging_trap_effective` non couvert après `no logging trap`. Le reset est désormais couvert et peut établir le seuil `informational` sur IOS 15M&T qualifié, sans valeur synthétique dans `RouterContractV1`. P46 revient `PASS` avec la capture de version. P18 et P36 restent en revue, P35 conserve `PASS`.
- AUX compare le type qualifié du détail avant de déduire l’absence à partir du tableau. Le transport `all` observé contredit une liste configurée limitée. La structure des transports, les diagnostics de pagination et la projection des captures CDP contradictoires sont compatibles avec le contrat existant.
- 48 tests ciblés réussis, huit cas du corpus rejoués en lecture seule, P46 HTTP 200, exports 88/90, compilation et `git diff --check`. Les fichiers, causes, sources et limites sont dans [le rapport Phase 5B](phase_show_evidence/PHASE_5B_DIAGNOSTIC.md).
- Reprise indépendante par l’équipe. Adapter les assertions AUX aux champs structurés, accepter `PARTIAL` sans faits en cas de pagination ou de contradictions CDP, puis rejouer la campagne.

## 10. Parsing et normalisation IOS XE 17.x

- Extension de la chaîne TTP → validation → RouterContractV1 en mode `iosxe`. HTTP/HTTPS, WebAuth, Syslog login et archive, NTP, SSH et SNMPv3 SHA-2. Schéma JSON régénéré, masquage et provenance vérifiés à cette étape.
- Le corpus synthétique couvre 17.6, 17.9 et 17.12. Tests ciblés du corpus et du schéma réussis. LAB-H et LAB-I en mode IOS 15 donnent chacun 88 couples verdict/applicabilité identiques à `ea91862` et le même document normalisé.
- Suite complète sur `ea91862` puis après intégration. 432 puis 447 réussites, 4 ignorés et les mêmes 5 échecs préexistants. Compilation, export CLI et `git diff --check` réussis. La qualification par image sur matériel reste à faire. Sources, résultats détaillés et matrice dans [le rapport de parsing IOS XE 17](IOS_XE_17_PARSING_NORMALIZATION.md).

## 11. Audit CIS IOS XE 17.x v2.2.2

- Catalogue vérifié contre le PDF local. Profil cumulatif de 84 contrôles, dont 51 automatiques et 33 manuels. Sept prédicats XE et 44 adaptateurs qualifiés raccordés dans `audit/cis_xe17.py` et `audit/rules/xe17.py`. Les arbitrages non établis restent en revue.
- Sélection du référentiel dans le moteur, la CLI, l’API et l’interface. L’audit XE utilise la configuration seule et exige la provenance scellée pour conclure. Périmètres IOS 15 de 88 et 90 contrôles et flux de captures historiques conservés.
- Cinq tests existants réussis. Compilation, imports, schéma, syntaxe JavaScript, registre, exports CLI et `git diff --check` vérifiés. Application réelle avec HTTP 200 pour les trois fixtures XE existantes, provenance disponible et compteurs 84/51/33. Version incompatible rejetée en HTTP 422.
- Prochaine action pour l’équipe. Validation manuelle des verdicts et des téléchargements HTML/CSV sur les configurations cibles. Sources, fichiers et procédure dans [le rapport d’intégration CIS XE 17](IOS_XE_17_CIS_AUDIT_INTEGRATION.md).

## 12. Simplification de l’interface

- `web/index.html` propose les deux systèmes, l’import ou la saisie, puis l’analyse. Le profil cumulatif et le mode sont automatiques. La configuration est supposée complète. Seul IOS 15 affiche les preuves complémentaires après l’analyse initiale et demande la complétude des captures.
- Un changement de système conserve la configuration et son nom, réinitialise résultats, filtres, statistiques, captures et exports, annule les requêtes côté navigateur et recharge immédiatement les métadonnées. Les réponses obsolètes sont ignorées. Le manifeste IOS 15 conserve son identifiant d’archive historique.
- Compilation, imports, syntaxe JavaScript, cohérence des registres et `git diff --check` vérifiés. Application réelle sur localhost, interface, santé, catalogues et manifestes disponibles en HTTP 200. Périmètres métadonnées IOS 15 de 88/90 et XE de 84 (51 automatiques, 33 manuels).
- Le contrôle interactif s’est arrêté avant l’ouverture de la page, l’outil n’ayant pas pu identifier l’URL d’Opera. Requêtes, annulation et exports relus statiquement. Aucun audit de configuration lancé pendant cette mission.
- Reprise manuelle. Lancer `.\.venv\Scripts\python.exe webapp.py`, puis ouvrir `http://127.0.0.1:8000`. Vérifier le basculement en cours d’analyse, les exports et les verdicts sur les fichiers de l’équipe.

## 13. Dernière tâche — Audit local XE 17 sur running-config all

- Source Web/Python qualifiée sans choix supplémentaire. Les enveloppes laissent les numéros intacts. Sans `end`, la capture est partielle. Sans écho, son origine est déclarée et sa complétude au mieux inconnue. Autorisations HTTP AAA séparées du login et schéma RouterContractV1 régénéré.
- Périmètre XE conservé à 84 contrôles (51 Automated, 33 Manual). La politique locale traite les exceptions métier et les trois contrôles topologiques comme des motifs de revue. Le registre Python facultatif totalise 19 commandes, dont 12 adaptateurs historiques. Le rapprochement conserve le rapport configuré et peut seulement ramener un verdict en revue.
- 19 modules compilés, imports, quatre règles TTP chargées, modèles et schéma vérifiés. Métadonnées des 84 contrôles comparées au PDF local. Syntaxe JavaScript et `git diff --check` réussis. Interface, santé, catalogues et manifestes réels en HTTP 200, avec les périmètres IOS 15 de 88/90 et XE de 84.
- Reprise par l’équipe sur les captures d’équipement. Aucune configuration ni capture complémentaire n’a été analysée pendant l’intégration. Procédure, fichiers et variantes non couvertes dans [le rapport d’audit local XE 17](IOS_XE17_RUN_ALL_LOCAL_AUDIT.md).

Règle de maintenance : conserver ce fichier court (objectif 80–120 lignes maximum), remplacer les informations obsolètes plutôt qu'ajouter des journaux. Écrire un checkpoint après chaque sous-tâche fonctionnelle, avant une campagne longue et avant de terminer. Réconcilier avec Git et le code ciblé au démarrage. Archiver les rapports détaillés ailleurs et les référencer plutôt que les recopier. Ne pas consigner les secrets ni les sorties CLI brutes. Ne pas démarrer la phase suivante sans demande.
