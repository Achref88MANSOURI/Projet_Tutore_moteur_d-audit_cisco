# DEVELOPMENT_STATE — Cisco Audit Engine

> Checkpoint vivant, mis à jour le 2026-12-01 après les corrections du lot 02 XE 17.

## 1. Objectif et sources de vérité
- Workspace : `C:\Users\achre\tutoré\network-config-normalizer-ttp`.
- Audit déterministe des configurations selon CIS IOS 15 v4.1.1 et CIS IOS XE 17.x v2.2.2, niveaux 1 et 2. Les deux parcours acceptent des sorties show importées manuellement.
- Règles permanentes : `AGENTS.md`. Spécification : `MISSION_CODEX_AUDIT_SHOW.md` (racine). Lire uniquement la section utile.
- HEAD de départ vérifié `a230ca7231b71823c74fe6a85d8b866520e1e13e`. Le workspace était propre au démarrage du lot 02.

## 2. Carte technique (présence vérifiée ; relire les contrats si touchés)
- Configuration brute → TTP → `RouterContractV1` + `ConfigurationEvidence`.
- Captures show → `show_parsers/` → `schemas/operational_evidence_v1.py` → `OperationalEvidenceV1`.
- Contexte métier déclaré et faits scellés → `audit/resolvers/effective_configuration.py` → `audit/cis.py:audit_cis_normalized` → rapport CIS.
- `cis_operation.py`, `web_analysis.py`, `webapp.py` : orchestration, contrat API, worker isolé et HTTP. `web/index.html` : interface et exports historiques.
- `show_parsers/` et `audit/resolvers/terminal_lines.py` traitent le parsing, le scellement et la résolution des preuves plateforme/TTY.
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
- Parcours IOS 15 via `/api/analyze`. Audit initial enrichi à zéro capture, besoins issus de `operational_evidence.needs`, cibles dynamiques et adaptateurs annoncés par `/api/catalog`. Les captures restent en mémoire. Les exports utilisent les résultats actualisés.
- Parcours `show line` puis `show line N` vérifié via le serveur et le worker réels avec un DOM simulé. Rendu visuel et sélecteur natif à vérifier par l’équipe.

## 6. Reprise des tests indépendants
- LAB-A, configuration seule. Référence historique corrigée à 71 PASS, 0 FAIL, 8 REVIEW et 9 N/A. Campagne A–F via le comparateur déterministe.
- Validation TTY à reprendre avec inventaire partiel ou sans TTY, captures contradictoires, AAA et limites de 600/601 secondes.

## 7. Phase 4B RSA/SSH

- Reproduction locale des quatre causes sur R04, R05, R20, R21, R22, R32 et R34 à partir du corpus indépendant V2 en lecture seule. Détail des règles, fichiers, tests et instructions dans `docs/phase_show_evidence/PHASE_4B_RSA_SSH.md`. Les sources normatives et formats restent décrits dans `PHASE_4_RSA_SSH.md`.
- `2.1.1.2` conserve le FAIL d’une version 1 configurée et qualifiée sans capture SSH. Le finding sépare le réglage et l’activation du service. Les captures rejetées et les contradictions restent à examiner.
- `2.1.1.1.3` traite comme contradiction une clé sélectionnée absente de l’inventaire complet alors que SSH est observé actif. Une clé faible individuelle qualifiée reste un FAIL même avec inventaire partiel. Le PASS et l’absence déduite restent soumis à la complétude. Une syntaxe inconnue avant les données empêche d’utiliser une clé en preuve individuelle. R29 sans `Key type` reste qualifié.
- Les états privés du résolveur pilotent la demande RSA. Ils écartent la redemande d’un inventaire déjà qualifié quand la liaison SSH reste indéterminée. Schémas, seuils CIS et limites de 16 captures, 256 Kio par capture et 1 Mio cumulé sont conservés.
- Vérifications locales réussies. 55 tests pytest ciblés, 1 ignoré pour ZIP facultatif absent, trois réponses HTTP 200, exports 88/90 et témoins SNMP/TTY. Les oracles ciblés de 12 variantes RSA/SSH, trois étapes LAB-H et deux mutations SNMP correspondent. Les 88 findings et le document normalisé LAB-H en configuration seule correspondent à la référence archivée. Compilation et `git diff --check` réussis.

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

## 12. Simplification de l’interface

- `web/index.html` propose les deux systèmes, l’import ou la saisie, puis l’analyse. Le profil cumulatif et le mode sont automatiques. La configuration est supposée complète. Seul IOS 15 affiche les preuves complémentaires après l’analyse initiale et demande la complétude des captures.
- Un changement de système conserve la configuration et son nom, réinitialise résultats, filtres, statistiques, captures et exports, annule les requêtes côté navigateur et recharge immédiatement les métadonnées. Les réponses obsolètes sont ignorées. Le manifeste IOS 15 conserve son identifiant d’archive historique.
- Compilation, imports, syntaxe JavaScript, cohérence des registres et `git diff --check` vérifiés. Application réelle sur localhost, interface, santé, catalogues et manifestes disponibles en HTTP 200. Périmètres métadonnées IOS 15 de 88/90 et XE de 84 (51 automatiques, 33 manuels).

## 13. Audit local XE 17 sur running-config all

- Source Web/Python qualifiée sans choix supplémentaire. Les enveloppes laissent les numéros intacts. Sans `end`, la capture est partielle. Sans écho, son origine est déclarée et sa complétude au mieux inconnue. Autorisations HTTP AAA séparées du login et schéma RouterContractV1 régénéré.
- Périmètre XE conservé à 84 contrôles (51 Automated, 33 Manual). La politique locale traite les exceptions métier et les trois contrôles topologiques comme des motifs de revue. Le registre Python facultatif totalise 19 commandes, dont 12 adaptateurs historiques. Le rapprochement conserve le rapport configuré et peut seulement ramener un verdict en revue.
- 19 modules compilés, imports, quatre règles TTP chargées, modèles et schéma vérifiés. Métadonnées des 84 contrôles comparées au PDF local. Syntaxe JavaScript et `git diff --check` réussis. Interface, santé, catalogues et manifestes réels en HTTP 200, avec les périmètres IOS 15 de 88/90 et XE de 84.
- Reprise par l’équipe sur les captures d’équipement. Aucune configuration ni capture complémentaire n’a été analysée pendant l’intégration. Procédure, fichiers et variantes non couvertes dans [le rapport d’audit local XE 17](IOS_XE17_RUN_ALL_LOCAL_AUDIT.md).

## 14. Phase 6 — Audit enrichi dynamique XE 17

- Base propre `b25806906ad7f917d7827361cf605dc54d21bd66`. Le premier audit XE renvoie des besoins sans capture. L’actualisation reconstitue les preuves à partir du fichier original et des sorties brutes. Le worker publie les rapports configuré et actualisé. Le périmètre reste 84/51/33.
- Résolution ciblée SSH, SNMP, lignes, HTTP/HTTPS, Syslog et NTP. RSA, version SSH et utilisateurs SNMPv3 gardent leur classification manuelle. Les contradictions, les incertitudes de source et les dépendances métier ou topologiques restent en revue. Le registre IOS 15 conserve 12 adaptateurs et son périmètre 88/90.
- Compilation, imports, Pydantic, registres, catalogue et matrice, syntaxe JavaScript et `git diff --check` vérifiés. HTTP 200 pour les endpoints publics et pour les deux modes XE sur le même fichier déjà présent, sans capture complémentaire.

## 15. Corrections génériques après le lot 01 XE 17

- Qualification des absences, SSH à 60 secondes, console, NTP, Loopback, Syslog, constats manuels, HTTP ACL et DHCP. Deux attentes historiques SSH restent obsolètes. Sources et vérifications dans [le rapport des corrections](IOS_XE17_ROOT_CAUSE_REMEDIATION.md).

## 16. Consolidation XE 17

- Association ACL VTY et sources Syslog/NTP vérifiées par portée. WebAuth distingue absence qualifiée et aperçu. Inventaires SNMP et AUX/VTY exigent une qualification adaptée. Les conflits qualifiés bloquent les promotions, et l’empreinte `analysis_revision` est disponible dans le profil et les exports XE.
- Compilation de 17 modules, modèles et schéma, 84 contrôles, 9 déclarations TTP ajoutées, syntaxe JS et `git diff --check` vérifiés. Huit requêtes HTTP 200, dont deux analyses sur une entrée existante. Lot 02 réservé à l’équipe.
- Reprise sur captures réelles pour les associations WebAuth, les identités de lignes et les variantes VRF. Causes, sources, fichiers et procédure dans [le rapport de consolidation](IOS_XE17_CONSOLIDATION_REMEDIATION.md).

## 17. Lot 02 XE 17

- A–C · Applicabilité OSPFv2 pour les clés d’interface, portées AAA/VRF et objets IKEv2 masqués, avec diagnostics des relations VPN. Règles, templates, normalisation et schéma mis à jour.
- D–F · ACL VTY IPv4 et constat IPv6, qualification agent SNMP en amont des besoins, résultats techniques Manual et matrice des 33 contrôles. Périmètre officiel 84/51/33. [Rapport, fichiers et procédure](IOS_XE17_LOT02_REMEDIATION.md)
- Vérifications techniques ciblées, 12 anciens JSON du lot valides et six endpoints locaux en HTTP 200. Reprise par l’équipe pour vérifier les prédicats et les variantes sur captures réelles. Aucun rejeu de campagne.

## 18. Consolidation XE 17 après les lots 02 et 03

- A–B · Validation directionnelle IKEv2 par règle, masquage des formes de retrait incertaines et diagnostic distinct des références VPN et du matériel PSK. `parser/`, `normalizer/domains/ikev2.py`, `audit/resolvers/vpn.py`.
- C–D · SNMP rapproche les identités, contextes et moteurs. NTP 2.3.2 évalue une déclaration externe par portée et publie séparément les observations rattachables. `audit/cis_xe17.py`, `audit/resolvers/xe17_local.py`, `audit/rules/xe17_configured.py`.
- E–G · Résultats Manual CDP, SNMP, BOOTP, PAD et TFTP, garde des sélecteurs OSPF et diagnostics IKEv2 bornés. [Rapport et procédure](IOS_XE17_LOT03_CONSOLIDATION.md). Les deux archives citées sont indisponibles sous `test/`.
- Vérifications techniques réussies. 16 modules, 36 JSON archivés, 44 règles TTP IKEv2 et six endpoints HTTP 200. Prochaine étape par l’équipe sur captures indépendantes, avec contrôle des omissions de projection et des conflits entre sources.
- Hotfix P0 sur `8edc35d`. Import `vty_bindings` rétabli dans `audit/cis_xe17.py` pour le contrôle Manual 1.2.4. Compilation, imports et recherche de nouveaux noms globaux non résolus sur les 16 modules concernés. Une analyse de XE06 a produit les 84 résultats attendus et le constat technique 1.2.4.

## 19. Décisions IOS XE 17

- Sur `76e20b9d`, `audit/`, `show_parsers/` et `normalizer/` séparent l’état de l’agent SNMP, l’inventaire persistant et la politique de notification. Les prédicats XE 1.5.7 et 1.5.8 suivent les pages 86 et 88. Le profil conserve 84 contrôles, dont 51 Automated et 33 Manual.
- La planification réserve les places en priorité aux décisions après le prérequis de plateforme. Les besoins différés restent visibles à la limite de 16 captures. Le contrôle 2.2.1 conserve l’ambiguïté normative et présente l’état configuré d’archive. Les sources AAA, Syslog, NTP et TFTP décrivent les relations configurées. Le contrôle 1.1.5 signale l’ambiguïté de l’authentification locale.
- 106 tests ciblés réussis, 34 analyses synthétiques avec validation du modèle de réponse et 12 modules compilés. L’autorisation des destinataires, les types de traps dont la sélection reste ambiguë et la livraison effective demandent des preuves distinctes. Les variantes de matériel restent à qualifier sur captures indépendantes.
- Hotfix sur `47abfe3`. `CommandTarget` canonicalise les arguments de `show ip interface` pour le registre, la résolution et les besoins. Les cibles ambiguës restent sans association. Les 15 captures originales du seul scénario V2 VPN IKEv2 ont été relues. `Tunnel41` et `Tunnel42` étayent le PASS technique 3.1.2, sans demande redondante ni limite artificielle. Les 84 verdicts officiels, les applicabilités et le document normalisé correspondent à l’archive. Compilation, imports et `git diff --check` réussis. La campagne indépendante reste à rejouer par l’équipe.

## 20. Rapport HTML allégé

- `web/index.html` présente les constats de non-applicabilité qualifiés avec le verdict CIS en second plan. Les fiches regroupent les motifs, limites et preuves. Les rubriques « Contrôles à vérifier » et « Commandes complémentaires » ont été retirées du rapport HTML et de son sommaire.
- Quatre rapports archivés IOS 15 et XE 17 rendus hors ligne dans les deux modes. Statistiques officielles, preuve masquée, filtres, impression A4 et exports JSON/CSV comparés à la version précédente. Vérification limitée à la présentation.

## 21. Exports utilisateur Cisco

- Le dashboard et `audit_cli.py` produisent `Audit_<hostname>.zip`. Le ZIP contient le rapport HTML, le JSON normalisé et l’audit CIS détaillé. Le dashboard ajoute le JSON des preuves si des captures ont été traitées. Les téléchargements individuels reprennent ces fichiers. La projection API historique et le rapport configuré de comparaison restent disponibles dans la réponse d’analyse.
- Cinq ZIP téléchargés via Edge et deux ZIP CLI vérifiés sur des résultats archivés. Noms des entrées, CRC, verdicts, compteurs et correspondance des fichiers individuels vérifiés. La modification du contexte et le changement de référentiel bloquent les exports. Compilation Python, syntaxe JavaScript et `git diff --check` réussis. Les assertions historiques de téléchargement CSV sont conservées dans les tests et ne décrivent plus l’interface.
- Compatibilité rétablie avec le rendu HTML du script de publication V2 par la restauration de son repère d’extraction et l’inclusion de la détection des captures dans le bloc extrait. Les 180 assertions du lot initial étaient satisfaites. Les dix rapports configurés et enrichis ont été régénérés et rapprochés des verdicts archivés, sans nouvelle analyse.

## 22. Accès aux captures show

- `web/index.html` permet d’ajouter une capture même hors des demandes du moteur. Le sélecteur reprend les 12 commandes IOS 15 ou les 19 commandes XE 17 de `/api/catalog`. L’API fournit les formats d’arguments issus de la validation des cibles. Le choix de complétude et les limites de taille et de nombre s’appliquent aux imports.
- Neuf tests ciblés réussis. Dans Edge, vérification de toutes les options du sélecteur et de six captures issues de deux scénarios existants, dont un détail de ligne, d’interface et d’ACL. Les six routes API ont répondu pendant ces parcours. Compilation Python, syntaxe JavaScript et `git diff --check` vérifiées.

Règle de maintenance : conserver ce fichier court (objectif 80–120 lignes maximum), remplacer les informations obsolètes plutôt qu'ajouter des journaux. Écrire un checkpoint après chaque sous-tâche fonctionnelle, avant une campagne longue et avant de terminer. Réconcilier avec Git et le code ciblé au démarrage. Archiver les rapports détaillés ailleurs et les référencer plutôt que les recopier. Ne pas consigner les secrets ni les sorties CLI brutes. Ne pas démarrer la phase suivante sans demande.
