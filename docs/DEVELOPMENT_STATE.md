# DEVELOPMENT_STATE — Cisco Audit Engine

> Checkpoint vivant, mis à jour le 2026-11-29 après l’implémentation et les vérifications ciblées de la Phase 4 RSA/SSH. La validation indépendante de la Phase 4 relève de l’équipe.

## 1. Objectif et sources de vérité
- Workspace : `C:\Users\achre\tutoré\network-config-normalizer-ttp`.
- Objectif : audit déterministe Cisco IOS 15, enrichi par des sorties show importées manuellement ; CIS IOS 15 v4.1.1, niveaux 1+2.
- Règles permanentes : `AGENTS.md`. Spécification : `MISSION_CODEX_AUDIT_SHOW.md` (racine). Lire uniquement la section utile.
- HEAD vérifié `bc95d1c275dce92f164671bb54365787d189dc96`. Le workspace était propre avant la Phase 4. Les corrections 3B sont intégrées au commit de référence et les changements Phase 4 sont locaux.

## 2. Carte technique (présence vérifiée ; relire les contrats si touchés)
- Configuration brute → TTP → `RouterContractV1` + `ConfigurationEvidence`.
- Captures show → `show_parsers/` → `schemas/operational_evidence_v1.py` → `OperationalEvidenceV1`.
- Contexte métier déclaré et faits scellés → `audit/resolvers/effective_configuration.py` → `audit/cis.py:audit_cis_normalized` → rapport CIS.
- `cis_operation.py`, `web_analysis.py`, `webapp.py` : orchestration, contrat API, worker isolé et HTTP. `web/index.html` : interface et exports historiques.
- `show_parsers/{platform,terminal,registry,preflight,transaction,needs}.py` : parsing plateforme/TTY, validation, scellement et besoins.
- `audit/resolvers/terminal_lines.py`, `audit/rules/{terminal_lines,cis_scope,cis_relations}.py` : résolution et contrôles concernés par Phase 2.
- `show_parsers/snmp.py`, `audit/{resolvers,rules}/snmp.py` : adaptateurs, corrélation et prédicats opérationnels SNMP ; `docs/phase_show_evidence/PHASE_3_SNMP.md` : sources, formats, limites et procédure.
- `show_parsers/{rsa,ssh}.py` et `audit/{resolvers,rules}/rsa_ssh.py` traitent les preuves et verdicts RSA/SSH. Le rapport `docs/phase_show_evidence/PHASE_4_RSA_SSH.md` documente les formats, les arbitrages et la vérification.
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
| 4 RSA/SSH | Implémentée et vérifiée techniquement | Deux adaptateurs, réintégration de 2.1.1.1.3 et preuves pour trois contrôles SSH. Validation indépendante à réaliser. |
| 5 Interfaces/ACL | À faire | Voir mission §7. |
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

## 7. Dernière tâche — Phase 4 RSA/SSH

- Le PDF CIS local a été relu aux pages imprimées 94–101 et les formats ont été vérifiés dans les sources Cisco. Les exemples A/B du ZIP fourni ont été lus comme données synthétiques. L’historique G/H/I/L demeure dans `docs/phase_show_evidence/PHASE_3B_GHIL.md`.
- L’inventaire RSA typé conserve les usages et les métadonnées reconnues. Le décodeur accepte le DER public canonique et compare sa taille avec l’annonce. L’évaluateur utilise la sélection explicite qualifiée. Une demande générique de clé dans une capture SSH qualifiée peut établir le prérequis manquant. Une taille annoncée seule, une clé implicite et les formats anciens non qualifiés restent à examiner.
- Les propriétés `show ip ssh` alimentent timeout, retries et version sans écraser le running-config. Timeout 61–120 et zéro restent `NORMATIVE_AMBIGUITY`. Une désactivation ne qualifie aucun PASS de version. Les politiques de timeout et de retries explicitement configurées restent évaluables.
- `requirements.lock` et `wheelhouse/` ajoutent cryptography 50.0.2, cffi 2.1.1 et pycparser 3.12. L’installation locale s’est faite hors ligne depuis les wheels du projet. Les paramètres de taille et de cardinalité restent à 16 captures, 256 Kio par capture et 1 Mio cumulé. Les captures globales consomment ce même budget, dont le solde est disponible pour les détails TTY.
- La sélection pytest RSA/SSH, UI et témoins SNMP/TTY a donné 31 réussites en 59,76 s, suivies de 2 réussites en 20,54 s après le garde-fou de complétude pour l’absence RSA. Le parcours HTTP réel valide le JSON, les exports et les périmètres 88/90. Dans A/B, les rapports de configuration seule correspondent à l’évaluateur de HEAD avec les mêmes faits normalisés. Le rapport Phase 4 donne les fichiers, les commandes et les limites.
- Reprise par l’équipe pour la validation indépendante de la Phase 4. Pour un essai manuel, installer le verrou avec `setup.ps1` et redémarrer le serveur avant d’importer les captures. La Phase 5 demeure à faire.

Règle de maintenance : conserver ce fichier court (objectif 80–120 lignes maximum), remplacer les informations obsolètes plutôt qu'ajouter des journaux. Écrire un checkpoint après chaque sous-tâche fonctionnelle, avant une campagne longue et avant de terminer. Réconcilier avec Git et le code ciblé au démarrage. Archiver les rapports détaillés ailleurs et les référencer plutôt que les recopier. Ne pas consigner les secrets ni les sorties CLI brutes. Ne pas démarrer la phase suivante sans demande.
