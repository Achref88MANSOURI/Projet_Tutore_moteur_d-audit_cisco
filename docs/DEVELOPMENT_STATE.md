# DEVELOPMENT_STATE — Cisco Audit Engine

> Checkpoint vivant, mis à jour le 2026-11-29 après la Phase 3 SNMP. Implémentation et vérifications techniques ciblées terminées ; validation indépendante à réaliser par l'équipe. Phase 4 non commencée.

## 1. Objectif et sources de vérité
- Workspace : `C:\Users\achre\tutoré\network-config-normalizer-ttp`.
- Objectif : audit déterministe Cisco IOS 15, enrichi par des sorties show importées manuellement ; CIS IOS 15 v4.1.1, niveaux 1+2.
- Règles permanentes : `AGENTS.md`. Spécification : `MISSION_CODEX_AUDIT_SHOW.md` (racine). Lire uniquement la section utile.
- HEAD actuel : `f8b95aa` — `Add operational evidence parsing and enhance CIS audit with show commands`. Corrections locales 2B/2D et Phase 3 non committées, détail au §7. Ne jamais réinitialiser le travail existant.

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

## 7. Dernière tâche — Phase 3 SNMP
- Git : HEAD `f8b95aa`, aucun commit/push. Les cinq fichiers déjà modifiés au démarrage (règle TTY, checkpoint, schéma opérationnel, preflight, parser terminal) sont préservés. Aucun sous-agent, aucune nouvelle dépendance, aucune Phase 4.
- Historique : A1/A4/B3 et C7 confirmés par l'équipe ; 2D a rétabli CAPTURE_REQUIRED pour `show line 2` après rejet INVALID / LINE_ID_MISMATCH. En 2C, ancien parent HTTP incompatible avec le worker corrigé par redémarrage ; aucune validation de contrat assouplie.
- Sources : benchmark local IOS 15 v4.1.1 retrouvé dans Downloads (pages SNMP uniquement), références Cisco ciblées ; détails dans `docs/phase_show_evidence/PHASE_3_SNMP.md`. Aucun nouveau corpus réel IOS 15 qualifié.
- Implémenté : six adaptateurs SNMP enregistrés, objets Pydantic fermés, inconnus/absences séparés, pseudonymes utilisateurs/groupes et aucune communauté brute. Résolution via EffectiveConfiguration et transaction scellée existante, sans écrasement de RouterContractV1.
- Prédicats : 1.5.10 AES128/192/256, violation indépendante prioritaire, conflits prudents ; 1.5.1 contexte métier + agent ; 1.5.2/3 inventaire opérationnel incluant les implicites ; 1.5.5/6 ACL corrélées ; 1.5.7 contexte notifications distinct et destinations ; 1.5.9 groupes/modèles/contextes. RW (1.5.4) et activation des traps (1.5.8) restent issus de la configuration.
- Intégration : éligibilité et validation parent 88/89, scope enrichi distinct, exports courants et métadonnées catalogue dérivées du registre. Deux sélecteurs métier dans l'UI existante ; imports dynamiques, conservation des captures et remise à zéro du contexte au changement de configuration/famille.
- Fichiers Phase 3 : `show_parsers/{snmp,registry,needs,transaction}.py`, `schemas/operational_evidence_v1.py`, `audit/resolvers/{snmp,effective_configuration}.py`, `audit/rules/{snmp,cis_level2_remaining,cis_relations,cis_scope}.py`, `audit/{cis,models}.py`, `audit/catalog/execution_scope.py`, `cis_operation.py`, `web_analysis.py`, `webapp.py`, `web/index.html`, tests SNMP/UI et documentation. Ni TTP, normaliseur, RouterContractV1 ni catalogue normatif modifiés.
- Vérifications : commande pytest SNMP/UI ciblée → 34 réussites (60,95 s), puis 2 tests ciblés après dernier garde-fou ACL/provenance → réussis (5,48 s), parcours HTTP/worker/export revalidé → 1 réussite (13,80 s). 6 tests TTY ciblés réussis (7 désélectionnés). Commandes exactes dans le rapport Phase 3 ; pas de suite exhaustive ni campagne ABC/DE/528/SNMP complète.
- Compatibilité : deux configurations synthétiques donnent des rapports configuration_only complets (88 findings, profils, scope) identiques à l'évaluateur de HEAD exécuté en mémoire, avec le même contexte scellé. C3 et C7 restent REVIEW / diagnostics attendus, preuves invalides rejetées, JSON strict valide ; besoin `show line 2` / 1.2.8 conservé. Compilation/imports et `git diff --check` réussis.
- Limites / prochaine action : validation indépendante Phase 3 par l'équipe, sans présumer ses résultats. Formats non documentés/vides/partiels restent prudents, variantes VRF non qualifiées ; autorisation métier des ACL/destinations et livraison non certifiées. UI testée par DOM simulé et HTTP/worker réels, pas de revue visuelle/native.
- Utilisation : redémarrer tout ancien serveur après changements des schémas/modules Python ; `.\.venv\Scripts\python.exe webapp.py`, importer la configuration, déclarer les deux besoins métier, importer les TXT demandés avec complétude, relancer et exporter. Procédure détaillée dans le rapport Phase 3. Captures en mémoire, jamais persistées ni envoyées à l'extérieur.

Règle de maintenance : conserver ce fichier court (objectif 80–120 lignes maximum), remplacer les informations obsolètes plutôt qu'ajouter des journaux. Écrire un checkpoint après chaque sous-tâche fonctionnelle, avant une campagne longue et avant de terminer. Réconcilier avec Git et le code ciblé au démarrage. Archiver les rapports détaillés ailleurs et les référencer plutôt que les recopier. Ne pas consigner les secrets ni les sorties CLI brutes. Ne pas démarrer la phase suivante sans demande.
