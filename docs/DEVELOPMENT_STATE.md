# DEVELOPMENT_STATE — Cisco Audit Engine

> Checkpoint vivant, à mettre à jour sur place. Mis à jour le 2026-11-28 après la Phase 6A : intégration UI minimale et validation fonctionnelle ciblée. Les validations Phases 1–2 restent historiques ; aucune campagne exhaustive relancée.

## 1. Objectif et sources de vérité
- Workspace : `C:\Users\achre\tutoré\network-config-normalizer-ttp`.
- Objectif : audit déterministe Cisco IOS 15, enrichi par des sorties show importées manuellement ; CIS IOS 15 v4.1.1, niveaux 1+2.
- Règles permanentes : `AGENTS.md`. Spécification : `MISSION_CODEX_AUDIT_SHOW.md` (racine). Lire uniquement la section utile.
- HEAD actuel : `2df47cf` — `Improve IOS parsing, normalization and CIS audit reliability`, commit du 2026-11-28 à 01:11:39 +0100. Travail Phases 1–2 et 6A non committé ; détail Git au §7. Ne jamais réinitialiser le travail existant.

## 2. Carte technique (présence vérifiée ; relire les contrats si touchés)
- Configuration brute → TTP → `RouterContractV1` + `ConfigurationEvidence`.
- Captures show → `show_parsers/` → `schemas/operational_evidence_v1.py` → `OperationalEvidenceV1`.
- Contexte métier déclaré et faits scellés → `audit/resolvers/effective_configuration.py` → `audit/cis.py:audit_cis_normalized` → rapport CIS.
- `cis_operation.py`, `web_analysis.py`, `webapp.py` : orchestration, contrat API, worker isolé et HTTP. `web/index.html` : interface et exports historiques.
- `show_parsers/{platform,terminal,registry,preflight,transaction,needs}.py` : parsing plateforme/TTY, validation, scellement et besoins.
- `audit/resolvers/terminal_lines.py`, `audit/rules/{terminal_lines,cis_scope,cis_relations}.py` : résolution et contrôles concernés par Phase 2.
- `tests/test_operational_tty.py`, `tests/test_operational_evidence.py`, `tests/test_ios_evidence.py` : tests ciblés. `docs/phase_show_evidence/compare_labs.py` : comparateur des LAB, selon rapport Phase 1.

## 3. État des phases
| Phase | Statut | Résultat |
|---|---|---|
| 1 Infrastructure | Implémentée, validation rapportée | Contrat séparé, registre 12 commandes de base, prétraitement, besoins structurés, transaction scellée. 273 tests réussis, 3 ignorés puis réussis séparément ; 528/528 non-régression rapportée. |
| 2 Plateforme/TTY | Implémentée, validation indépendante en attente | `show version`, `show line`, `show line N`, intégration CIS 1.1.5/1.2.8. 22 tests ciblés réussis (36,59 s), 48 désélectionnés ; HTTP 200 et PASS/FAIL/REVIEW rapportés. Pas de campagne 528 en Phase 2. |
| 6A UI minimale (ancienne proposition 2.1) | Implémentée, validation ciblée réussie | Besoins structurés, imports TXT dynamiques, complétude, captures conservées, réaudit et exports actualisés ; voir §5. |
| 3 SNMP | À faire | Voir mission §5. |
| 4 RSA/SSH | À faire | Voir mission §6. |
| 5 Interfaces/ACL | À faire | Voir mission §7. |
| 6 Intégration finale | Partielle : 6A livrée | Autres travaux de mission §8 différés ; périmètre conservé à 88. |
| 7 Validation finale | À faire | Équipe : oracles, cas limites et non-régression. |

## 4. Invariants et décisions déjà prises
- Deux modes : `configuration_only` (défaut) et `enriched`. Toujours 88 contrôles éligibles (85 automatiques + 3 manuels) ; 1.5.1 et 2.1.1.1.3 exclus jusqu'à leur implémentation.
- Ne pas fusionner les deux contrats par écrasement, ni parser la CLI dans les règles CIS. Reconstruire les preuves côté serveur à chaque requête ; ne pas faire confiance aux faits précalculés du client. Le HMAC interne n'authentifie pas un routeur.
- `show line` : inventaire qualifié complet sans TTY → N/A pour 1.1.5/1.2.8 ; inventaire partiel ne prouve pas l'absence. Distinguer TTY, VTY et numéros absolus/relatifs. Idle EXEC de 1 à 600 s conforme ; 0/never ou >600 s non conforme si preuve qualifiée. Contradictions à examiner.
- 1.2.4/1.2.5 ACL VTY nommées : NEEDS_REVIEW tant que compatibilité non qualifiée ; version exacte seule insuffisante. Ne pas inventer une matrice Cisco.
- Protéger secrets et captures ; ne pas journaliser/exporter de CLI brute sensible. Préserver le mode historique. Aucune connexion SSH automatique.

## 5. Phase 6A — UI minimale livrée
- Audit initial via `/api/analyze`, mode `enriched`, zéro capture ; besoins issus de `operational_evidence.needs`. Mode API `configuration_only` inchangé.
- `web/index.html` : section « Compléter l'audit », commandes/contrôles associés, imports TXT UTF-8 et complétude déclarée inconnue par défaut, remplacement/retrait. Besoins sans parser affichés sans import ; cibles `show line N` générées par le moteur.
- `webapp.py` : `/api/catalog.operational_input` expose les commandes ayant un adaptateur dans le registre et les limites existantes. Aucun parser, normaliseur, règle CIS ou contrat routeur modifié ; futurs adaptateurs reconnus sans liste de commandes dans le JavaScript.
- Captures en mémoire seulement, renvoyées à chaque analyse, effacées au changement de configuration/famille. Affichage du statut de parsing, de la complétude qualifiée et des diagnostics ; aucun affichage de CLI show brute. Exports historiques alimentés par les résultats actualisés ; dernier résultat conservé sur erreur HTTP.
- Procédure manuelle : lancer `.\.venv\Scripts\python.exe webapp.py`, importer une configuration et analyser ; dans « Compléter l'audit », importer `show line`, déclarer sa complétude et relancer ; importer les détails `show line N` demandés puis relancer et exporter. Vérifier remplacement/retrait et remise à zéro après nouvel import de configuration.
- Limite : navigateur automatisé indisponible dans la session ; rendu visuel et sélecteur de fichiers natif non vérifiés. Harnais JavaScript avec DOM simulé relié au serveur/worker réel ; validation approfondie par l'équipe.

## 6. Reprise des tests indépendants
- LAB-A : `LAB-A_PHASE2_SHOW.zip` signalé comme déjà fourni (fixtures synthétiques), mais absent à la racine lors de l'initialisation ; emplacement à confirmer avant utilisation, sans recherche élargie effectuée. Lors de la reprise des validations, refaire d'abord l'audit config seul ; référence historique corrigée : 71 PASS, 0 FAIL, 8 REVIEW, 9 N/A. Anciens exports 59/1/19/9 à ne pas utiliser comme baseline finale.
- Avec inventaire qualifié sans TTY : 1.1.5 et 1.2.8 → N/A ; 1.2.4 et 1.2.5 restent REVIEW si compatibilité inconnue. Projection si seuls ces deux verdicts changent : 71/0/6/11. Vérifier, ne pas présumer.
- Ensuite : captures tronquées et contradictoires, TTY présentes (AAA et timeout), limites 600/601 s, inventaire partiel. Campagne A–F au jalon, via comparateur déterministe, non via analyse LLM de 528 lignes.
- Lancement rapporté : `.\.venv\Scripts\python.exe webapp.py` (exécutable présent, serveur non lancé pendant l'initialisation). API `POST http://127.0.0.1:8000/api/analyze`, champs `configuration`, `os_family`, `input_completeness`, `audit_mode`, `show_outputs` (command/output/declared_completeness) et `security_context` facultatif ; transport et contrat confirmés par lecture ciblée.

## 7. Checkpoint à actualiser après chaque tâche
- HEAD / état Git au 2026-11-28 : `2df47cf`, 12 fichiers suivis modifiés, aucun changement indexé. Modifiés : `audit/{cis,models}.py`, `audit/resolvers/effective_configuration.py`, `audit/rules/{cis_relations,cis_scope}.py`, `cis_operation.py`, `cli.py`, `normalizer/common/{coverage,sensitive}.py`, `web_analysis.py`, `webapp.py`, `web/index.html`.
- Non suivis : `.codex/`, `AGENTS.md`, `MISSION_CODEX_AUDIT_SHOW.md`, ce checkpoint, `docs/phase_show_evidence/`, `show_parsers/`, `schemas/operational_evidence_v1.py`, `audit/{resolvers,rules}/terminal_lines.py`, `tests/test_operational_{evidence,tty}.py`, `tests/test_ui_enriched.py`, `tests/ui_enriched_flow.cjs`.
- Dernière tâche fonctionnelle : Phase 6A. Fichiers touchés par cette mission : `web/index.html`, `webapp.py`, les deux nouveaux fichiers de tests UI et ce checkpoint. Aucun sous-agent, aucune autre phase démarrée.
- Validation exécutée : `.\.venv\Scripts\python.exe -m pytest -q tests/test_ui_enriched.py tests/test_web_listener.py --tb=short` → **3 passed en 22,76 s**. Parcours import config → audit initial → inventaire partiel/inconnu → détail dynamique → PASS 600 s / FAIL 601 s, conservation/remplacement et reset des captures, exports actualisés, rejet de taille et erreur HTTP conservant le dernier résultat ; 88 contrôles.
- Vérifications exécutées : `python -m py_compile webapp.py tests/test_ui_enriched.py` (venv), `node --check tests/ui_enriched_flow.cjs`, `git diff --check` → succès. Le script inline réel de la page a été exécuté par le harnais. Aucun test exhaustif ni campagne 528.
- Prochaine action : vérification manuelle du rendu et du parcours via la procédure §5 ; attendre une nouvelle mission pour tout autre développement.
- Blocages/limites : navigateur de validation indisponible ; emplacement du ZIP LAB-A non établi et validation indépendante Phase 2 toujours en attente.

Règle de maintenance : conserver ce fichier court (objectif 80–120 lignes maximum), remplacer les informations obsolètes plutôt qu'ajouter des journaux. Écrire un checkpoint après chaque sous-tâche fonctionnelle, avant une campagne longue et avant de terminer. Réconcilier avec Git et le code ciblé au démarrage. Archiver les rapports détaillés ailleurs et les référencer plutôt que les recopier. Ne pas consigner les secrets ni les sorties CLI brutes. Ne pas démarrer la phase suivante sans demande.
