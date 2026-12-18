# Phase 4B — Qualification RSA et verdicts SSH

Base `49ce71b65d13df2391e158ca62cc7281bdbc478a`, workspace propre au démarrage le 2026-11-29. La campagne indépendante V2 sur cette base rapporte 63 scénarios réussis sur 73, 91 réponses HTTP 200 sur 91 et 9 504 assertions satisfaites sur 9 516. Les douze écarts portent sur neuf verdicts et trois besoins de capture. Ces chiffres décrivent la base avant correction.

## Reproduction et corrections

Le moteur de référence a été appelé directement avec sept cas du manifeste V2. Le rapport d’assertions archivé a servi à confirmer l’attribution des autres écarts. Le corpus, ses scripts et ses oracles ont été consultés en lecture seule.

| Cause | Reproduction sur la base | Comportement vérifié après correction |
| --- | --- | --- |
| A — SSHv1 configuré | R32 renvoyait `NEEDS_REVIEW` en l’absence de capture SSH. Le rapport V2 relevait le même écart aux trois étapes enrichies de LAB-H et dans S07/S10. | Une configuration SSHv1 qualifiée sans capture donne `FAIL` pour `2.1.1.2`. Le finding pointe vers la version configurée et indique que l’activation reste inconnue. Les six cas donnent le verdict attendu. |
| B — Sélection RSA absente et SSH actif | R04 renvoyait `FAIL` alors que SSH était observé actif et que l’inventaire complet contenait une autre clé. | `NEEDS_REVIEW` avec les deux captures référencées. R33 maintient `FAIL` pour l’absence de la clé sélectionnée dans l’inventaire complet quand aucune activité contradictoire n’est observée. |
| C — Faiblesse individuelle RSA | R20 et R34 renvoyaient `NEEDS_REVIEW`. La ligne sélectionnée indiquait 1 024 bits et `VALID_DER` dans les deux cas. R34 projetait séparément le DER invalide d’une autre clé. | `FAIL` avec la sélection configurée et la capture en preuve. Une clé forte dans les mêmes conditions reste `NEEDS_REVIEW`. |
| D — Collecte RSA | R05, R21 et R22 demandaient à nouveau l’inventaire complet malgré une liaison SSH non démontrée. | Le verdict reste `NEEDS_REVIEW` et son motif indique le manque de sélection ou l’homonymie. Les trois cas cessent de demander une nouvelle capture RSA. |

## Qualification et limites

- SSHv1 sans capture est évalué après la qualification de la plateforme, de la configuration scellée et de la dernière commande pertinente. Une capture présente mais rejetée suit le chemin de rejet. Une version configurée 2 sans observation reste à examiner et les contradictions conservent la priorité. Les trois autres contrôles SSH gardent leurs critères de Phase 4.
- Pour RSA, une ligne unique de nom exact et d’usage General Purpose, avec DER valide et taille cohérente, peut établir une faiblesse individuelle sous 2 048 bits. Cette décision exige toujours la sélection explicite qualifiée, une configuration déclarée complète et une transaction valide. L’inventaire complet reste nécessaire pour un PASS ou pour déduire l’absence de la clé sélectionnée. Les homonymes, les conflits de taille et les captures rejetées restent à examiner. La distinction entre absence de la sélection et absence du prérequis SSH relève de la méthodologie V2 du projet.
- Les états internes précisent le motif de revue. Une absence de capture, une capture inexploitable, un inventaire insuffisant, une taille indémontrée ou un usage inconnu peuvent appeler une nouvelle collecte. Une sélection indéterminée, des usages incompatibles avec la liaison ou une contradiction entre captures exploitables demandent un examen de la liaison et des sources. Le générateur utilise ces états via le canal interne des évaluateurs. Les besoins publics utilisent le code existant `CAPTURE_REQUIRED`.
- Lors de l’activation de la preuve individuelle, un test synthétique a révélé qu’un libellé inattendu de type de clé placé avant `Key Data` pouvait laisser un DER valide associé à un rôle supposé. Le parseur RSA conserve désormais le statut `PARTIAL` sans projeter de clé dans ce cas. Cette modification est limitée à la syntaxe inconnue avant les données. L’omission de `Key type` reste admise et R29 passe. Un DER tronqué dans un bloc identifié reste localisé à ce bloc. Les formats non reconnus et la sélection implicite demeurent des limites.

Les décisions de qualification complètent les exigences de seuil du CIS. Les sources de format et la lecture normative sont recensées dans [le rapport Phase 4](PHASE_4_RSA_SSH.md). Les cas de décision viennent de `REVISION_PHASE4_V2.md`, `manifest.json` et `oracles_RSA_SSH.csv` dans le corpus indépendant.

## Fichiers et vérifications

| Fichier | Intervention |
| --- | --- |
| `audit/resolvers/rsa_ssh.py` | Vérification de l’activité SSH, qualification de la clé individuelle et états de résolution. |
| `audit/rules/rsa_ssh.py` | Verdict SSHv1 configuré, justifications RSA et propagation du motif interne. |
| `show_parsers/needs.py` | Demandes RSA déterminées par le motif de résolution. |
| `show_parsers/rsa.py` | Garde-fou pour la syntaxe inconnue avant les données RSA. |
| `tests/test_operational_rsa_ssh.py` | Matrices et cas négatifs, preuves et parcours HTTP. |
| `docs/DEVELOPMENT_STATE.md`, ce rapport | Checkpoint et reprise de la validation. |

```powershell
.\.venv\Scripts\python.exe -m pytest -q --tb=short tests/test_operational_rsa_ssh.py tests/test_operational_snmp.py::test_communities_groups_acl_and_notifications tests/test_operational_tty.py::test_timeout_witness_and_conflict tests/test_operational_tty.py::test_absence_partial_inventory_and_specific_requests
# 55 réussites, 1 test ignoré en 89,12 s
.\.venv\Scripts\python.exe -m compileall -q audit/resolvers/rsa_ssh.py audit/rules/rsa_ssh.py show_parsers/rsa.py show_parsers/needs.py tests/test_operational_rsa_ssh.py
git diff --check
```

- Le test ignoré attend l’ancien ZIP facultatif `PHASE4_EXEMPLES_RSA_SSH.zip`, absent à son emplacement local. Les tests RSA de Phase 4B ont utilisé des clés publiques générées en mémoire et les captures publiques de V2.
- Les trois requêtes du test HTTP ont obtenu 200 via le parent et le worker réel. La validation stricte, les exports à 88 et 90 contrôles et les références de preuves des deux FAIL ont été vérifiés. Les témoins SNMP et TTY passent.
- Le rejeu direct après correction a vérifié les verdicts, besoins attendus ou interdits et projections RSA pertinentes de R04, R05, R06, R20, R21, R22, R29, R31, R32, R33, R34 et R43. Les oracles de verdict vérifiés aux trois étapes enrichies de LAB-H et pour S07/S10 correspondent également. Le document normalisé et le rapport complet à 88 contrôles de LAB-H en configuration seule sont égaux à la référence archivée du corpus.
- Les seuils CIS, limites de captures, contrats et politique de protection des données suivent le périmètre précédent. La validation exhaustive des 73 scénarios, 91 réponses HTTP et 9 516 assertions reste à exécuter par l’équipe.

## Reprise indépendante

Redémarrer le serveur local du dépôt avec `.\.venv\Scripts\python.exe webapp.py`, puis lancer `python .\run_validation.py` depuis le corpus indépendant V2 intact. Conserver le ZIP de résultats du nouveau rejeu et comparer les assertions à la base `49ce71b`. Les objectifs de 73/73, 91/91 et 9 516/9 516 sont à vérifier par ce rejeu.
