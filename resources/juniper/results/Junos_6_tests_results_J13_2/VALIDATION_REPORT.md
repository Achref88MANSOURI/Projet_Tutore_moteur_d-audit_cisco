# J13.2 — validation finale

**J13_2_CONSOLIDATION_COMPLETE** — corrections et validation demandées achevées
dans le workspace, sans commit/push. Cette clôture ne constitue pas une
certification exhaustive des 148 contrôles automatisés.

| Indicateur | J13.1 reproduit | Après correction |
|---|---:|---:|
| Parsing, méthode initiale | 81/92 | 81/92 |
| Normalisation, méthode initiale | 86/92 | 86/92 |
| Normalisation avec paramètres BGP matérialisés, mêmes unités | non produits | 92/92 |
| Verdicts concordants ciblés | 74/85 | 85/85 |
| Concordances sans anomalie de raisonnement identifiée | 73/85 | 85/85 |
| Faux PASS / faux FAIL sur les 85 annotations | 0 / 1 | 0 / 0 |
| NEEDS_REVIEW inattendus statiques | 10 | 0 |
| NEEDS_REVIEW légitimes 6.7.3 | 2 | 2 |
| Occurrences résiduelles du credential LAB-06, vrai DTO | 21 | 0 |

Les six LAB donnent respectivement **14/14, 17/17, 14/14, 11/11, 12/12, 17/17**.
Le parsing conserve ses onze inconnus avant résolution; les trois labels de
communautés restent non comparables. Les dénominateurs n'ont pas été gonflés.
Les 983 résultats hors annotations ne sont pas inclus dans le score d'exactitude.

Les causes J13-001/002/003 sont corrigées : protection transversale/HMAC après
qualification interne; projection XML bornée avec provenance native; procédures
statiques Telnet/FTP, étendues à Finger. Les défauts systémiques reproduits sur
Syslog, filtres XML, réponses XML rejetées et faux défaut usine messages ont aussi
une correction et des tests. D1 projette seulement les équivalences communes
démontrées; D2 mutualise BGP; D3 reste partiellement automatisé faute de preuve de
boot; D4 qualifie sélecteurs et destinations. Détails dans FIXES_REPORT.md.

Deux triplets SET/hiérarchique/XML ont les mêmes faits/états, paramètres effectifs
et 178 couples verdict/applicabilité, avec preuves valides. Les lignes et chemins
natifs restent propres au format. SEMANTIC_PARITY_REPORT.md délimite ce résultat.

La confidentialité est vérifiée sur Python, HTTP/worker/dashboard DTO, CLI,
normalisation JSON, HTML et contenu des ZIP. Le probe mesure le vrai DTO avant
écriture, sans masquage supplémentaire; SECURITY_VALIDATION.md décrit les alias,
marqueurs, mots structurels et limites de reproductibilité.

Suite finale : **781 passed, 10 échecs préexistants, 5
skipped**; 340 cas Juniper réussis. Référence réelle
701/10/5, comparaison par identité et renommage déclaré : aucun nouvel échec.
528 couples Cisco et leurs normalisations/diagnostics inchangés. Douze mutants
détectés (sept nouveaux, cinq historiques), 1 246 couples des scénarios Juniper
historiques comparés et 1 068 couples staging/API des six LAB concordants.
NON_REGRESSION_REPORT.md documente les migrations normatives des anciens tests.

Fichiers de production : juniper/privacy.py, projection.py, semantics.py,
common_projection.py nouveaux; models.py, normalize.py, evaluation.py, audit.py,
operation.py, parser.py, rules.py, catalog.py adaptés. Tests : deux fichiers
nouveaux, un script de mutations; deux fichiers anciens alignés sur la portée
statique documentée. RouterContractV1, Cisco, proxy, Huawei et Nokia ne sont pas
modifiés. Le corpus original (21 empreintes), les six empreintes historiques
principales et les 125 fichiers J13.1 comparés à HEAD/checkout sont conservés.

Limites : pas de commit check ni équipement réel, pas de qualification exhaustive
du schéma MX/vMX 18.3R1.9 ni de toutes les variantes XML/YANG. Les documents actuels
ne lèvent pas la contradiction historique FTP sur l'écoute effective; les PASS
statiques ne prouvent pas un port fermé. Aucun adaptateur brut qualifié ne prouve
DNS et joignabilité OOB au démarrage; les deux revues 6.7.3 sont conservées. La
réception effective des logs et la topologie ne sont pas déduites d'une directive.
Pas de contrôle visuel réel, selon le choix utilisateur; JavaScript réel et HTTP
testés. Références officielles et pages CIS dans normative_review.md et
xml_scope_review.md. Aucun nouveau blocage externe n'empêche le périmètre réalisé.

## Reproduction

Depuis la racine :

```powershell
.\.venv\Scripts\python.exe Junos_6_tests_results_J13_2/run_validation.py
.\.venv\Scripts\python.exe Junos_6_tests_results_J13_2/compare_scenarios.py
.\.venv\Scripts\python.exe Junos_6_tests_results_J13_2/verify_cisco.py
cd routeur
..\.venv\Scripts\python.exe -m pytest -q tests --tb=short --basetemp=../tmp/j132-replay --junitxml=../Junos_6_tests_results_J13_2/final_tests.xml
..\.venv\Scripts\python.exe tests/juniper_consolidation_mutations.py
..\.venv\Scripts\python.exe tests/juniper_mutations.py
cd ..
.\.venv\Scripts\python.exe Junos_6_tests_results_J13_2/verify_artifacts.py
.\.venv\Scripts\python.exe Junos_6_tests_results_J13_2/finalize.py
```

Le comparateur Cisco existant requiert les références locales Downloads; la
référence de tests initiale est figée sous tmp/j132-baseline/source. Les scripts
refusent une nouvelle régression au lieu de réécrire les oracles. Les durées sont
des observations ponctuelles, pas un benchmark statistique.
