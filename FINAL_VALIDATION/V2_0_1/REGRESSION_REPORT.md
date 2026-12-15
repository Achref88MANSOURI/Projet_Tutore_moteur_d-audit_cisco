# Régression et conditions de reproduction

**Résultat de la comparaison** Aucun nouvel échec sur les 1 412 tests collectés. Les 553 tests des modules Huawei et les 403 tests des modules Juniper ont réussi. Les 210 tests supplémentaires par rapport au relevé général historique ont tous réussi. Les dix échecs et cinq tests ignorés correspondent aux mêmes identifiants qu’avant.

Le passage de réception a été exécuté depuis `routeur` après le dernier correctif de répétition des ACL NTP. Le code retour de la suite générale est 1. Les résultats des passages se recouvrent.

| Exécution | Collectés | Réussites | Échecs | Erreurs de préparation | Ignorés |
|---|---:|---:|---:|---:|---:|
| Référence générale enregistrée `tmp/v2_pre.xml` | 1 202 | 1 171 | 10 | 16 | 5 |
| V2 avant correction `tmp/v2_201pre.xml` | 78 | 78 | 0 | 0 | 0 |
| Première suite générale, avant ajout des trois cas NTP `tmp/v201_final.xml` | 1 409 | 1 394 | 10 | 0 | 5 |
| V2 et V2.0.1 avec les répétitions NTP `tmp/v201_ntp.xml` | 210 | 210 | 0 | 0 | 0 |
| Réception générale `tmp/v201_reception.xml` | 1 412 | 1 397 | 10 | 0 | 5 |

[Comparaison par identifiant de test](REGRESSION_COMPARISON.csv). Le fichier énumère les échecs, les tests ignorés et les erreurs de préparation de la référence. Il est produit par `reception.py`, qui vérifie également la présence des tests de référence et les ajouts. Les dix échecs historiques concernent les modules AAA/NTP IOS XE, export et interface de preuves, Syslog IOS, preuves opérationnelles, services IOS, TTY et tableau de bord. La comparaison porte sur les mêmes tests et paramètres. Elle ne qualifie pas la cause de chaque défaut Cisco. Les 16 erreurs de préparation Windows historiques ne réapparaissent pas dans le répertoire temporaire du dépôt. Les cinq cas ignorés demandent des fixtures optionnelles LAB-A, C, E, F et des exemples de format Phase 4.

## Interfaces et exports

| Parcours | Vérification |
|---|---|
| API et CLI | Les mêmes 130 attentes de sécurité ont été confrontées aux deux parcours. La CLI a produit de véritables archives sans politique ni métadonnées ajoutées. |
| Web | `test_archive_and_web_api` compare le rapport Web au contenu de l’archive CLI. `test_web_page_http` exécute le client Node contre le serveur HTTP local. |
| Batch Python | Dix configurations enrichies et quinze historiques. Le profil par défaut est V2. Les empreintes SHA-256 des entrées, les résumés, les ZIP et les fichiers extraits ont été comparés. |
| Lanceur PowerShell | Analyse syntaxique sans erreur. L’invocation directe a été refusée par Windows avec PSSecurityException. Aucune modification des politiques d’exécution. Ce parcours reste non validé en exécution. |
| JSON et HTML | Statuts et identifiants HTML contrôlés pour chaque résultat, vérification des lignes et des JSON Pointers et de la cohérence des compteurs. Les marqueurs de secrets synthétiques sont absents des archives contrôlées. |
| RouterContractV1 | Projection Huawei vérifiée par les tests d’intégration et de schéma. Aucun changement de contrat. |

## Rejeu

Les sorties locales du lot initial sont sous `tmp/201before` et `tmp/201oldbefore`. Les configurations historiques sont dans `tmp/v2_old`. Le script `campaign.py after` utilise les dernières archives complètes des dossiers indiqués, ainsi que le relevé initial par objet `tmp/201_before.json`. Ne pas réécrire le relevé initial avec le moteur corrigé. Les CSV et les deux fichiers de statistiques conservent le résultat de la comparaison.

Depuis la racine, une fois le [batch enrichi](FINAL_ACCEPTANCE_REPORT.md) exécuté, les commandes suivantes rejouent les autres campagnes.

```powershell
.\.venv\Scripts\python.exe run_huawei_batch.py --input tmp\v2_old --output tmp\201oldafter
.\.venv\Scripts\python.exe FINAL_VALIDATION\V2_0_1\campaign.py after
.\.venv\Scripts\python.exe FINAL_VALIDATION\V2_0_1\counterexamples.py after
.\.venv\Scripts\python.exe FINAL_VALIDATION\V2_0_1\archive_checks.py
.\.venv\Scripts\python.exe FINAL_VALIDATION\V2_0_1\set_checks.py
.\.venv\Scripts\python.exe FINAL_VALIDATION\V2_0_1\mutation_checks.py
Set-Location routeur
..\.venv\Scripts\python.exe -m pytest -q --tb=short --basetemp=../tmp/pytest_v201_ntp tests/test_huawei_v201.py tests/test_huawei_v2.py
..\.venv\Scripts\python.exe -m pytest -q --tb=short --basetemp=../tmp/pytest_v201_final tests --junitxml=../tmp/v201_reception.xml
Set-Location ..
.\.venv\Scripts\python.exe FINAL_VALIDATION\V2_0_1\reception.py
```

Les mutations s’appliquent en mémoire. Les 19 historiques ont été rejouées et 26 ont été ajoutées. Lors de la mise au point, une substitution n’atteignait pas la référence importée par le consommateur. Le banc applique désormais la mutation aux références importées et vérifie le résultat original avant chaque remplacement. Aucun oracle historique n’a été modifié.
