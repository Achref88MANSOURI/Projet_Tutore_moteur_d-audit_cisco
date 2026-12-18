# Extension CIS Cisco IOS XE 17.x — v2.2.2

**Paquet de code à intégrer et qualifier** — base GitHub inspectée : `4bea9a1cbfc81a84a4dbe40bfafd3e8567645de1` (`ios 17`, 30 novembre 2026).

## 1. Périmètre et décision d'architecture

Le parseur TTP et `RouterContractV1` intégrés par Codex sont conservés. Le nouveau catalogue ne remplace pas le CIS IOS 15 v4.1.1. La sélection est explicite (`benchmark`), jamais déduite silencieusement de `os_family`.

Les deux PDF fournis (v2.2.1, 17 juillet 2025, et v2.2.2, 12 novembre 2026) ont été lus localement. Les 84 identifiants, titres, niveaux et classifications concordent. La v2.2.2 est la seule nouvelle version exécutable dans ce paquet ; la v2.2.1 est conservée comme référence de comparaison et de pagination, pas comme catalogue actif. La v2.2.2 fournie porte la mention FINAL UPDATE et précise une qualification initiale sur 17.06. Cela ne qualifie pas toutes les images 17.x.

| Profil | Automated | Manual | Total |
|---|---:|---:|---:|
| Level 1 | 51 | 24 | 75 |
| Level 2 seul | 0 | 9 | 9 |
| Level 1 + Level 2 | 51 | 33 | 84 |

Les 51 Automated sont répartis entre **44 correspondances de prédicats historiques** et **7 prédicats XE spécifiques**. Les 33 Manual sont enregistrés, restitués en `NEEDS_REVIEW` / `MANUAL`, sans transformer une preuve partielle en certification. Les 51 sont des candidats à une évaluation configurée ; tous ne peuvent pas donner un PASS/FAIL avec la seule running-config.

Le catalogue contient les identifiants, titres, profils, catégories, pages imprimées, correspondances historiques et stratégie de traitement. Il ne reproduit pas le Benchmark complet ni ses sections de texte. Vérifier les conditions d'utilisation CIS avant de publier ou redistribuer des métadonnées du Benchmark.

## 2. Fichiers

| Fichier | Fonction |
|---|---|
| `overlay/audit/catalog/cis_iosxe17_v2_2_2.json` | Catalogue de 84 recommandations et empreintes des deux sources |
| `overlay/audit/catalog/xe17_loader.py` | Chargement, intégrité du catalogue, sélection de profil |
| `control_matrix.csv` | Matrice de correspondance de chaque recommandation |
| `overlay/audit/rules/xe17.py` | Sept prédicats, garde-fous de couverture, décisions et chemins de preuve |
| `overlay/audit/cis_xe17.py` | Orchestration de l'audit XE, adaptation des résultats partagés, rapport et comptages |
| `overlay/audit_cli.py` | Analyse locale explicite, exports JSON normalisé, audit et provenance |
| `overlay/tests/test_cis_xe17_audit.py` | Tests d'intégration sur le véritable moteur |
| `apply_update.py` | Déploiement contrôlé, contrôle des blobs et des modifications locales, tests ciblés, restauration en cas d'échec |
| `local_checks/` | Tests indépendants des prédicats, du catalogue et des garde-fous statiques |

L'installateur modifie aussi cinq fichiers existants : `audit/cis.py`, `audit/models.py`, `cis_operation.py`, `cli.py`, `normalizer/common/coverage.py`. Les deux premiers ajoutent le dispatch et le nouvel identifiant de scope ; les deux suivants transmettent l'identifiant de benchmark sans changer le comportement historique par défaut. La couverture qualifie les commandes globales de version, HTTP/HTTPS, hostname, interface, et les familles XE existantes ; elle ne produit aucune donnée métier et ne parse pas de CLI dans l'audit. Aucun changement de `RouterContractV1`, de ses templates TTP, du catalogue IOS 15, des oracles, ou du moteur de résolution opérationnelle.

## 3. Correspondances critiques (identifiants XE → IOS15)

- 1.1.4 → 1.1.6 (VTY, pas console) ; 1.1.6–1.1.10 → 1.1.7–1.1.11 (accounting).
- 1.2.8 → 1.2.9 (VTY, pas TTY).
- 2.1.5 → 2.1.6 et 2.1.6 → 2.1.7 (keepalives, pas identd).
- 2.1.7 → 2.1.8 (PAD, désormais manuel) ; 3.3.3.1 → 3.3.4.1 (BGP, manuel).
- 1.1.5, 1.2.9, 1.2.10, 1.3.4, 2.2.8 : ajouts. 2.2.1 et 2.1.1.1.4 : sémantique ou seuil à traiter séparément.

Les 44 prédicats partagés sont une adaptation transitoire : l'évaluation historique est appelée avec **ses identifiants et ses métadonnées historiques**, en réutilisant ses gardes et son contexte scellé. Seuls les résultats des correspondances explicites sont projetés vers les identifiants XE ; les références normatives IOS 15 ne sont pas recopiées. Cela évite de casser les appels internes indexés par identifiant (TTY, SNMP, scope, etc.). L'exécution interne de l'ancien moteur est un coût additionnel ; un futur refactoring vers un registre de prédicats sémantiques serait plus élégant, mais n'est pas une condition pour ce premier lot. Il ne s'agit pas d'une preuve indépendante d'équivalence de tous les comportements de ces 44 évaluateurs sur toutes les releases XE.

Les familles de couverture pertinentes sont contrôlées aussi sur les résultats négatifs. Les défauts historiques ne sont pas transférés lorsque la valeur explicite est manquante ou que le motif révèle un défaut inféré. Les `PASS` hérités exigent une déclaration de complétude. Les `NOT_APPLICABLE` historiques deviennent des demandes de revue. Les résultats positifs exigeant un inventaire SNMP opérationnel ou une association NTP restent en revue. Le contrôle NTP trusted-key ne prétend pas prouver la relation avec les serveurs par la seule présence d'une clé. Le contrôle buffered exige une taille établie pour un PASS. Pour le trap Syslog, `debugging` reste en revue : le titre/audit indique informational tandis que le rationale accepte 7.

## 4. Évaluateurs XE spécifiques

| Contrôle (page v2.2.2) | Comportement implémenté |
|---|---|
| 1.1.5 (24–25) | HTTP/HTTPS désactivés explicitement : satisfait selon les notes du Benchmark. Sinon, méthode locale avec compte qualifié ou AAA et liste résolue ; `enable` seul : échec ; référence inconnue : revue. |
| 1.2.9 (53) | Si l'un des serveurs est actif : limite explicite de 1–2 PASS, >2 FAIL, inconnue ou reset REVIEW. Les informations complémentaires donnent explicitement le maximum de 2. Deux services explicitement désactivés : PASS. |
| 1.2.10 (55–56) | Timeout idle explicite positif ≤600 secondes PASS ; dépassement qualifié FAIL. Le contrat actuel borne la syntaxe à 600 : une commande hors domaine est une lacune, pas un faux fait normalisé. |
| 1.3.4 (64–65) | Bannière WebAuth classique avec texte non vide : preuve configurée ; un fichier ou un parameter-map moderne ne démontre pas le contenu ou son association effective. Deux services désactivés : PASS. |
| 2.1.1.1.4 (101) | Timeout SSH explicite 1–60 s PASS, 61–120 s FAIL, zéro/absence/reset/commande non reconnue REVIEW. Pas de déduction du comportement réel d'une session. |
| 2.2.1 (120) | `archive → log config → logging enable` est remonté comme preuve statique. Le texte d'audit filtre `logging host` et attend une absence, tandis que la remédiation active l'archive. Ce conflit demeure en REVIEW, même si l'archive est explicitement active. |
| 2.2.8 (134) | Deux catégories de logins explicitement activées PASS ; une catégorie explicitement désactivée FAIL ; absence/gap/fréquence zéro non qualifiée REVIEW. |

Le modèle existant contraint `max_connections` à 1–16 ; les domaines propres à d'autres images restent hors couverture. Aucun seuil de conformité CIS n'est injecté dans les validateurs syntaxiques.

## 5. Intégration (PowerShell)

Extraire le dossier `iosxe17_audit_update` dans le workspace ou ailleurs. Ne pas confondre avec le précédent paquet de parsing `iosxe17_update`.

```powershell
cd "C:\Users\achre\tutoré\network-config-normalizer-ttp"
$update = ".\iosxe17_audit_update\apply_update.py"
.\.venv\Scripts\python.exe $update --repo .
```

Le dry-run vérifie les cinq blobs inspectés, l'état local, les ancres et la compilation des fichiers prévus. Il ne modifie rien. Si le HEAD a évolué ou les fichiers ont changé, demander à Codex de réconcilier le code ; ne pas désactiver le contrôle.

```powershell
.\.venv\Scripts\python.exe $update --repo . --apply
```

Le mode `--apply` déploie les fichiers et lance les tests ciblés. Il restaure les sources qu'il a écrites si un test ou une écriture échoue. Aucun commit/push. Un processus brutalement interrompu ne bénéficie pas d'une garantie transactionnelle ; vérifier `git status`.

## 6. Utilisation

Python (entrée brute et transaction scellée) :

```python
from cis_operation import analyze
from pathlib import Path
r = analyze(Path('router.cfg').read_text(encoding='utf-8-sig'),
            os_family='iosxe', benchmark='CIS_IOS_XE_17_V2_2_2',
            profile_level=2, include_lower=True,
            input_completeness='complete')  # uniquement si le fichier est complet
print(r.audit.model_dump_json(indent=2))
```

CLI (répertoire de sortie nouveau, fichier d'exemple présent dans le dépôt) :

```powershell
.\.venv\Scripts\python.exe audit_cli.py tests/fixtures/iosxe17/xe_17_12.cfg --benchmark CIS_IOS_XE_17_V2_2_2 --os-family iosxe --input-completeness complete --output out-xe17-audit
```

Sorties : `normalized.json`, `report.json`, `provenance.json`. Les preuves privées de la transaction ne sont pas exportées. Le choix `CIS_IOS15_V4_1_1` conserve le comportement historique, y compris le profil cumulatif de `cis_operation.analyze`. Le mode XE respecte le profil demandé. Les anciens appels sans argument `benchmark` conservent IOS15. Une version explicitement différente de 17 ou une famille `ios` avec le nouveau benchmark est refusée. Version absente/non qualifiée, JSON importé sans preuves scellées : REVIEW, pas de PASS/FAIL automatique. Ne pas déclarer une configuration partielle complète.

Le mode enrichi XE, l'API HTTP, le catalogue de l'UI, les commandes `show` XE et la génération des besoins opérationnels ne sont **pas** intégrés dans cette livraison. Les résolveurs actuels RSA/SSH et services qualifient spécifiquement IOS15 : ne pas les réutiliser en XE sans vérifier leur qualification de plateforme et de release. L'interface existante continue donc à appliquer son benchmark historique ; utiliser l'API Python ou le CLI ci-dessus pour évaluer XE17.

## 7. Validation et limites

Vérifications locales : lecture des deux PDF, 84 contrôles uniques, profils et classifications concordants, correspondances vers les titres et identifiants historiques, contrôle des ancres des cinq sources GitHub, 27 tests unitaires des prédicats/catalogue, compilation des fichiers du paquet. Les tests locaux ne chargent pas TTP ni le dépôt réel. Le clone GitHub a échoué dans le runtime (DNS inaccessible), alors que la consultation des fichiers via le connecteur a réussi. Aucun test d'intégration réel ou non-régression du dépôt n'est revendiqué. Les assertions sur les résultats d'intégration sont des attentes indépendantes, non des résultats observés.

Commandes après application :

```powershell
.\.venv\Scripts\python.exe -m pytest -q --tb=short tests/test_cis_xe17_audit.py tests/test_iosxe17_normalization.py tests/test_ios_evidence.py::test_contract_schema_matches_public_file
git diff --check
```

Ensuite effectuer une comparaison des verdicts/applicabilités IOS15 avant/après, et une campagne indépendante sur le corpus IOS XE17 V2. Les oracles ne doivent pas être fabriqués à partir des sorties du moteur. Les anciens cinq échecs signalés par Codex doivent être distingués de nouvelles régressions ; ne pas modifier les attentes pour les masquer. Qualifier les sorties `show`, les versions et plateformes avant d'étendre le scope opérationnel.

## 8. Références

- PDFs fournis : CIS Cisco IOS XE 17.x Benchmark v2.2.2 et v2.2.1 ; page imprimée de chaque recommandation dans le catalogue. Ancien CIS IOS 15 v4.1.1 fourni dans le projet.
- Code source inspecté : https://github.com/Achref88MANSOURI/Projet_Tutore_moteur_d-audit_cisco/tree/4bea9a1cbfc81a84a4dbe40bfafd3e8567645de1
- Cisco HTTP/HTTPS : https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/https/configuration/xe-17/https-xe-17-book/HTTP_1-1_Web_Server_and_Client.html
- Cisco Configuration Change Notification and Logging : https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/syst-mgmt/b-system-management/m_cm-config-logger-0.html
- Cisco SSH v2 : https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/sec-vpn/b-security-vpn/m_sec-secure-shell-v2-0.html
