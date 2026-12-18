# Audit statique Huawei V1 sans préconditions de collecte

L’opération `analyze_configuration(text)` examine les 69 contrôles sur les faits normalisés. Le fichier fourni est traité selon le contrat d’entrée statique de la commande `display current-configuration include-default`. Le moteur ne requiert ni métadonnées de collecte ni observation supplémentaire. Ce contrat s’applique aussi au lot qui invoque la CLI de production.

## Changements

| Périmètre | Changement |
| --- | --- |
| Parseur et modèle natif | Le modèle, la release, le type d’export, l’écho, l’en-tête, la déclaration de complétude et le terminateur restent informatifs. Les familles lexicales des lignes incertaines proviennent d’un vocabulaire TTP borné. Le texte opaque n’est pas recopié. |
| Normalisation et projection | Les déclarations reconnues, typées et contextualisées deviennent exploitables dans le parcours statique. Les jointures de références utilisent ces déclarations. La projection commune reste partielle et les déclarations ne sont pas promues en état opérationnel. |
| Audit | Chaque fiche entre dans `evaluate_control`. Une déclaration incertaine affecte la preuve ou l’inventaire qui peut en dépendre, selon la famille de commande, la vue et les lignes d’objet. L’héritage appliqué et non résolu reste indéterminé sur sa portée. |
| Interfaces | La CLI d’audit, les CLI de normalisation et le batch acceptent un fichier sans métadonnées. Les anciens arguments restent utilisables comme informations. L’API historique de normalisation H27 conserve son comportement par défaut. |

Les types, domaines, vues, conflits, références ambiguës ou non résolues, marqueurs indéterminés, protections de secrets et exigences de politique CORE-B restent vérifiés. Une famille lexicale peut couvrir plusieurs directives. Lorsqu’une influence ne peut être écartée, le contrôle concerné reste indéterminé. Une ligne sans famille identifiable peut aussi rendre un inventaire incomplet. Les comparateurs et les exigences V1 conservent leur sémantique.

## Rejeu des 15 fichiers

Le lot de référence dans `huawei_batch_results/` et le nouveau lot ont les mêmes empreintes SHA-256 pour les 15 configurations. Le nouveau lot appelle la CLI d’audit avec le chemin du fichier, le benchmark et la famille Huawei, sans métadonnées ni politique. Chaque fichier a produit `normalized.json`, `audit.json` et `report.html`. Le batch vérifie les membres du ZIP, les 69 identifiants uniques, les totaux et les cartes HTML.

| Mesure | Avant | Après |
| --- | ---: | ---: |
| Configurations exportées | 15/15 | 15/15 |
| Contrôles entrés dans l’évaluateur | 0 | 1 035 |
| Faits natifs déclarés | 0/522 | 493/522 |
| Références natives résolues | 0/20 | 20/20 |
| Résultats ayant atteint une comparaison | 0 | 21 |
| Comparaisons par objet | 0 | 44 |
| PASS | 0 | 18 |
| FAIL | 0 | 3 |
| NOT_APPLICABLE | 0 | 88 |
| NOT_VERIFIABLE | 1 035 | 926 |

Les comparateurs exercés sur le corpus sans politique sont MP-05 (28), MP-02 (6), MP-03 (5), MP-01 (4) et MP-08 (1). Les compteurs viennent du passage effectif dans le comparateur. Ils distinguent ce passage de l’examen d’une fiche et du constat d’un inventaire vide.

| Première raison par résultat NOT_VERIFIABLE | Nombre |
| --- | ---: |
| Politique absente sur une fiche CORE-B | 840 |
| Déclaration manquante ou ambiguë | 59 |
| Lignes liées à la preuve ou à l’inventaire indéterminées | 17 |
| Transport Syslog indéterminé | 10 |

Cette campagne mesure l’exécution sur les fichiers fournis sous le contrat statique demandé. Les 15 snapshots ont été construits comme corpus partiel. Leurs prédicats locaux ne constituent pas un oracle indépendant des verdicts V1, notamment pour les exclusions d’inventaire.

## Validation

- 289 tests ciblés Huawei et Junos réussis, dont l’invariance des verdicts avec ou sans métadonnées, la portée d’une erreur locale et l’héritage appliqué dans une interface.
- 179 tests ciblés réussis après le dernier ajustement de projection. La suite complète compte 1 127 réussites, 5 ignorés et les mêmes 10 échecs historiques.
- Les 15 fichiers donnent les mêmes verdicts et compteurs de comparaison lorsque modèle, release et complétude sont fournis comme métadonnées facultatives.
- 528 couples verdict/applicabilité Cisco identiques aux références LAB A–F.
- Syntaxe du wrapper PowerShell vérifiée. Son exécution était bloquée par la politique Windows de la session. Le lot a été exécuté avec le lanceur Python.

La suite complète a été exécutée avec `pytest -q --tb=short --basetemp ../tmp/huawei_static_full_final tests` depuis `routeur/`. Le comparateur `docs.phase_show_evidence.compare_labs` a utilisé les références LAB A–F locales.

## Exécution

```powershell
.\.venv\Scripts\python.exe routeur\audit_cli.py config.cfg --output resultat --os-family huawei_vrp8 --benchmark huawei-netengine-v1.0
.\.venv\Scripts\python.exe run_huawei_batch.py --input test-huwei --output huawei_batch_results
```

`--huawei-policy profil.json` ajoute une politique à un audit individuel. Le batch Python accepte `--policy profil.json`. Voir le [guide complet](HUAWEI_AUDIT_USAGE.md).

Fichiers concernés par l’implémentation et les tests. `routeur/huawei/{parser,models,normalize,projection,__init__,__main__}.py`, `routeur/huawei/audit_v1/{qualification,__init__}.py`, `routeur/{audit_cli,cli}.py`, `routeur/tests/test_huawei_v1_robustness.py`, `run_huawei_batch.py` et `run_huawei_batch.ps1`.
