# Rapport d’intégration Huawei V1.0

Le moteur charge le catalogue fourni et vérifie les identifiants, les relations avec l’inventaire des commandes et les définitions de politique. Les 69 fiches ont un chemin d’évaluation identifiable. La [matrice](HUAWEI_CONTROL_COVERAGE.csv) indique 63 contrôles dont les entrées syntaxiques et normalisées sont couvertes et 6 dont la couverture reste partielle. Les 89 familles ont au moins une forme représentée. Deux familles ont un gabarit générique d’options partiellement couvert.

La mission ajoute 12 fichiers et intervient dans 7 fichiers existants, dont le checkpoint. Le catalogue déjà présent dans le workspace reste la source du référentiel.

| Fichiers | Modification |
| --- | --- |
| `huawei/v1_syntax.py` | Ajout de groupes TTP tabulaires générés depuis 80 signatures internes avec numéros de ligne et contrôle de l’ascendance réelle. |
| `huawei/parser.py`, `huawei/ttp_engine.py`, `huawei/catalog.py`, `huawei/privacy.py` | Sélection des formes V1 dans l’audit, conversion typée des nouvelles captures et retrait des deux emplacements possibles de secret dès l’extraction. |
| `huawei/normalize.py`, `huawei/v1_facts.py` | Conservation dans les faits natifs et résolution des vues, objets et références. |
| `huawei/audit_v1/` | Catalogue, politiques par cible, évaluateurs des trois plans, quatre verdicts et preuves individuelles. |
| `audit_cli.py` | Sélection Huawei et réutilisation de l’export d’archive avec présentation HTML. |
| `docs/huawei/v1/`, `docs/huawei/PROGRESS.md` | Matrice, rapports de développement, usage, future validation et checkpoint. |

L’opération s’appuie sur la représentation native Huawei pour la vue, l’index, la direction et la famille. Elle conserve les déclarations avant comparaison avec la politique. L’agrégation garde la priorité d’un échec indépendant et la règle existentielle du collecteur approuvé pour MP-19. La synthèse utilise P1/P2 et les quatre totaux. Aucune conversion en sévérité CIS ou DISA ni formule de score n’a été retenue.

| Contrôle | Réserve et preuve nécessaire |
| --- | --- |
| MP-12, MP-13, MP-14 | Les options de groupe SNMPv3 hors des combinaisons de vues reconnues demandent une grammaire R023 qualifiée. |
| MP-19, MP-20 | Les variantes optionnelles de collecteur, notamment les identités à port ou canal explicite, demandent des formes documentées et une capture. Les formes sans option, TCP avec politique SSL et UDP explicite sont représentées. |
| DP-23 | Les bornes sont extraites dans les deux ordres et leur cohérence est vérifiée. Les répétitions ambiguës demandent une preuve de priorité. |

La qualification structurelle est globale par capture. Une ligne hors sous-ensemble, un marqueur non qualifié ou un groupe non résolu peut rendre les 69 verdicts indéterminés même si certaines déclarations sont lisibles. Les preuves exploitables gardent leurs numéros de ligne. Les exclusions de politique reposent sur la dérogation attestée dans le profil local.

Le statut `INTEGRATED` décrit le chemin de code. La validation fonctionnelle des règles reste en attente des captures de l’équipe.
