# Performances TTP Huawei VRP 8

Mesures sous Windows, Python 3.12.14, TTP 0.10.1. Comparaison entre l'archive v0.4 extraite et le pipeline intégré. Les entrées contiennent des interfaces LoopBack uniques, des adresses IPv4, des séparateurs et une terminaison. Le benchmark vérifie les inventaires natif et commun, puis applique le schéma JSON du dépôt à l'export.

| Lignes | Parsing avant → après | Normalisation et projection avant → après | Sérialisation avant → après | Total avant → après | Instances TTP avant → après | Pic Python avant → après |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 000 | 0,134 → 0,060 s | 0,857 → 0,172 s | 0,008 → 0,005 s | 0,999 → 0,237 s | 5 → 3 | 6,86 → 4,65 Mio |
| 10 000 | 0,854 → 0,650 s | 3,362 → 2,218 s | 0,109 → 0,089 s | 4,328 → 2,950 s | 10 → 3 | 42,79 → 40,98 Mio |
| 50 000 | 4,290 → 3,242 s | 14,303 → 10,298 s | 0,436 → 0,375 s | 18,981 → 13,906 s | 41 → 3 | 204,87 → 204,27 Mio |

Chaque durée est la médiane de trois passages après un échauffement. La construction TTP mesurée à 50 000 lignes passe de 0,298 s à 0,013 s. La préparation structurelle et l'assemblage des captures font partie du temps de parsing. L'étape de normalisation comprend Pydantic et la validation JSON Schema utilisée par le moteur. La vérification indépendante du schéma après sérialisation est mesurée à part. Le pic est celui des allocations Python observées avec `tracemalloc` lors d'un passage séparé. Les durées sont des temps muraux, sous la charge locale des tests. Les comptes d'interfaces et d'adresses attendus et les tailles sérialisées concordent pour les trois tailles.

La compilation est mutualisée par template au sein d'une transaction. Le dispatch élimine les candidats racine sur les lignes indentées et inversement. Le cache contient les templates et les métadonnées de validation. Les entrées TTP restent bornées par lot de 4 096 lignes contextualisées. La projection utilise le schéma JSON livré, chargé une fois par processus. La validation du contrat reste la principale composante du temps à 50 000 lignes.

```powershell
.\.venv\Scripts\python.exe routeur/huawei/benchmark.py --engine tmp/huawei_v04_original/routeur
.\.venv\Scripts\python.exe routeur/huawei/benchmark.py
```

Les [échantillons bruts](PERFORMANCE_RESULTS.json) contiennent les trois répétitions, les médianes et les pics par taille. Le dernier test supplémentaire de reconnaissance de credential opaque a été ajouté après la mesure. Le corpus de mesure utilise uniquement des interfaces, des adresses et des séparateurs.
