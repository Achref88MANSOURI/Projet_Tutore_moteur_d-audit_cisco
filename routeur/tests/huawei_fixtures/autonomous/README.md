# Configurations synthétiques d’acceptation

Le fichier `cases.json` associe un fichier de configuration synthétique à un ensemble volontairement borné de verdicts attendus. Les adresses et secrets d’exemple sont réservés aux fixtures. Les verdicts ont été définis à partir des exigences documentées du catalogue V1.1. Les autres verdicts produits lors du même audit restent hors oracle pour ce cas.

Les cas positifs et négatifs couvrent les mêmes exigences avec des entrées indépendantes. Les cas mixtes et les mutations vérifient la sélection des objets, l’agrégation et le refus de preuves ambiguës. Les états d’indétermination des exigences contextuelles sont aussi couverts. Aucun cas ne se présente comme un export matériel authentifié.

Depuis `routeur`, utiliser la suite `tests/test_huawei_autonomous.py`. Le [rejeu de production](../../../../reports/huawei_autonomous/validate.py) matérialise les fixtures et appelle le point d’entrée réel du CLI.
