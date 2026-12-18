# Intégration Huawei VRP 8 — phases H15 à H26

L'intégration fournit une chaîne de parsing et de normalisation locale. Elle publie une enveloppe avec des déclarations, des références, des diagnostics et une projection partielle validée. Le support documentaire couvre les formes sélectionnées pour NetEngine 8000 M14, M8 et M4 sur `V800R023C00SPC500`. La validation matérielle reste à établir.

## État initial

- Branche `main`, HEAD `9561179d61a65749ba7b02abb1ee3360401d4912`. Le seul élément préexistant signalé par `git status --short` était le dossier non suivi `Huawei_VRP8_parser_normalizer_v0.4/`.
- Archive v0.4 trouvée dans Downloads et extraite sous `tmp/huawei_v04_original/`. SHA256 `5b573aed36e14450fc1bc655e45185ac9cd554090196b6b352a5d5e2f6613434`. Les sources originales sont préservées.
- Interpréteur `.venv/Scripts/python.exe`, Python 3.12.14. TTP 0.10.1, ttp_templates 0.6.18, Pydantic 2.14.1, jsonschema 4.26.0, pytest 8.4.2. Aucun changement de dépendance.
- L'archive a réussi ses 100 tests avec ces dépendances. L'exécution réelle a confirmé le format de retour TTP et la compatibilité de base des groupes `table`. Les cas absents de ce jeu ont été vérifiés séparément.

## Défauts reproduits et corrections

| Défaut de la v0.4 | Correction intégrée |
| --- | --- |
| Un secret connu réutilisé comme nom ou description pouvait sortir, puisque seul le champ TTP du credential direct était supprimé. | Recherche locale des credentials et de leurs réemplois. Suppression des valeurs contaminées dans les modèles publics, provenance conservée sous statut `protected`. |
| Un écho d'export ordinaire contredisant le type déclaré pouvait laisser des faits qualifiés. | Écho, type déclaré et en-tête sont contrôlés ensemble. Une contradiction empêche la projection. |
| Un `return` dans un bloc texte opaque pouvait terminer prématurément l'analyse. | Le parseur maintient la quarantaine du bloc et reconnaît une clôture explicite quand sa forme est connue. |
| L'astérisque impliquait un état hors ligne dans `include-default`. | Sémantique hors ligne limitée aux exports `all` et `inactive` indiqués dans le guide R023. Les marqueurs non qualifiés restent explicites dans les faits. |
| La forme NTP exportée avec `cipher` était inconnue. | Variante TTP avec valeur secrète retirée et quarantaine des fragments de cipher non fermés. |
| Deux déclarations NTP incompatibles pour une adresse pouvaient sembler représenter une association valide. | Conflit natif et omission de la liste commune. |
| Les listes filtrées sur un seul espace pouvaient rejeter une commande à blancs répétés. | Variantes TTP de listes testées avec des espacements multiples. |
| Le moteur recompilait chaque template par lot, et la projection reconstruisait le schéma dérivé pour chaque document. | Une instance de template par transaction et validation avec cache du JSON Schema enregistré dans le dépôt. |
| La présence d'une interface était un indice suffisant pour proposer IOS. | Détection fondée sur indices positifs et sélection explicite requise pour les fragments ambigus. |

## Organisation et fichiers

- `routeur/huawei/` contient le moteur TTP, le traitement structurel, le catalogue de métadonnées, les modèles, la résolution, la confidentialité, la projection et les outils locaux.
- `routeur/templates/huawei_vrp8/` contient les 11 templates repris. Les variantes ont été étendues dans `system.ttp`, `interfaces.ttp`, `supervision.ttp`, `management.ttp` et `aaa.ttp`. Le manifeste aligne les 173 signatures et les familles. Les règles de reconnaissance historiques ont été retirées du catalogue Python.
- `routeur/tests/` contient les trois suites v0.4 reprises et les cas indépendants. L'inventaire de migration reflète désormais 173 signatures. Le test hors ligne a été déplacé vers l'export documenté, et le cas historique `*` dans `include-default` est couvert par un oracle indépendant qui attend un état non résolu.
- `routeur/platforms.py`, `routeur/parser/platform.py` et `routeur/cli.py` raccordent la normalisation et protègent le parcours Cisco contre les exports Huawei identifiés. Le README documente les points d'entrée.

Voir la [décision d'architecture](ARCHITECTURE_DECISION.md), la [couverture](COVERAGE_REPORT.md), la [projection](NORMALIZATION_MAPPING.md), les [validations](VALIDATION_REPORT.md) et les [mesures](PERFORMANCE_REPORT.md).
