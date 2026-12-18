# Validation Nokia V1.2

## Corpus externe

La baseline reproduite dans `nokia_batch_results/20261215_204113/` correspond à l’historique `20261215_202848/` sur les 546 couples configuration et contrôle, ainsi que sur les empreintes des entrées. La campagne V1.2 `20261215_210517/` contient les rapports JSON et HTML, la normalisation, les diagnostics, les statistiques par plan et les motifs de revue. Les 13 exécutions ont réussi dans les deux passages.

| Verdict | Référence | V1.2 |
| --- | ---: | ---: |
| PASS | 24 | 20 |
| FAIL | 4 | 0 |
| NEEDS_REVIEW | 518 | 526 |
| NOT_APPLICABLE | 0 | 0 |

| Transition | Nombre | Qualification |
| --- | ---: | --- |
| PASS → PASS | 16 | Verdict conservé |
| FAIL → PASS | 4 | CFG-830. La source iBGP IPv6 de PE1 à PE4 correspond à l’adresse de l’interface system dans chaque instance. |
| PASS → NEEDS_REVIEW | 8 | CFG-832. La présence d’une adresse système IPv4 ne qualifie pas à elle seule la source LDP effective. |
| NEEDS_REVIEW → NEEDS_REVIEW | 518 | Verdict conservé. La qualification indépendante de tout ce sous-ensemble reste ouverte. |

La matrice contient les 546 lignes, les raisons avant/après et les preuves disponibles. Le rejeu a vérifié la présence des 966 utilisations de pointeurs de preuve dans les normalisés, et la présence d’une raison et d’une preuve attendue dans les 4 641 sous-vérifications en revue. Le rapport a produit 2 636 liens d’inventaire de configuration résolus à partir des références explicites d’infrastructure. Ces chiffres de résolution structurelle ne constituent pas une qualification indépendante de toutes les relations. [Comparaison par contrôle](BEFORE_AFTER_COMPARISON.csv)

## Tests et mesure de résolution

- Avant les changements, **64 tests Nokia réussis**.
- Après les changements, **85 tests réussis**, dont 82 tests Nokia et trois vérifications ciblées des composants partagés. Les tests historiques conservent les mutations. Les assertions affectées ont été ajustées uniquement pour les changements justifiés. Le cas positif synthétique en mémoire ajoute un sélecteur LDP et un attachement réel du filtre. Les fichiers de référence restent inchangés.
- Edge a exécuté l’import, les filtres, les preuves et les quatre téléchargements avec le moteur V1.2. La fixture historique produit 40 PASS et deux revues pour les preuves spécifiques LDP et d’attachement.
- Les **quatre cas PE** dont la source iBGP IPv6 est identifiable dans le corpus concluent correctement. Ce sous-ensemble donne 4/4 pour le scénario prioritaire. Les tests synthétiques couvrent les faux positifs de correspondance, la non-conformité sur port explicitement lié, l’inventaire partiel, les instances distinctes et les variantes de notation.
- La revue a produit **42 fiches**. Les métriques globales de faux PASS, faux FAIL, cas résolubles et revues légitimes exigeraient un oracle indépendant pour l’ensemble des 546 cas. Elles restent non mesurées. [Fiches](CONTROL_QUALIFICATION.csv) · [Limites](LIMITATIONS.md)

## Commandes exécutées

Depuis la racine du dépôt

```powershell
.venv/Scripts/python.exe run_nokia_batch.py
.venv/Scripts/python.exe routeur/docs/nokia/compare_campaigns.py nokia_batch_results/20261215_204113 nokia_batch_results/20261215_210517 routeur/tmp/nokia-v12-final-transitions.csv
```

Depuis `routeur/`

```powershell
../.venv/Scripts/python.exe -m pytest -q --tb=short -k nokia --basetemp tmp/nokia-v12-before tests
../.venv/Scripts/python.exe -m pytest -q --tb=short --basetemp tmp/nokia-v12-acceptance -k 'nokia or test_only_one_listener or test_platform_protection_and_template_isolation or test_auto_detection_rejects_unknown_input' tests
node tests/nokia_browser.cjs
```

Le test navigateur a utilisé Node, Playwright et l’exécutable Edge déjà présents. La suite globale multi-constructeurs n’a pas été rejouée dans cette mission.
