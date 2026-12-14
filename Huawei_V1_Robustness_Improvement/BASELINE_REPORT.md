# Baseline reproduite

Le workspace était propre au démarrage, au commit `fdf5df4`. Le rejeu de `reports/huawei_validation/replay.py` a reproduit les chiffres utiles de la validation initiale, avec Python 3.12.14, TTP 0.10.1 et Pydantic 2.14.1.

| Domaine | Baseline mesurée |
| --- | ---: |
| Snapshots traités | 15/15 |
| Directives cohérentes / inconnues / mal classées | 487 / 76 / 2 sur 565 |
| Couples commande/vue extraits | 52/126 |
| Valeurs recalculées indépendamment | 217/217 |
| Contrôles avec une directive principale | 34/69 |
| Sondes locales concordantes | 32/32 |
| Résultats émis / verdicts substantiels vérifiés | 1 035 NOT_VERIFIABLE / 0 |
| Causes et limites documentées | 21 |

La suite complète avant intervention donne 1 010 réussites, 5 ignorés et 10 échecs existants. Le corpus est synthétique, partiel et dépourvu de profils et oracles approuvés pour V1. La baseline vérifie donc la garde de source et quelques comportements locaux.

Les sorties initiales et leurs oracles demeurent dans `reports/huawei_validation/`. Le rejeu après correction écrit dans `tmp/`. Les 15 fichiers ont été utilisés sans changement d’identité, de lignes ou de paramètres.
