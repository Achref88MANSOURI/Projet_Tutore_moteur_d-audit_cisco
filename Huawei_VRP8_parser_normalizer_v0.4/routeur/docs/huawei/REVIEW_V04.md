# Revue v0.4 — passage à TTP

## Architecture

`display current-configuration include-default` → prétraitement Python (bornes, numéros physiques, marqueurs) → TTP (groupes table par commande, candidats contextualisés) → validation de la véritable ascendance et des arguments → modèles natifs → normalisation conservatrice → projection commune.

Le moteur charge des templates locaux uniquement. La première unité lexicale oriente les lots de candidats, mais n'autorise aucun fait. Les lignes sont préfixées avec un identifiant physique et un contexte candidat. Le parseur valide ensuite le contexte réel en suivant les blocs de l'export. Aucun `fullmatch` du catalogue historique ne sert à extraire les commandes. Les expressions régulières de capture résident dans les fichiers TTP ; celles de Python concernent les métadonnées de l'export et la validation, pas l'extraction principale. Les valeurs de secrets capturées sont supprimées avant publication. Cette protection doit être retestée avec TTP réel ; elle ne constitue pas un audit de confidentialité.

## Inventaire

| Template | Signatures |
|---|---:|
| system | 4 |
| interfaces | 16 |
| routing | 23 |
| aaa | 23 |
| management | 30 |
| acl | 3 |
| vpn | 5 |
| supervision | 16 |
| mpls | 9 |
| ip_services | 18 |
| advanced | 13 |
| Total | 160 |

166 variantes physiques de motifs. Les signatures et leur qualification sont reprises de v0.3 sans élargissement documentaire. Les variantes, y compris les options de durée, ACL et certains secrets, sont explicitées dans TTP_MIGRATION_MANIFEST.json. Les motifs v0.3 de catalog.py sont conservés uniquement comme trace de migration.

## Sources TTP consultées

- https://ttp.readthedocs.io/en/latest/Groups/Attributes.html (method=table)
- https://ttp.readthedocs.io/en/latest/API%20reference.html (constructeur, parse, result)
- https://ttp.readthedocs.io/en/latest/Forming%20Results%20Structure/index.html (groupes et résultats)

## Qualification

Deux tests statiques/de blocage réussis ; deux tests réels TTP bloqués par la dépendance manquante. Les 100 tests collectés incluent les 96 tests hérités et les quatre nouveaux tests. Les résultats v0.3 ne sont pas réutilisés comme résultats v0.4. Aucun mock ne remplace TTP. La structure de retour attendue de TTP doit être vérifiée par exécution sur la version verrouillée du dépôt. Les performances, les variantes de blancs et les collisions éventuelles entre groupes doivent être mesurées sur ce moteur réel avant intégration. Voir INTEGRATION_CODEX.md.
