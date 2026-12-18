# Suivi de l’intégration Nokia

## V1.6

63 prédicats actifs, dont 54 sous-critères DISA. Cinq candidats prioritaires et un prédicat de calendrier BGP sont validés sur des configurations synthétiques. Les travaux encore réalisables sur le JSON sont répertoriés pour chaque chantier. [Rapport V1.6](FINAL_REPORT_V1_6.md) · [Validation](VALIDATION_V1_6.md) · [Catalogue](FINAL_CONTROL_CATALOG.csv)

## V1.5

57 prédicats actifs, dont 49 sous-critères DISA. Résolution des collections et références, localisation des diagnostics et sept ajouts validés sur fixtures. Le lot externe reste réservé à l’équipe. [Rapport](FINAL_REPORT_V1_5.md) · [Validation](VALIDATION_V1_5.md)

## V1.4

Huit candidats activés dans le profil de configuration, pour 50 prédicats dont 46 dérivés de DISA. Les parcours HTTP, CLI, Edge et ZIP ont été validés sur fixtures. Le lancement manuel utilise l’ensemble exact des identifiants du manifest. La campagne externe est réservée à l’équipe. Les 20 candidats et familles sans activation sont détaillés dans la matrice. [Rapport V1.4](FINAL_REPORT_V1_4.md) · [Validation](VALIDATION_V1_4.md) · [Matrice](NEW_CONTROL_QUALIFICATION_V1_4.csv)

## V1.3

Le contrat d’entrée distingue hypothèses et observations. La résolution applique les défauts vérifiés après les valeurs explicites et héritées, puis qualifie les absences et les blocages techniques par contrôle. Les 42 fiches contiennent un champ de politique V1.3. Les autres champs conservent la qualification historique et les clauses STIG.

La campagne couvre 13 fichiers et 546 verdicts, avec 49 PASS, 265 FAIL, 219 NOT_APPLICABLE et 13 NEEDS_REVIEW. Les 526 revues V1.2 ont chacune été comparées à un verdict attendu à partir des fichiers bruts. Les 13 revues restantes concernent les MAC SSH effectifs. [Validation V1.3](VALIDATION_V1_3.md) · [Comparaison par contrôle](BEFORE_AFTER_V1_3.csv) · [Limites](LIMITATIONS.md)

## V1.2

Baseline reproduite sur 13 fichiers. Les 42 sous-critères ont une fiche de qualification. Le résolveur commun, les groupes littéraux pris en charge, les preuves dual-stack de CFG-830, les références ciblées et l’isolation par dépendance sont intégrés. Les quatre faux FAIL iBGP ont été corrigés et huit conclusions LDP insuffisamment prouvées ont été retirées.

La campagne finale de 546 résultats est comparée par identité. Le passage ciblé donne 85 réussites. Edge a rejoué le scénario Nokia. L’application des défauts reste suspendue à une preuve de version et de couverture. Les héritages complexes et les autres périmètres statiques à compléter sont recensés. [Validation V1.2](VALIDATION_V1_2.md) · [Matrice avant/après](BEFORE_AFTER_COMPARISON.csv) · [Limites](LIMITATIONS.md)

## Intégration V1.1

N-I0 à N-I6 terminées. Archive de référence localisée à la racine et baseline originale de 48 tests réussie. Le moteur intégré, son catalogue, l’orchestration, les points d’entrée CLI et HTTP, le dashboard et ses exports ont été validés.

- **Moteur** — 42 prédicats exécutés, 132 exigences sources et contrat Nokia indépendant. Les résultats complets, motifs et preuves concordent avec la V1.1 sur les cas comparés.
- **Validation** — 64 tests Nokia, 125 tests ciblés des parcours existants, import et quatre téléchargements dans Edge. Les 1 412 résultats des tests existants correspondent à la référence par identifiant.
- **Limites** — Les huit candidats supplémentaires cités par la V1.1 restent à identifier par une source traçable. Les 90 exigences sans prédicat et le statut intégral des 132 exigences restent visibles. Validation sur échantillons synthétiques.

Le dépôt est prêt pour une validation indépendante de cette intégration. [Guide](USER_GUIDE.md) · [Rapport](INTEGRATION_REPORT.md) · [Validation](VALIDATION.md) · [Limites](LIMITATIONS.md)
