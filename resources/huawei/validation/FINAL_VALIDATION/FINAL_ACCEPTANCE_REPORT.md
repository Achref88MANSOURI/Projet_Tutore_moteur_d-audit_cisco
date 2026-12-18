# Huawei NetEngine V2.0 — bilan d’acceptation du 15 décembre 2026

**Le profil autonome est opérationnel sur les deux corpus synthétiques. L’acceptation exhaustive sur matériel R023 reste ouverte.** Les 69 identifiants historiques ont une fiche de décision. Le profil révisé comporte 48 exigences autonomes et 21 contextuelles. Les 48 autonomes ont toutes produit PASS et FAIL face à des attentes indépendantes. Ces chiffres portent sur les exigences révisées et leur portée déclarée.

- [Utilisation et interfaces](USAGE.md) · [Catalogue V2](../Huawei_Audit_Control_Catalog_V2/CONTROL_CATALOG.json) · [Archive des dix déploiements](../huawei_batch_results/Huawei_Batch_20261215T025318_097219Z.zip)
- [Décisions CSV](CONTROL_DECISION_MATRIX.csv) · [Décisions JSON](CONTROL_DECISION_MATRIX.json) · [Couverture des essais](CONTROL_TEST_COVERAGE.csv) · [Attentes et observations](EXPECTED_VS_ACTUAL.csv)
- [Architecture](ARCHITECTURE.md) · [Corrections](CORRECTED_DEFECTS.md) · [Preuves et limites documentaires](DOCUMENTARY_EVIDENCE.md) · [Régression](REGRESSION_REPORT.md)

## Avant et après

Référence Git locale `6154fc02002b1c9e35791ff45e564b80a3ab545c`. Les quinze anciens fichiers avaient été retirés du répertoire de travail avant cette intervention. Leurs contenus ont été lus depuis cette référence dans `tmp/v2_old` pour le rejeu. Les suppressions locales et les dix nouveaux fichiers ont été préservés. [Empreintes initiales](BASELINE_SHA256.json) et [mesures détaillées](BEFORE_AFTER_STATISTICS.json).

| Corpus et profil | Contrôles examinés | ID avec comparaison | Comparaisons par objet | PASS | FAIL | N/A | Indéterminés | Erreurs techniques V2 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 15 historiques, V1.1 | 1 035 | 24 | 151 | 77 | 16 | 428 | 514 | — |
| 15 historiques, V2.0 | 1 035 | 42 | 1 213 | 172 | 114 | 682 | 67 | 0 |
| 10 déploiements, V1.1 | 690 | 21 | 437 | 112 | 12 | 176 | 390 | — |
| 10 déploiements, V2.0 | 690 | 47 | 842 | 296 | 38 | 309 | 47 | 0 |
| 53 scénarios indépendants V2.0 | 3 657 | 68 | 4 845 | 390 | 549 | 2 609 | 103 | 7 |

La V1.1 historique a été reproduite. Les indéterminés V1.1 désignent `NOT_VERIFIABLE` et ceux de V2 exclusivement `UNKNOWN` externe. Les changements d’exigence, d’inventaire et d’applicabilité interdisent d’interpréter la différence de PASS comme une évolution de sécurité des équipements.

Les 10/10 déploiements ont abouti. Le manifeste et le comptage physique concordent sur 2 364 lignes, 1 833 directives, 531 lignes de structure, 110 interfaces, 53 ACL et 14 VRF. Les directives reconnues passent de 1 741 à 1 833 sur 1 833. Les faits déclarés passent de 1 845/1 908 à 1 990/2 010 et les références déclarées de 155/167 à 177/177. Les 20 faits opaques restants portent sur les secrets utilisateurs. Sur les 15/15 fichiers historiques, la reconnaissance passe de 562/565 à 565/565, les faits de 579/608 à 611/611 et les références restent à 46/46. [Détail des 95 directives récupérées](DIRECTIVE_CHANGES.csv).

Pour les dix déploiements, **296/334 = 88,6 %** de conformité parmi les seuls PASS et FAIL. **334/690 = 48,4 %** des contrôles examinés aboutissent à une conclusion binaire. Les 309 exclusions et 47 UNKNOWN sont comptés séparément. Les 346 constats ayant atteint au moins un comparateur incluent des objets décidables dans des résultats globaux UNKNOWN. Un taux de reconnaissance syntaxique ne mesure pas l’exactitude de ces décisions.

## Validation indépendante

- Les dix fichiers offrent 227 attentes partielles sur 32 contrôles. Les objets reliés aux lignes citées concordent dans **227/227** cas. Les agrégats concordent dans **226/227** cas.
- L’écart unique concerne `NE8-MCAST-05.cfg`, CP-09. Les deux protections citées aux lignes 105 et 114 passent. Les trois autres activations PIM-SM, lignes 122, 130 et 141, n’établissent pas l’obligation de filtrage de leurs voisins. Le résultat de l’équipement est UNKNOWN. L’oracle décrit explicitement une propriété sélectionnée. Il a été conservé tel quel.
- Sur les 53 cas supplémentaires, **265/265 attentes** concordent et couvrent les 69 identifiants. Les 48 autonomes et 10 contextuels ont des témoins PASS et FAIL. Huit autres contextuels ont une branche FAIL vérifiée et deux une branche PASS. DP-21 a seulement les branches N/A et UNKNOWN, le traitement adapté à un chemin matériel ne s’observant pas dans la capture. Chaque contextuel a un témoin N/A et un témoin UNKNOWN. Les essais négatifs de quotas nuls et de protections STP contradictoires sont des tests de robustesse logicielle. Leur acceptation par un routeur physique n’est pas démontrée.
- Les 78 tests ciblés et les 19 mutations finales réussissent. Les 492 attentes vérifiées sur les deux campagnes ne constituent pas un oracle exhaustif de toutes les décisions calculées. Les 15 fichiers historiques ont servi à la régression.

## Les 47 UNKNOWN du corpus enrichi

| Contrôle | Nombre | Information extérieure manquante |
|---|---:|---|
| MP-35 | 10 | Comptes autorisés à employer le mot de passe seul |
| DP-01 | 10 | Utilisation physique des ports potentiellement ouverts |
| DP-04 | 10 | Budget ARP justifié par segment |
| DP-03 | 7 | Frontières externes et flux à filtrer |
| CP-09, CP-11, CP-12 | 3 | Interfaces soumises au filtrage des voisins, groupes Join et domaines RP concernés, un cas chacun |
| DP-06 | 1 | Rôle STP et ports de confiance |
| DP-12 | 1 | Capacité SEND des voisins |
| DP-17, DP-18, DP-19 | 3 | Capacité de voisinage, budgets ND par type et budget de reprise DAD, un cas chacun |
| DP-21, DP-22 | 2 | Traitement du chemin de transit et exceptions de destination, un cas chacun |

[UNKNOWN_ANALYSIS.csv](UNKNOWN_ANALYSIS.csv) donne les objets, les observations et les besoins externes des trois campagnes. Les 294 objets indéterminés du corpus enrichi se répartissent entre 278 objets sous agrégat UNKNOWN et 16 sous agrégat FAIL. Une violation certaine garde la priorité. Les autres corpus suivent la même convention.

## Erreurs et limites d’acceptation

- Aucun contrôle sans verdict et aucune erreur technique sur les 25 configurations rejouées. Les sept diagnostics de la [campagne négative](TECHNICAL_ERRORS.csv) sont attendus. La ligne ND opaque de `nd-isole` empêche six décisions dépendantes et laisse DP-14 exploitable. L’incertitude locale de `mixte` conserve le FAIL MP-05 établi sur une autre VTY. Le total de la campagne indépendante est ainsi de 3 651 verdicts pour 3 657 examens. Aucune erreur technique n’est transformée en UNKNOWN.
- Les corpus sont synthétiques. Le contrat de collecte est appliqué aux entrées de test, sans preuve matérielle d’exhaustivité. Les défauts non attestés, dont le transport Syslog, les listes cryptographiques natives et le traitement RH0, sont consignés dans le [registre](HUAWEI_DEFAULTS_REGISTRY.json). Les exigences de preuve explicite MP-01, MP-20 à 24 et DP-20 sont des choix de profil. Elles ne démontrent pas le comportement implicite de toutes les versions.
- Les groupes d’interfaces sont bornés aux formes documentées et implémentées. Les combinaisons de politiques, variantes de grammaire, lignées d’héritage et interactions de matériels ne sont pas toutes couvertes. Les contrôles de trafic établissent une propriété restrictive de la chaîne modélisée. Ils ne prouvent pas l’adéquation aux flux métier. Les contrôles CPU évaluent la définition. Les tiers de confiance, les budgets de ressources, les sessions, l’application sur carte et la réception effective des messages sont hors de portée du fichier.
- Les dix échecs historiques de la suite générale, cinq tests ignorés, l’absence des références LAB Cisco et la restriction d’exécution du lanceur PowerShell figurent au [rapport de régression](REGRESSION_REPORT.md). Le test direct du lanceur Python a abouti. L’absence de régression sur toutes les plateformes et la conformité exhaustive sur équipement réel ne sont pas certifiées.

Le travail a été effectué localement, sans modification des oracles fournis, sans commit ni push.
