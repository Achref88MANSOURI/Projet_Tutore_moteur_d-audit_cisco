# Normalisation et résolution des références

Chaque document compare la ligne brute via sa référence expurgée, la déclaration TTP et le fait natif. Le replay de chaque étape reproduit exactement le document intermédiaire de l’opération publique avant expurgation. Les 487 directives reconnues et cohérentes conservent une provenance dans la même vue. Un sous-ensemble de 217 valeurs a été recalculé depuis le texte indépendamment des faits produits. Les **217/217** correspondent. Ce sous-ensemble couvre notamment polarités Telnet et NTP, délais et plages VTY, adresses et préfixes, listes SSH ordonnées, identifiants ACL, noms et chaînes de trafic et RD.

Les **76 directives manquantes** et **2 déclarations incorrectes** se répercutent en aval. Elles restent des conséquences des lacunes de parsing. Les formes erronément acceptées sur CFG-12:8 et CFG-14:17 deviennent des faits natifs sous la mauvaise clé. Les autres faits qualifiés par leur seule provenance restent hors du dénominateur de comparaison indépendante des valeurs.

## Qualification

Les 15 opérations réelles conservent les déclarations non qualifiées et une projection `input_not_qualified_for_projection`, sans document RouterContractV1 ni fait effectif. Les 20 références natives de ce passage sont indéterminées à ce niveau de qualification. Le corpus ne démontre aucun cas de résolution d’héritage. Une deuxième normalisation fournit en mémoire une cible M14/R023 et un type d’export hypothétiques, tout en conservant la capture partielle. Elle sert uniquement à diagnostiquer les faits candidats et les liaisons locales. Elle ne qualifie pas les données de production.

## Liaisons examinées

- **3/20 références natives sont indéterminées dans cette deuxième lecture.** CFG-14:11, :16 et :22 demandent le VLAN déclaré par `vlan batch` à la ligne 4. La directive manquante explique les trois effets.
- **22 faits restent candidats et non résolus**, dont 12 règles ACL nues, 7 paramètres de processus et 3 en-têtes de politique de trafic. Leur valeur syntaxique reste visible.
- **CP-23/CP-24.** Cinq sondes de référence atteignent leur ACL puis rencontrent une règle `acl_bare` non qualifiée. La décision actuelle est confirmée. L’admissibilité R023 de la forme nue dans le sous-ensemble de la fiche doit être arbitrée.
- **DP-03.** CFG-11:25, CFG-13:33 et CFG-15:46 pointent vers une politique déclarée sous la forme simple. Le résolveur cherche `v1_traffic_shared` et s’arrête avant de pouvoir confirmer la chaîne. Les formes d’ACL avancées et les actions de certains comportements restent également incomplètes.
- **CPU.** Sur CFG-09, les trois sondes CP-25 à CP-27 atteignent leur liaison et leur ACL avec les valeurs de politique locales explicites.

Voir les [écarts de normalisation](NORMALIZATION_GAPS.csv) et les sondes de référence dans [les statistiques](STATISTICS.json).
