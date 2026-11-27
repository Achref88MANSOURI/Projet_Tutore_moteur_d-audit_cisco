# Validation ciblée du moteur CIS

## Authentification des lignes

Les contrôles 1.1.4 et 1.1.6 évaluent l'association explicite et ses dépendances. Une association valide et un inventaire qualifié permettent PASS. Une authentification explicitement non AAA permet FAIL pour la ligne concernée. Une liste inconnue ou des dépendances non résolues imposent NEEDS_REVIEW.

Le benchmark demande une commande de ligne explicite dans sa procédure d'audit et indique aussi que la liste AAA par défaut s'applique par héritage. Cisco documente l'application automatique de la liste par défaut. En présence de cette seule liste, le moteur conserve NEEDS_REVIEW et explique les deux éléments. Une commande de retrait ou de réinitialisation ne devient pas automatiquement une preuve d'absence d'authentification effective. [Benchmark CIS IOS 15 v4.1.1, pages 18 et 22](https://itsecure.hu/wp-content/uploads/2025/05/CIS_Cisco_IOS_15_Benchmark_v4.1.1_ARCHIVE.pdf). [Cisco IOS 15M&T, configuration AAA](https://www.cisco.com/c/en/us/td/docs/ios/sec_user_services/configuration/guide/convert/aaa/sec_cfg_authentifcn.html).

## Délai SSH et transport AUX

Pour 2.1.1.1.4, le benchmark présente 60 secondes dans une commande de remédiation et indique que la valeur ne peut dépasser 120 secondes. Sa procédure demande de vérifier une valeur appropriée sans définir de seuil d'acceptation universel entre ces deux valeurs. Le moteur conserve PASS pour une valeur explicite de 1 à 60 secondes et NEEDS_REVIEW pour 0, 61 à 120, une valeur absente ou une commande non résolue. Une valeur hors du domaine de la commande n'est pas traitée comme une configuration effective. [Benchmark CIS IOS 15 v4.1.1, pages 96–97](https://itsecure.hu/wp-content/uploads/2025/05/CIS_Cisco_IOS_15_Benchmark_v4.1.1_ARCHIVE.pdf).

Le contexte est transmis à 1.2.11. Un transport AUX explicitement vide satisfait le prédicat et un transport explicitement actif l'enfreint. Un retrait, une réinitialisation ou une absence reste en revue lorsque l'état effectif n'est pas qualifié. La documentation Cisco indique une évolution des valeurs par défaut selon la version IOS. Une famille IOS ou IOS-XE et une configuration déclarée complète ne suffisent pas à établir la version exacte et l'état après mise à niveau. [Cisco, commande transport input](https://www.cisco.com/c/en/us/td/docs/ios/termserv/command/reference/tsv_book/tsv_s1.html).

## Couverture et valeurs par défaut

La couverture effective est calculée dans l'ordre des commandes. Pour les propriétés globales contrôlées, une dernière réécriture non résolue rend le verdict indéterminé. Une commande reconnue et entièrement appliquée ensuite rétablit la preuve. Pour l'authentification, le transport et le timeout des lignes, cette qualification est suivie pour chaque segment effectif. Un témoin négatif sur un autre segment reste exploitable. Le document normalisé importé ne fournit pas, à lui seul, la preuve scellée de couverture nécessaire pour déduire une absence ou un défaut de routage. Un contrôle de routage universel reste en revue lorsque l'inventaire des cibles est partiel ou non qualifié, y compris si les cibles observées satisfont le prédicat.

Les valeurs Syslog documentées pour IOS 15M&T exigent une famille IOS, une version déclarée avec train M ou T, une entrée complète et une couverture qualifiée. Une version abrégée telle que `15.4` ne démontre pas ce train. Les commandes explicites restent évaluables sans déduire de valeur par défaut. La qualification demeure limitée aux références et plateformes représentées dans le moteur. [Cisco IOS 15M&T, journalisation](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/bsm/configuration/15-mt/bsm-15-mt-book/bsm-troubleshooting.html).
