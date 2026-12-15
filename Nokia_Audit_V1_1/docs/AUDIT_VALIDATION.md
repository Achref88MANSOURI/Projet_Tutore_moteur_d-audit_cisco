# Validation V1.1

42 prédicats : 21 management, 15 control, 6 data. 132 exigences originales incluses, 90 sans prédicat. 48 tests unittest réussis (39 historiques et 9 audit), dont 42 sous-cas de mutation. La fixture synthétique donne 42 PASS. Les mutations testent également des données invalides ou manquantes : elles ne démontrent pas toutes un FAIL sur une configuration valide.

Aucune validation sur routeur réel. Les prédicats portent sur des sous-critères observés, pas sur la conformité STIG intégrale. Les groupes non résolus bloquent les verdicts; les défauts absents ne sont pas injectés. Les seuils, l'applicabilité, la complétude et les états opérationnels ne sont pas systématiquement établis. Huit candidats du catalogue cible de 50 restent non intégrés. Le rapport CSV distingue les 42 prédicats et les 90 exigences non implémentées.
