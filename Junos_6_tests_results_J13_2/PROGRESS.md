# J13.2 — progression

Mission active : corrections A–E, campagne et non-régression F. Référence propre :
`main`, `1712ffc7aeaf8ddc98de827650a086b76a7dce62` (10 décembre 2026).

- Référence figée par QA dans `tmp/j132-baseline/source`; originaux J13.1 conservés.
- Reproduction avant correction : 74/85, 0 faux PASS, 1 faux FAIL, 10 revues
  inattendues; transaction LAB-06 : 21 occurrences du secret synthétique.
- Suite initiale achevée : 701 passed, 10 failed préexistants, 5 skipped (716 cas).
- A–E réalisés : confidentialité/HMAC, XML canonique et rejets sûrs, procédures
  statiques Telnet/FTP/Finger, Syslog, BGP mutualisé et mapping commun borné.
- Six LAB après correction : 85/85, zéro faux PASS/FAIL, deux revues légitimes;
  LAB-06 zéro occurrence dans le vrai DTO. Normalisation : 86/92 méthode initiale,
  92/92 avec paramètres BGP produits; parsing inchangé 81/92.
- 528 couples Cisco, normalisations et diagnostics identiques. Sept transactions
  Juniper historiques comparées (1 246 couples); seuls changements normatifs admis.
- Sept mutants J13.2 et cinq historiques détectés; revue indépendante et dix
  adversaires QA terminés. 70 tests de consolidation passés sur le gel final.
- Suite complète finale achevée : **781 passed, 10 failed préexistants, 5 skipped**,
  796 cas en 662,48 s. Les **340 cas Juniper passent**. Zéro nouvel échec ou cas
  initial perdu après migration explicite de l'identité du test Telnet.
- Empreintes des 25 sources/testeurs gelés vérifiées; rapports et summary.json
  clôturés. Statut : **J13_2_CONSOLIDATION_COMPLETE**.
- Aucune nouvelle dépendance, aucun équipement/commit/push. 6.7.3 partiellement
  automatisé faute de preuve qualifiée au boot; les deux revues sont préservées.

Les 85 attentes portent sur 18 contrôles et ne valident pas les 148 automatiques.
