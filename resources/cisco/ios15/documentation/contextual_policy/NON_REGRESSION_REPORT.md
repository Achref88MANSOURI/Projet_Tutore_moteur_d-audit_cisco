# Non-régression mesurée

Le même environnement a exécuté tous les fichiers de test, répartis en quatre lots disjoints. Les lots finaux sont équilibrés en fonction des durées du premier passage. Comparaison par nom complet de test. Aucun état modifié sur 1601 tests existants. Les 23 nouveaux tests sont réussis. Les fichiers suite*.xml, suite.csv et junit.json permettent la vérification individuelle.

|Population|Avant|Après|
|---|---|---|
|Suite générale|1592 réussites, 4 échecs, 5 ignorés|1615 réussites, 4 échecs, 5 ignorés|
|Juniper|403 réussites|403 réussites|
|Huawei|553 réussites|553 réussites|
|Nokia|163 réussites|163 réussites|
|IOS XE 17|15 réussites|15 réussites|
|IOS 15, fichiers nommés ios15|19 réussites|42 réussites|
|Opérationnel|169 réussites, 2 échecs, 1 ignoré|169 réussites, 2 échecs, 1 ignoré|

Ces sous-ensembles par nom ne s'additionnent pas. Les trois versions XE 17.6, 17.9 et 17.12 dans les deux modes conservent chacune 84 résultats et les six empreintes de référence. Les quatre autres profils ont été protégés par le rejet des requêtes de politique hors profil. Les problèmes multiconstructeurs du diagnostic antérieur restent en dehors de cette réception.

Les deux campagnes historiques ont réussi 45 et 224 assertions. Le drapeau T08 sur l'absence de cibles IPv4 reste une revue prudente. Les 528 couples des LAB A–F sont identiques. La comparaison fixe porte sur 43 requêtes PRO, 26 requêtes P2 et 11 requêtes P1. Les 7200 couples verdict et applicabilité, ainsi que les documents normalisés, concordent avec la référence. Ce nombre est un ensemble de couples, sans double comptage des deux exécutions. Les 43 requêtes PRO conservent également la totalité du rapport et les besoins (pro-parity.csv). Les 47 revues automatisées restent structurées. Les oracles PRO retrouvent 121 statuts, 118 applicabilités et 15 comparaisons dans les deux campagnes. La propriété functional_passed vaut vrai. Le script PRO utilise le commit 6e8b2dc746be5739b59086d41a8d7a819df59318 comme référence d'identité, différent du HEAD actuel. Ses indicateurs accepted_reference et accepted restent faux dans les deux exécutions. Aucune modification des références.

## Quatre échecs présents avant et après

* tests.test_aaa_ntp_lab_reliability · test_group_source_overrides_global_and_missing_interface_fails[iosxe]
* tests.test_cis_targeted_reliability · test_ios_specific_syslog_default_requires_a_qualified_release_and_inventory
* tests.test_operational_ios_services · test_trap_reset_guards_and_conflicting_severity
* tests.test_operational_ios_services · test_unqualified_defaults_and_partial_negative_witness

Le cas AAA sur IOS XE retourne PASS au lieu de la revue attendue. Les trois cas de journalisation et de services IOS lèvent BenchmarkMismatch avec l'exigence de version XE 17. Les symptômes sont inchangés. Les tests et contrôles concernés n'ont pas été modifiés.

## Cinq ignorés présents avant et après

* tests.test_aaa_ntp_lab_reliability · test_lab_a_reproduction_if_available
* tests.test_routing_semantic_coverage · test_supplied_lab_c_reproduction_when_available
* tests.test_snmp_ipsec_lab_reliability · test_lab_f_if_available
* tests.test_bgp_ospf_audit_resolution · test_lab_e_expected_routing_results_if_available
* tests.test_operational_rsa_ssh · test_supplied_zip_examples_are_data_not_independent_oracles

Ces tests recherchent des fixtures facultatives spécifiques. Le comparateur LAB A–F dispose de sa propre recherche des fichiers. Son succès ne transforme aucun test ignoré en réussite.
