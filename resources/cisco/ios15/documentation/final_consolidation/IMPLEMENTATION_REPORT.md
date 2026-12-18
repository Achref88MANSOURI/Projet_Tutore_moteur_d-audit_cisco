# Modifications du candidat

Les chemins suivants sont relatifs à routeur. FILES.csv complète cet inventaire avec les empreintes de chaque source avant et après.

|Composants|Responsabilité|
|---|---|
|audit/rules/cis_level2_remaining.py|Écarter une conclusion AAA hors portée VRF dans le prédicat historique. Le chemin XE 17 dédié conserve sa qualification propre.|
|schemas/operational_evidence_v1.py, show_parsers/terminal.py, audit/resolvers/vty_binding.py|Empreinte facultative AccI et vérification de l'association ligne par ligne.|
|audit/resolvers/packet_space.py|Algèbre bornée, ordre des ACE, fragments et témoins sur en-têtes.|
|audit/resolvers/snmp_principals.py|Identité du moteur local, niveau de sécurité, utilisateur, groupe et restrictions.|
|audit/ios15_policy.py|Décisions supplémentaires, composition des problèmes et demandes de preuve.|
|parser/policy_coverage.py, audit/resolvers/policy_scope.py|Inventaire complémentaire des groupes plats, options d'hôtes et périmètre des références retenues.|
|schemas/ios15_policy.py|Validation 1.1, clés de destinations, règles historiques 1.0.|
|templates/cisco_ios/services/snmp.ttp, templates/rule_metadata.json, normalizer/domains/services.py|Six variantes de traps et informs v2c, conversion existante et liaison à la ligne source.|
|cli.py, normalizer/engine.py, normalizer/common/validation.py, normalizer/common/coverage.py|Publication partielle bornée, vérifications d'intégrité et distinction des lacunes ACL.|
|schemas/router_contract_v1.py et son schéma JSON|Marqueur supplémentaire facultatif Security.withheld_ingress_acls.|
|web/index.html|Activation explicite, validation du formulaire, guidage et séparation des libellés.|
|tests/original_fixtures.py et cinq tests d'origine|Découverte relative au dépôt, à CISCO_FIXTURES ou aux téléchargements et vérification SHA-256 des LAB.|
|tests/test_cis_targeted_reliability.py, tests/test_operational_ios_services.py|Tests séparés d'incompatibilité et de services, texte XE 17.9 synthétique.|
|tests/ios15_final_provenance.py|Identité, manifeste, intégrité et résultat fonctionnel séparés.|
|tests/ios15_final_cases.json, tests/test_ios15_final.py|Données synthétiques figées, tests de chaîne, partition, appareils étrangers et refus.|

Le chemin commun reste TTP, validation, normalisation, transaction avec preuves, résolveurs, règles, projection publique puis exports. Aucun nouveau parseur de commandes dans les règles. Aucune nouvelle dépendance. Aucune modification de proxy, des catalogues ou des implémentations Huawei, Nokia et Juniper. Les trois contrôles manuels restent manuels.
