# Inspection C0 du moteur Cisco

L’inspection porte sur la révision `59f9e733a9dd7a2095632806a38daab9b920503a`. Le point de reprise Cisco est `routeur/docs/DEVELOPMENT_STATE.md`. Les deux artefacts Huawei du lot du 15 décembre étaient déjà présents comme fichiers non suivis.

## Chaîne active

| Étape | Composants vérifiés | Conséquence pour le contexte |
| --- | --- | --- |
| Acquisition et identité | `parser/run_all_source.py:prepare`, `cli.py:normalize_with_provenance`, `cis_operation.py:analyze_transaction` | Le parcours XE exige une source `running_config_all`. Chaque normalisation produit les faits utilisés par sa propre transaction. |
| Qualification | `audit/configuration_facts.py:ConfigurationEvidence`, `audit/resolvers/effective_configuration.py:EffectiveConfiguration`, `audit/rules/xe17.py:Facts` | Le scellement privé vérifie document et identité d’opération. Il expire et ne survit pas à la seule sérialisation JSON. `observed` exige des familles reconnues, tandis que `no_gap` et `qualifies` ne prouvent pas à eux seuls qu’une famille absente a été inspectée. |
| IOS 15 | `audit/cis.py:audit_cis_normalized`, `audit/rules/cis_scope.py`, `audit/catalog/execution_scope.py` | Le mode configuration seule couvre 88 recommandations avec les exclusions `1.5.1` et `2.1.1.1.3`. Le chemin enrichi réintègre ces deux contrôles et construit `OperationalTransaction`. |
| IOS XE 17 | `audit/cis_xe17.py`, `audit/local_scope.py`, `xe17_local_operation.py`, `audit/resolvers/xe17_local.py` | Le moteur évalue la configuration puis résout les observations. Le scope local impose `NEEDS_REVIEW` pour `3.1.4`, `3.2.1` et `3.2.2`. `Finding.technical_result` est disponible pour les constats manuels. |
| Besoins et captures | `show_parsers/registry.py`, `inputs.py`, `xe17_inputs.py`, `transaction.py`, `needs.py` et `xe17_needs.py` | IOS a 12 adaptateurs et deux commandes reconnues sans adaptateur (`show ip interface`, `show ip access-lists`). XE a 19 adaptateurs. Le parseur XE des ACL apporte notamment ordre et actions observés. Il ne restitue pas l’ensemble des opérandes nécessaires au filtrage effectif. |
| API et restitution | `web_analysis.py`, `web_analysis_limits.py`, `webapp.py`, `audit_cli.py`, `web/index.html` | L’API valide la requête puis les rapports et transitions. Le dashboard conserve les captures pour le réaudit en mémoire et construit les téléchargements. Le ZIP du CLI est produit par `audit_cli.py:_write_archive`. |

## Catalogue et candidats

Les loaders et fichiers de scope actifs confirment 90 recommandations IOS 15 (`87 Automated`, `3 Manual`) et 84 XE 17 (`51 Automated`, `33 Manual`). Le registre XE déclare 42 évaluateurs partagés, 9 natifs et 33 manuels. Le manifeste IOS inventorie 90 entrées et son bridge contient 744 dépendances historiques. Les chemins candidats de ce bridge exigent une vérification contre les lecteurs d’exécution.

`strict_urpf` cible le sur-ensemble des interfaces non Loopback avec adresse IPv4, affectation dynamique ou `ip unnumbered`. Une configuration `rx` sur tout ce sur-ensemble peut donner `PASS` lorsque la couverture est qualifiée. Un écart dans le sur-ensemble reste à examiner en l’absence de cibles externes ou à risque établies. Le rôle NAT outside sert d’indice. Les contrôles manuels de bordure ont besoin d’une résolution des cibles, des associations et de la politique effective.

Le `SecurityContext` historique accepte les listes `external_interfaces` et `high_risk_interfaces` en IOS enrichi. Elles circulent dans `OperationalTransaction`, mais `strict_urpf` ne les consomme pas. Le besoin `3.1.4` est actuellement créé si `high_risk_interfaces` est inconnu. La branche IOS configuration seule rejette le contexte historique. La requête XE exige `security_context=None`. Le frontend construit actuellement des déclarations SNMP seulement pour IOS enrichi.

Les contrôles VTY et SNMP réutilisent `audit/rules/cis_relations.py`, `audit/rules/snmp.py`, `audit/resolvers/snmp.py` et `audit/rules/xe17_configured.py`. Les relations existantes vérifient notamment les références et les attachements, ainsi que les qualifications opérationnelles lorsqu’elles existent. La présence d’un objet ou d’une règle restrictive ne démontre pas l’effet de la première correspondance. Les contrôles de routage `audit/rules/cis_routing.py` évaluent les paramètres locaux et leurs relations, dont les clés et leur association aux processus ou interfaces.

Pour XE, `web_analysis.py:_validate_xe17_response` impose des preuves configurées identiques entre les deux rapports. Une transition entre rapports exige des observations qualifiées, dont une capture de version corrélée et une autre source recevable. Un verdict déjà déterminé peut être conservé ou rétrogradé vers `NEEDS_REVIEW`. La classification manuelle et le verdict officiel associé restent contrôlés indépendamment du `TechnicalResult`.

## Production des faits topologiques

- `templates/cisco_ios/interfaces.ttp` reconnaît VRF, IPv4 statique et secondaire, DHCP, `ip unnumbered`, formes uRPF et ACL par direction. `normalizer/domains/interfaces.py` projette les faits et leurs sources. Lors d’un changement de VRF, les adresses précédentes sont retirées.
- `schemas/router_contract_v1.py:Interface` expose nom natif, VRF, IPv4, uRPF et associations. `ACLAttachment` conserve interface et direction. Les champs de l’interface et les associations sont disponibles pour le futur formulaire sans saisie supplémentaire.
- `templates/cisco_ios/acl_extended.ttp`, `acl_standard.ttp` et `normalizer/domains/acl.py` alimentent les entrées structurées. `ACLEntry` représente notamment les séquences, les groupes d’objets et les clauses non analysées. Le moteur contextuel devra distinguer les opérandes résolus des clauses susceptibles d’affecter le résultat.
- `normalizer/common/coverage.py` qualifie notamment `interface_urpf` et `acl_definitions`. La présence d’une configuration dite complète ne suffit pas pour qualifier chaque commande, ni pour conclure sur une famille absente des preuves.

## Limites ouvertes

Cette inspection identifie les chemins et prédicats déterminants pour les décisions topologiques. La matrice par contrôle devra préciser les branches et dépendances des autres évaluateurs. L’aptitude du parseur à démontrer les absences par interface, notamment une association ACL entrante ou un paramètre uRPF, reste à vérifier sur des témoins positifs, négatifs et non interprétés.
