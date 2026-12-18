# Audit local IOS XE 17 — running-config all

Le HEAD initial correspondait au commit du package, `9b6be0a820f6847fa78cb1343b198467e4e66247`. Le package local était le seul élément non suivi. Il a été inspecté puis laissé en place. Les modifications ont été intégrées dans le dépôt principal après revue du plan.

## 1. Source et normalisation

- Le parcours Web XE 17 choisit automatiquement `show running-config all`, le profil cumulatif et le mode configuration seule. La même qualification s’applique à l’entrée Python avec le référentiel XE. L’enveloppe CLI, les en-têtes reconnus et le prompt final sont remplacés par des lignes vides pour conserver les numéros. Les bannières et certificats restent opaques dans le contrôle de capture.
- Un écho filtré, une commande incorrecte, la pagination, une erreur CLI ou une concaténation font rejeter la capture. Une fin `end` absente donne une entrée partielle. Une capture sans écho reste d’origine déclarée et sa complétude ne peut dépasser « inconnue ». Un écho non filtré et une fin valide permettent de conserver l’hypothèse de complétude fournie. L’écho et la structure ne prouvent ni l’identité du routeur ni l’exhaustivité. JSON et HTML indiquent cette qualification. Une valeur imprimée peut être une valeur par défaut.
- Les quatre formes documentées d’autorisation HTTP AAA ajoutent les liaisons EXEC et par niveau de commande, ainsi que leurs suppressions. Elles disposent d’une couverture séparée du sélecteur de connexion et conservent la provenance. Une autorisation AAA ne neutralise pas une infraction de connexion déjà démontrée. Les champs du contrat sont facultatifs et le schéma JSON a été régénéré. [Cisco, show running-config all](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/fundamentals/command/xe3se/3850/fundamentals-xe-3se-3850-cr-book/show-commands-xe-3se.html) · [Cisco, authentification et autorisation HTTP](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/https/command/nm-https-cr-book/nm-https-cr-cl-sh.html)
- Fichiers concernés. `parser/run_all_source.py`, `parser/xe17_rules.py`, `templates/cisco_ios/services/xe17.ttp`, `templates/rule_metadata.json`, `normalizer/domains/xe17.py`, `normalizer/common/coverage.py`, `schemas/router_contract_v1.py`, son schéma JSON, `cis_operation.py`, `web_analysis.py`, `webapp.py` et `web/index.html`.

## 2. Périmètre CIS local

- La matrice est alignée sur les 84 contrôles du PDF local v2.2.2 et le catalogue chargé. Les 51 Automated, les 33 Manual, les niveaux et les raccordements sont conservés. Les types de pages et les champs absents importés du CSV ont été harmonisés avec le catalogue.
- Les trois contrôles topologiques 3.1.4, 3.2.1 et 3.2.2 restent en revue. Pour les 17 contrôles où la matrice identifie un contexte métier nécessaire, un écart pouvant relever d’un usage légitime reste en revue avec sa preuve et sa justification initiales. Les autres violations techniques démontrées conservent leur verdict. La matrice recense 56 procédures d’audit `running-config`, 4 `running-config all` et 24 commandes spécialisées.
- Fichiers concernés. `audit/local_scope.py`, `audit/catalog/xe17_local_scope.json` et `audit/cis_xe17.py`.

## 3. Réutilisation des parseurs show

- Le registre local XE réutilise les 12 adaptateurs historiques pour version, TTY, SSH, RSA, SNMP, Syslog et CDP. Les limites de capture, le préfiltrage et le scellement continuent à s’appliquer. Le producteur autorise le registre XE seulement avec la requête locale typée et une preuve issue d’une opération XE. Les résolveurs IOS 15 et leur registre historique conservent leurs gardes.
- Fichiers concernés. `show_parsers/registry.py`, `show_parsers/preflight.py`, `show_parsers/transaction.py` et `show_parsers/xe17_inputs.py`.

## 4. Nouveaux parseurs show

Les sept commandes sont disponibles via le registre Python local. Les sorties inconnues restent sans inventaire qualifié.

| Commandes | Projection et limites |
| --- | --- |
| `show ip http server status`, `show ip http server secure status` | États HTTP/HTTPS, méthode d’authentification et compteurs ou délais ciblés dans la sortie générale. L’état HTTPS n’est retenu que si sa ligne est reconnue. [Cisco, commande HTTP et HTTPS](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/https/command/nm-https-cr-book/nm-https-cr-cl-sh.html) |
| `show ntp associations` | Adresses IP, strates, portée octale et marqueurs de sélection/configuration du tableau reconnu. Les noms, `detail` et la validation des clés restent hors de cette projection. [Cisco, tableau des associations NTP](https://www.cisco.com/c/en/us/support/docs/technical-details/220303-verify-ntp-status-with-the-show-ntp-asso.html) |
| `show ip interface brief`, `show ip interface INTERFACE` | Résumé IPv4 et détail d’une interface ciblée, avec Proxy ARP, mode uRPF et associations ACL reconnues. La sortie détaillée globale multi-interface, les variantes VRF et les suffixes uRPF non reconnus restent non qualifiés. [Cisco, commandes d’interface](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9600/software/release/17-9/command_reference/b_179_9600_cr/interface_and_hardware_commands.html) · [Cisco, sortie uRPF](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/interface/command/ir-cr-book/ir-s5.pdf#page=15) |
| `show ip access-lists [ACL]` | Aperçu IPv4 des actions et séquences. Les opérandes des ACE restent hors de la projection et la politique de filtrage doit être examinée séparément. [Cisco, ACL nommées](https://www.cisco.com/c/en/us/td/docs/routers/ios-xe/security-vpn/security-vpn/m_sec-acl-named.html) |
| `show ip admission status banners` | Type et présence d’un contenu dans les blocs de parameter-map reconnus. Le texte, la référence de fichier et le rôle effectif du parameter-map restent hors du résultat. Les variantes classiques ou multilignes non reconnues restent à examiner. [Cisco, sortie WebAuth](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/security/s1/sec-s1-cr-book/sec-cr-s4.html) |

Fichiers concernés. `show_parsers/xe17_local.py`, `schemas/xe17_show_rows.py` et `schemas/operational_evidence_v1.py`.

## 5. Rapprochement facultatif

- `xe17_local_operation.analyze_run_all` utilise le parcours configuration seule. `inspect_with_optional_show` construit ses propres preuves scellées à partir des captures brutes et restitue séparément le rapport configuré et le rapport de comparaison. La comparaison exige un hostname et une version XE couverts, un `show version` concordant et des captures sans rejet, sans complétude partielle et sans contradiction temporelle démontrée.
- Les contradictions qualifiées SSH, HTTP/HTTPS, CDP et Syslog ramènent les contrôles dépendants à `NEEDS_REVIEW`, avec les références aux captures. Les autres observations qualifiées peuvent être jointes à la revue manuelle. Le rapprochement ne rend aucun nouveau PASS ou FAIL. L’identité et la simultanéité restent à confirmer sur l’équipement.
- Fichiers concernés. `audit/resolvers/xe17_local.py` et `xe17_local_operation.py`. Le flux principal Web reste fondé exclusivement sur la configuration.

## Vérifications et reprise

- Compilation de 19 modules Python sous `.venv`, imports, chargement des quatre règles TTP, signatures des registres (12 adaptateurs historiques, 19 XE), modèles Pydantic et égalité entre schéma RouterContractV1 publié et généré. Syntaxe JavaScript et `git diff --check` réussis.
- Les 84 correspondances catalogue/matrice ont été comparées. Les titres, identifiants, niveaux et classifications du PDF local correspondent. Les champs scalaires du CSV et du JSON concordent après normalisation de leurs types.
- Démarrage réel de `webapp.py`. HTTP 200 pour l’interface, la santé, les deux catalogues et les deux manifestes. L’API expose les périmètres IOS 15 de 88/90 et XE de 84 (51/33), avec égalité des identifiants par référentiel. Le choix de source et les modes ont été vérifiés par inspection.
- Aucune configuration ni capture show n’a été analysée pour cette mission. Le traitement sur les images réelles, les verdicts, la vue détaillée et les téléchargements restent à valider par l’équipe.

Depuis la racine, lancer `.\.venv\Scripts\python.exe webapp.py`, puis ouvrir `http://127.0.0.1:8000`. Sélectionner IOS XE 17 et importer la sortie texte intégrale de `show running-config all`, avec l’écho et la fin lorsque le terminal les fournit. Les catégories de données masquées et les commandes supplémentaires non reconnues restent soumises aux limites de couverture du normaliseur.
