# Phase 5 — CDP, Syslog, AUX et défauts IOS

La Phase 5 traite sept contrôles CIS Cisco IOS 15 v4.1.1. Le rejeu indépendant Phase 4B archivé dans `RESULTATS_PHASE4_GL_V2_20261129_200658_823453` a été consulté en lecture seule avant modification. Sa synthèse indique 73 scénarios réussis, 91 réponses HTTP 200 et 9 516 assertions satisfaites, sur `49ce71b` avec les corrections locales. Le périmètre Phase 5 reste à 88 contrôles en configuration seule (85 automatiques) et 90 en mode enrichi (87 automatiques), avec trois contrôles manuels dans chaque mode.

Le diagnostic indépendant et les corrections du seuil trap restauré et des contradictions AUX sont détaillés dans le [rapport Phase 5B](PHASE_5B_DIAGNOSTIC.md).

## Sources consultées

- CIS Cisco IOS 15 Benchmark v4.1.1 local, pages imprimées 54, 102, 104, 116, 120, 124 et 150. La page 116 associe l’activation Syslog à des indications divergentes dans l’audit, la remédiation et le défaut. Le moteur évalue l’état global démontré par `logging on`, sa forme négative ou `show logging`. La forme `logging enable` reste non qualifiée. La page 104 vérifie `no ip bootp server` et propose `ip dhcp bootp ignore` en remédiation. La page 124 mêle Syslog et SNMP dans son libellé d’audit. Le moteur évalue le seuil Syslog selon les niveaux 6 et 7 de sa politique existante.
- Cisco décrit l’état global, les annonces CDPv2 et l’exception de défaut des Cisco 10000 Series ESR. [Référence CDP](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/cdp/command/cdp-cr-book/cdp-cr-a1.html) · [Exemple du message négatif IOS](https://www.cisco.com/c/en/us/support/docs/network-management/discovery-protocol-cdp/43485-cdponios43485.html)
- Cisco documente les états et niveaux de `show logging`, les compteurs, le formatage XML et le filtrage ESM. La référence ESM décrit `no logging trap` comme une restauration du niveau par défaut et les envois comme dépendants des destinations. [Référence show logging](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/fundamentals/command/cf_command_ref/show_gsr_through_show_monitor_event_trace.html) · [Référence ESM](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/esm/command/esm-cr-book/esm-cr-a1.html) · [Guide IOS 15M&T](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/bsm/configuration/15-mt/bsm-15-mt-book/bsm-troubleshooting.html)
- Cisco distingue le type physique dans l’inventaire des lignes et la sélection de transports dans le détail. Les variantes `none`, `all` et les protocoles documentés par `transport input` sont reconnues. La documentation signale aussi un changement de défaut du transport selon la version. [Référence Terminal Services](https://www.cisco.com/c/en/us/td/docs/ios/termserv/command/reference/tsv_book/tsv_s1.html)
- Le serveur BOOTP est activé par défaut selon Cisco IOS. `ip dhcp bootp ignore` permet d’ignorer les requêtes reçues par le serveur DHCP tout en conservant ce service. `no service dhcp` désactive le serveur DHCP et le relais. L’activation des réglages n’établit pas l’écoute du port UDP 67. [Référence ip bootp server](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/fundamentals/command/Cisco_IOS_Configuration_Fundamentals_Command_Reference/F_through_K.html) · [Guide DHCP IOS 15M&T](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/ipaddr_dhcp/configuration/15-mt/dhcp-15-mt-book/config-dhcp-server.html) · [Référence ip dhcp bootp ignore](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/ipaddr/command/ipaddr-cr-book/ipaddr-i1.pdf)
- La référence IOS donne le traitement des options de routage source IPv4 comme activé par défaut et documente sa désactivation explicite. Le mot-clé `all` permet à `show running-config` d’inclure des valeurs par défaut prises en charge par la plateforme. Aucune demande automatique de cette capture n’est introduite. [Référence ip source-route](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/ipaddr/command/ipaddr-cr-book/ipaddr-i4.html) · [Référence show running-config](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/fundamentals/command/cf_command_ref.pdf)

## Observations et décisions

| Contrôle | Preuve | Décision |
| --- | --- | --- |
| 2.1.2 | État global `cdp_enabled` extrait de l’en-tête avec timer et holdtime, ou du message `% CDP is not enabled`. Un état cohérent explicitement configuré suffit aussi. | Désactivé → `PASS`, activé → `FAIL`. `CDPv2` désactivé avec CDP global actif → `FAIL`. Conflit ou réponse inexploitable sans autre preuve → `NEEDS_REVIEW`. |
| 2.2.1 | `logging_enabled` dans l’en-tête Syslog ou état global normalisé qualifié. | Activé → `PASS`, désactivé → `FAIL`, valeurs divergentes ou inconnues → `NEEDS_REVIEW`. |
| 2.2.3 | `console_enabled`, `console_severity` ou réglage console explicite. | Niveau 2 → `PASS`. Autres niveaux observés ou console explicitement désactivée → `FAIL`. Observation contraire à la configuration → `NEEDS_REVIEW`. Quand Syslog est globalement désactivé et que le seuil est masqué, un réglage console qualifié reste exploitable. |
| 2.2.5 | `trap_enabled`, `trap_severity`, seuil explicite ou restauration du défaut qualifiée. | 6 ou 7 → `PASS`, 0 à 5 → `FAIL`. Un seuil masqué par `Trap logging: disabled` reste inconnu sans preuve de configuration. `no logging trap` restaure le seuil 6 si la remise au défaut et IOS 15M&T sont qualifiés. La présence et la disponibilité d’une destination sont des propriétés distinctes. |
| 1.2.11 | `transport_input` avec modes `none`, `all`, `protocols`, `conflict`. `transport_output` est conservé séparément. Un réglage d’entrée explicite qualifié reste exploitable en l’absence de preuve contraire. | `none` → `PASS`. `all` ou au moins un protocole → `FAIL`. Type ou propriété indéterminés, contradictions de configuration, d’identité ou de capture → `NEEDS_REVIEW`. Absence physique démontrée par l’inventaire complet → `NOT_APPLICABLE`. |
| 2.1.3 | `bootp_server_enabled`, `dhcp_bootp_ignore` et `dhcp_service_enabled`, évalués séparément. | `no ip bootp server` qualifié → `PASS`. `ip dhcp bootp ignore` qualifié avec service DHCP activé et contexte IOS 15 établi → `PASS`, même si le réglage BOOTP est activé par défaut. Serveur activé explicitement ou par défaut, sans mécanisme qualifié d’ignorance → `FAIL`. État incompatible, couverture insuffisante ou effet de `no service dhcp` seul sur BOOTP indéterminé → `NEEDS_REVIEW`. |
| 3.1.1 | `source_routing` ou défaut qualifié IPv4. | Désactivé → `PASS`, activé explicitement ou par défaut → `FAIL`. Commande finale non résolue ou absence avec défaut non qualifié → `NEEDS_REVIEW`. |

Le défaut est dérivé uniquement avec une normalisation scellée, une configuration complète, une couverture pertinente et un contexte IOS 15 compatible. Une absence ou une remise au défaut qualifiée reste absente dans le document normalisé. Le défaut CDP exige en plus un `show version` compatible avec modèle reconnu. Le moteur applique l’exception aux identifiants de la série 10000 (10000, 10005, 10008), avec préfixes et variantes de châssis reconnus. Pour BOOTP, `no ip dhcp bootp ignore` retire l’ignorance des requêtes et `default ip bootp server` ou `default ip dhcp bootp ignore` permettent d’évaluer les défauts documentés quand les autres conditions sont remplies. `no service dhcp` seul ne démontre pas la conformité BOOTP.

Les observations AUX utilisent un inventaire qualifié. Une identité relative `AUX0` explicite ou une seule AUX d’identité relative non affichée dans un inventaire complet permet de relier le numéro absolu au détail. Les alias configurés sont comparés quand leur correspondance est établie. Un jeu de protocoles non vide observé peut représenter l’expansion d’un réglage `all`. Un détail sans timeout peut fournir le transport et un détail sans transport peut conserver le timeout EXEC.

Les adaptateurs Syslog et CDP ciblent les affichages classiques étudiés. Le préfiltrage conserve les contrôles d’équipement, de commande, de pagination et de troncature. Seules les propriétés structurées sont exportées. Les messages du buffer, leurs compteurs et les destinations ne sont pas projetés. Une réponse Syslog partielle peut prouver un champ explicite de l’en-tête. Un fragment sans en-tête, une propriété inconnue et des champs ambigus restent à examiner. Les défauts étudiés sont réservés à IOS 15 classique.

## Intégration

| Fichiers | Changements |
| --- | --- |
| `schemas/operational_evidence_v1.py`, `show_parsers/{registry,preflight,cdp,logging,terminal}.py` | Types stricts, adaptateurs, séparation du buffer et transports par direction. |
| `normalizer/common/coverage.py`, `normalizer/domains/{global_scalars,services}.py` | Couverture de la dernière commande et consommation des remises au défaut sans valeur configurée artificielle. |
| `audit/resolvers/{ios_services,effective_configuration}.py`, `audit/rules/ios_services.py`, `audit/cis.py` | Résolution, verdicts, sources et besoins dans la transaction existante. |
| `show_parsers/needs.py`, `web/index.html` | Demandes par commande, fusion des besoins, détails AUX ciblés et affichage des propriétés et des preuves liées. |
| `tests/test_operational_ios_services.py`, `docs/DEVELOPMENT_STATE.md`, `MISSION_CODEX_AUDIT_SHOW.md` | Matrices ciblées, suivi et actualisation du périmètre. |

Les besoins `CAPTURE_REQUIRED` fusionnent les champs et contrôles pour une même commande. Un conflit qualifié affiche ses sources et ne déclenche pas de collecte identique automatique. Le plafond reste de 16 captures, 256 Kio par capture et 1 Mio cumulé. CDP, Syslog, l’inventaire des lignes et un détail AUX utilisent jusqu’à quatre places. Les autres preuves consomment les places restantes. Un inventaire incomplet ou des détails manquants restent à examiner. Les résultats de plusieurs transactions ne constituent pas une preuve globale.

## Vérifications et reprise

```powershell
.\.venv\Scripts\python.exe -m pytest -q --tb=short tests/test_operational_ios_services.py tests/test_operational_tty.py::test_timeout_witness_and_conflict tests/test_operational_tty.py::test_absence_partial_inventory_and_specific_requests tests/test_operational_snmp.py::test_communities_groups_acl_and_notifications tests/test_operational_rsa_ssh.py::test_rsa_missing_selected_key_checks_ssh_state tests/test_operational_rsa_ssh.py::test_conflicting_config_show_and_disabled_service
# 42 réussites en 65,94 s
.\.venv\Scripts\python.exe -m pytest -q --tb=short tests/test_operational_ios_services.py -k 'parser or conflicts or http'
# Dernier rejeu après ajustement Syslog, 11 réussites et 26 désélections en 23,44 s
git diff --check
```

La compilation des fichiers Python modifiés a réussi. Le test HTTP a traversé le serveur et le worker avec deux réponses 200, les exports à 88 et 90 contrôles, les références aux captures et la confidentialité du buffer. Un contrôle Node.js a vérifié la syntaxe de la page et le rendu des propriétés, du statut et d’une contradiction avec un DOM simulé. L’essai visuel et le sélecteur de fichiers dans un navigateur restent à vérifier lors de la reprise manuelle.

Comparer deux témoins en configuration seule contre les archives Phase 4B a donné les mêmes documents normalisés et les mêmes identifiants de contrôles. Seuls les couples suivants évoluent. L’applicabilité reste `APPLICABLE` dans les trois cas.

| Témoin | Contrôle | Avant | Après |
| --- | --- | --- | --- |
| LAB-G | 2.1.3 BOOTP | `NEEDS_REVIEW` | `FAIL` |
| LAB-H | 2.1.3 BOOTP | `NEEDS_REVIEW` | `FAIL` |
| LAB-H | 3.1.1 IP Source Routing | `NEEDS_REVIEW` | `FAIL` |

Pour la vérification manuelle, lancer `.\.venv\Scripts\python.exe webapp.py`, importer une configuration IOS 15 et ouvrir « Compléter l’audit ». Pour les besoins affichés, importer `show cdp`, `show logging` et `show line`. Déclarer la complétude de l’inventaire lorsque la collecte est exhaustive. Réanalyser, ajouter le détail `show line N` demandé, puis réanalyser et exporter. Dans les cas de comparaison, vérifier les références aux captures et les états en revue. Les variantes non reconnues, les plateformes non qualifiées et les seuils masqués peuvent nécessiter une revue. La campagne indépendante Phase 5 reste à réaliser par l’équipe avec les commandes et les plateformes cibles.
