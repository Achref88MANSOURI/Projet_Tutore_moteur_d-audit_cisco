# Reproduction IOS classique et qualification CIS

Le brut public contient 2 023 lignes. Les trois exports initiaux ont été identifiés par leur structure. Les 88 cellules de verdict HTML concordent avec le JSON. La reproduction initiale en IOS classique retrouve les mêmes totaux et 14 interfaces. Le sélecteur web et l’API transmettent `os_family` à `analyze_request`. Le filtre `unsupported_platform` rejette certaines familles incompatibles. Il ne choisit pas entre IOS et IOS-XE. L’export conserve la valeur déclarée et ne permet pas de départager une sélection interactive d’un appel API.

| Configuration | PASS avant → après | FAIL | NEEDS_REVIEW | NOT_APPLICABLE |
|---|---:|---:|---:|---:|
| Cisco1921, entrée complète | 21 → 21 | 29 → 32 | 16 → 13 | 22 → 22 |
| Exemple indépendant, AAA activé et VTY SSH | 12 → 12 | 25 → 27 | 28 → 26 | 23 → 23 |
| Exemple indépendant, AAA enable et destination Syslog explicites | 11 → 11 | 24 → 23 | 30 → 31 | 23 → 23 |

### Causes et corrections

| Écart | Point de correction | Effet vérifié |
|---|---|---|
| Ligne absolue et compte sans mot de passe | `line_intervals.identity`, templates AAA, `rule_metadata.json`, `aaa_administration.user` | La partition rejetait les identités numériques. Le modèle générique de compte acceptait « privilege » comme type de secret. La ligne absolue conserve 600 s et le shell désactivé. Le compte conserve le privilège 15 et l’absence explicite de credential. |
| NAT, tunnels et crypto | `domains.handler_for`, `nat.handle`, `vpn.handle`, `vpn.crypto`, templates interfaces et services | Le NAT statique était la seule projection NAT. Seules les extrémités du tunnel étaient envoyées au domaine VPN. Le mode à deux mots échappait au template. Les deux rôles, la règle PAT, les deux tunnels et les références interface → profil → transform-set sont maintenant présents. Les propositions IKEv2 et les transform-sets nommés `default` ont des espaces de noms distincts. |
| Flags et scalaires | Templates BGP/interfaces/services, `bgp.handle`, `interfaces.handle`, `services.handle`, `cisco_features._configured_feature` | Les variantes positives de BGP/redirects, la syntaxe de démarrage à deux opérandes et les négations Call Home manquaient. La liste de domaines n’avait pas de projection. Le MTU du lien provient uniquement de `mtu`. |
| BGP 3.3.4.1 | `routing_coverage.issues`, `routing_common.relevant_gap`, `resolve_routing`, `bgp.resolve`, `cis_routing.evaluate` | Trois gardes utilisaient le domaine entier comme dépendance. Les deux voisins IPv4 activés ont un AS distant et aucun mot de passe local ou hérité dans le périmètre qualifié. Verdict FAIL. Il reste 653 diagnostics, dont 23 commandes BGP non reconnues. Un héritage inconnu ou une plage de voisins dynamiques non résolue bloque la décision. Les anciens diagnostics sans qualification restent conservateurs. |
| AAA 1.1.3 et Syslog 2.2.4 | `coverage.summary`, `authentication_lists`, `_eval_2_2_4`, `logging_commands.target` | L’évaluateur AAA ne recevait pas le contexte. Syslog ne qualifiait pas l’inventaire des destinations. Les deux absences valent FAIL sur la capture complète. Les exemples partiels, les syntaxes pertinentes inconnues et l’import d’un JSON seul restent indéterminés. |
| ACL 1.2.4 et association 1.2.5 | `coverage.summary`, `cis_relations.line_acls` | La seule ACL peuplée de la capture est référencée par le PAT, sans référence VTY. Le contrôle de création passe à FAIL. Une ACL détachée dont la finalité est indéterminée reste en revue. Une définition appropriée identifiée sur une partie des VTY peut satisfaire 1.2.4 alors que 1.2.5 échoue sur les autres lignes. |
| SNMP et contrôles manuels | `cis_scope.applicability`, `cis_relations.traps`, `audit_cis_normalized`, `strict_urpf` | Les trois interdictions de communauté 1.5.2–1.5.4 restent applicables et satisfaites sur inventaire vide qualifié. Pour 1.5.8, l’usage SNMP indéterminé donne NEEDS_REVIEW. Les six flags Proxy ARP et le rôle NAT outside disposent de pointeurs de preuve. La politique de frontière et l’état opérationnel restent à vérifier. |

La formule du tableau de bord reste PASS / (PASS + FAIL), soit 21/50 avant et 21/53 après. Le catalogue conserve 85 contrôles exécutés et trois manuels. Les exclusions 1.5.1 et 2.1.1.1.3 sont maintenues. L’UI faisait auparavant passer toute entrée pour complète. Elle permet maintenant de déclarer la complétude et démarre sur « inconnue ».

### Vérification et limites

La suite `python -m pytest -q` a réussi ses 51 tests, dont 25 nouveaux cas. Elle couvre les deux plateformes, les formes standard et enrichies d’un même exemple synthétique, les inventaires partiels, les suppressions, les héritages et les diagnostics pertinents. La capture complète a aussi traversé le worker public avec les templates officiels et la validation de provenance. Après régénération, les 88 couples verdict/applicabilité de l’export HTML concordent avec le JSON. Le tableau de bord et l’export HTML affichent tous deux 40 % (21/53).

V1 ne modélise pas le MTU IPv4 séparément. Le parseur reconnaît `ip mtu` et conserve le diagnostic sans lui attribuer le champ MTU du lien. Les politiques IKEv1, les keyrings et les associations de sécurité négociées restent hors de la projection crypto. Le nom `default` identifie l’objet affiché sans certifier son origine ou son utilisation. L’inventaire matériel TTY, les utilisateurs persistants SNMPv3 et la topologie externe exigent d’autres preuves. Les exemples standard/enrichi sont synthétiques. La capture réelle disponible est un seul export enrichi.

Les fichiers de preuve restent dans le dossier local `test` exclu de Git. [Capture publique d’origine](https://github.com/network-automation/an-demos/blob/master/net/backups/rtr1.dc1.cfg). [CIS Cisco IOS 15 Benchmark v4.1.1, notamment pp. 16, 40, 83, 122 et 195–196](https://itsecure.hu/wp-content/uploads/2025/05/CIS_Cisco_IOS_15_Benchmark_v4.1.1_ARCHIVE.pdf).
