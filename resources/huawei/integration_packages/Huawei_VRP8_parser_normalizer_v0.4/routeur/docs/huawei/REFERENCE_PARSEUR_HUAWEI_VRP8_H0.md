# Référence de conception — parseur Huawei VRP 8 (H0)

**Date :** 12 décembre 2026 — **Statut :** référence préparatoire partielle, non qualifiée pour production.

## 1. Objet et périmètre

Construire un adaptateur Huawei pour le moteur multi-constructeurs existant, sans modifier Cisco, Juniper ni RouterContractV1 par défaut. Cibles à qualifier séparément : NetEngine 8000 M14/M8/M4 V800R023C00SPC500 (A), NE40E V800R023C00SPC500 (B), NE40E V800R024C10SPC500 (C, comparaison uniquement). Ne pas assimiler X8, NE20E, CloudEngine, AR et VRP V600 aux cibles. La présence d'une syntaxe dans C ne prouve pas son support dans A ou B.

Ce document n'est pas un dictionnaire exhaustif VRP. Les packages Command Reference et l'export Commands Query complets n'ont pas été obtenus. Les entrées ci-dessous sont des formes documentées ou des tâches d'investigation explicitement marquées. Aucune campagne sur équipement ni aucun test de parseur n'a été exécuté. Ne pas inventer de variantes pour remplir les lacunes. La première mission de développement doit respecter les portes de validation de la section 10.

## 2. Registre des sources et état de consultation

| ID | Source | Portée | État |
|---|---|---|---|
| S1 | [Basic Configuration, issue 01, 2023-09-30](https://www.scribd.com/document/736040080/NetEngine-8000-M14-M8-and-M4-V800R023C00SPC500-Configuration-Guide-01-Basic-Configuration) | A ; copie du guide constructeur | Texte indexé, sections ciblées examinées (CLI, VTY, gestion de configuration) ; pas une lecture intégrale des 347 pages |
| S2 | [Commands Query M8](https://info.support.huawei.com/info-finder/search-center/en/enterprise/routers/-pid-250517142/commands) | M8 | Interface inspectée ; version affichée R025, export non obtenu |
| S3 | [Commands Query X8](https://info.support.huawei.com/info-finder/search-center/en/enterprise/Routers/CR8PBKP08DC0-pid-23827139/commands) | X8 | Interface inspectée ; tableau non peuplé lors de l'ouverture ; avertissement officiel : vérifier la documentation produit |
| S4 | [Catalogue NE40E](https://info.support.huawei.com/info-finder/vue/en/enterprise/openSearch?keyword=34060470) | B et autres releases | Package référencé, contenu complet non acquis |
| S5 | [Catalogue NetEngine 8000](https://info.support.huawei.com/info-finder/vue/en/enterprise/openSearch?keyword=CR8PM1DBASA0) | A et autres releases | Package référencé, contenu complet non acquis |
| S6 | [System Management NE40E R024C10](https://www.scribd.com/document/981423155/NE40E-V800R024C10SPC500-Configuration-Guide-System-Management) | C ; copie constructeur, 2025-03-30 | Extraits NTP, SNMP, logs examinés ; lecture non intégrale |
| S7 | [VPN NE40E R024C10](https://www.scribd.com/document/981419514/NE40E-V800R024C10SPC500-Configuration-Guide-VPN) | C | Extraits BGP/VPN examinés |
| S8 | [Dépannage Telnet Huawei](https://info.support.huawei.com/network/ptmngsys/Web/tsrev_ce/en/content/ce/03_edesk_dc_telnet_login_failure/edesk_dc_telnet_login_failure_edesk002.html) | CloudEngine / modèle exact non établi | Exemple de sortie filtrée ; pas de preuve A/B |
| S9 | [Dépannage VTY Huawei](https://info.support.huawei.com/network/ptmngsys/Web/tsrev_ce/en/content/ce/10_edesk_dc_ssh_login_failure/edesk_dc_ssh_login_failure_edesk002.html) | CloudEngine / modèle exact non établi | Exemple de sortie par domaine |
| S10 | [Huawei YANG](https://github.com/Huawei/yang/tree/master/network-router) | Modèles structurés | Répertoire consulté ; modules et releases non intégralement inspectés |
| S11 | [Interface and Data Link A](https://www.scribd.com/document/736277566/NetEngine-8000-M14-M8-and-M4-V800R023C00SPC500-Configuration-Guide-04-Interface-and-Data-Link) | A | Extraits indexés uniquement |
| S12 | [IP Services A](https://www.scribd.com/document/736277582/NetEngine-8000-M14-M8-and-M4-V800R023C00SPC500-Configuration-Guide-07-IP-Services) | A | Extraits indexés uniquement |
| S13 | [System Management A](https://www.scribd.com/document/941975095/NetEngine-8000M-R023-Guide-02-Management) | A | Métadonnées et extraits accessibles ; recherche dans le document en échec |
| S14 | [vrp-ir](https://github.com/zynovexllc/vrp-ir) | tiers | Statut archivé confirmé lors de la reprise ; implémentation non revue ici |
| S15 | [NAPALM Huawei VRP](https://github.com/napalm-automation-community/napalm-huawei-vrp) | tiers | Dépôt identifié ; implémentation non revue ici |
| S16 | [TTP templates](https://github.com/dmulyalin/ttp_templates) / [NTC templates](https://github.com/networktocode/ntc-templates) | tiers | Pistes, couverture non qualifiée |
| S17 | [CCN-STIC-1419](https://www.ccn-cert.cni.es/gl/pdf/guias/series-ccn-stic/1000-procedimientos-de-empleo-seguro/6212-ccn-stic-1419-procedimiento-de-empleo-seguro-routers-huawei-ne40e-series/file.html) | NE40E | Extrait indexé de durcissement ; version cible et document complet non qualifiés ; ne pas utiliser comme oracle normatif pour A/B |

**Priorité d'autorité :** Command Reference exacte + restrictions matérielles > guide exact > capture authentifiée > guide d'une autre release > outil tiers. Une capture prouve la forme observée, pas l'universalité de la syntaxe. Le catalogue ci-après synthétise des faits et signatures techniques ; il ne reproduit pas les manuels.

## 3. Types d'entrée et collecte

| Commande | Nature | Source / portée |
|---|---|---|
| `display current-configuration` | configuration effective exportée, sans expansion demandée des défauts | S1 A p.175 |
| `display current-configuration include-default` | export enrichi de valeurs par défaut | S1 A p.175 |
| `display this include-default` | export limité à la vue courante | S1 A p.176 |
| `display configuration candidate` | changements non validés | S1 A, CLI |
| `display configuration candidate merge` | fusion candidat et validé | S1 A, CLI |
| `display configuration candidate changes` | différences candidat/actif | S1 A, CLI |
| `display saved-configuration` | fichier sauvegardé ; variantes et sélection du fichier à confirmer dans la référence exacte | à qualifier A/B |
| `display startup` | métadonnées des fichiers de démarrage ; à qualifier A/B | collecte à vérifier |
| `display version` | identité logicielle et matérielle ; à capturer | collecte à vérifier |
| `system-view`, `quit`, `commit` | commandes de session et validation, pas des faits de configuration exportée | S1 A |

Ne jamais auditer un transcript interactif, un diff candidat ou une sortie filtrée comme une configuration active complète. Ne jamais exécuter `commit`, `save`, `undo` ou une autre commande de modification pour une collecte d'audit. Capturer la commande exacte, modèle, release complète, date UTC, identifiant pseudonymisé, privilèges, provenance, hash du fichier, pagination, caractère tronqué, présence des défauts, format et statut de complétude. Conserver les captures ordinary/defaults du même état ; ajouter startup/candidate comme sources séparées si nécessaires. Ne pas déduire la présence des valeurs par défaut d'un simple caractère `~`.

## 4. Spécification structurelle proposée (à valider sur captures)

- Préserver les lignes physiques, indentation, ordre, marqueurs, casse originale, octets ou encodage déclaré. Normaliser CRLF/LF sans perdre les numéros de lignes. Ne pas supprimer les espaces dans les valeurs textuelles.
- Reconnaître séparément en-têtes, prompts CLI, séparateurs `#` isolés, fin `return` isolée et messages de pagination/erreur. Un `#` au sein d'une valeur n'est pas un séparateur. Ne pas supposer que chaque `#` termine toute hiérarchie : tester les blocs imbriqués et séparateurs indentés. Un en-tête inconnu doit créer un contexte opaque plutôt que rattacher ses descendants au dernier bloc connu.
- Les exemples S8/S9 contiennent des préfixes `~` ; le document de passation mentionne aussi `*`. Dans S1, `[~nom]` et `[*nom]` sont des prompts associés à la validation des configurations. Ne pas confondre les marqueurs des prompts avec ceux des lignes exportées. La signification exhaustive des marqueurs de ligne, notamment `*`, n'est pas établie pour A/B. Les stocker comme métadonnées non interprétées tant que la référence exacte et les captures appariées ne les qualifient pas.
- `undo` est une directive contextuelle, pas un booléen universel. Elle peut désactiver, réactiver, retirer une référence ou restaurer un défaut. Exemple S8 : `undo telnet server disable` signifie que le serveur est activé sur la plateforme de cet exemple. Ne pas extrapoler à A/B.
- Séparer lexer structurel (toutes les lignes), reconnaissance de commandes (signatures complètes contextualisées), résolution sémantique (références, valeurs implicites), projection canonique et audit. Pas d'accès CLI brut dans les évaluateurs.
- Ne jamais `split()` aveuglément les descriptions, noms cités, valeurs cryptographiques, bannières, certificats ou blocs multilignes. Garder les lignes non reconnues opaques et localisées ; ne pas les considérer comme valides ni les exposer en clair.
- Une occurrence de commande doit conserver : source_id, lignes début/fin, chemin de contexte, identifiant de signature, arguments typés, marqueur brut, polarité syntaxique, statut de reconnaissance et diagnostics. Une valeur effective doit ajouter origine, applicabilité, dépendances et statut de résolution.
- Les modes candidat et actif ne doivent pas fusionner silencieusement. L'ordre dans un ACL ou une politique est potentiellement sémantique ; ne pas trier globalement ni dédupliquer aveuglément.

## 5. Inventaire initial des signatures attestées

Notation : `<x>` = argument ; les formes listées sont des familles ou signatures minimales attestées, **pas des regex exhaustives**. Les options non énumérées restent inconnues. Aucune forme C ou CE n'est autorisée pour produire un fait qualifié A/B sans vérification additionnelle. `D?` = défaut non établi. Les chemins de faits sont des propositions natives, pas des champs attestés de RouterContractV1. Les références de section doivent être affinées lors de l'ingestion complète des documents.

### 5.1 Identité, interfaces et routes (A, S1 p.7–8 et S11)

| Forme | Contexte | Extraction et traitement | Défaut |
|---|---|---|---|
| `sysname <name>` | global | identité ; préserver casse et valeur | HUAWEI selon S1 ; contexte d'usine à confirmer |
| `interface <type><number>` | global | ouverture d'objet ; identifier type et numéro sans perdre forme originale | D? |
| `interface vlanif <id>` | global | interface logique VLAN ; relation à VLAN | D? |
| `vlan <id>` | global | objet VLAN ; pas de preuve d'attachement | D? |
| `ip address <addr> <mask-or-length>` | interface | IPv4 et masque ; vérifier masque contigu et bornes ; ne pas confondre avec état opérationnel | D? |
| `ip route-static <prefix> <mask-or-length> <next-hop>` | global | route déclarée ; conserver multiplicité et contexte ; options avancées à qualifier | D? |
| `undo shutdown` | interface, attesté C S6 | activation administrative déclarée ; pas de preuve link-up | D? |

Ne pas faire de la présence d'une IP la preuve que l'interface est active. Gérer les variantes d'espacement et d'identifiants seulement après observation ; ne pas supposer que les formes courtes CLI figurent dans un export.

### 5.2 Accès administratif et ACL (A S1, notamment p.73–76 et p.161)

| Forme | Contexte | Extraction et dépendances |
|---|---|---|
| `aaa` | global | ouverture du bloc AAA ; ne prouve pas que toutes les lignes VTY utilisent AAA |
| `local-user <name> password` | AAA, forme interactive attestée | présence d'une opération mot de passe ; ne pas confondre avec forme sauvegardée ; valeur secrète non publiée |
| `local-user <name> service-type telnet` | AAA | service autorisé pour un utilisateur ; liste et autres valeurs à qualifier |
| `local-user <name> level <n>` | AAA | privilège déclaré ; niveaux admissibles à vérifier |
| `user-interface vty <first> <last>` | global | intervalle de lignes ; préserver bornes ; chevauchements à diagnostiquer |
| `authentication-mode aaa` | VTY | mode AAA ; résolution domaine/schéma requise |
| `authentication-mode password` | VTY | mode par mot de passe ; ne pas déduire conformité de la seule présence |
| `protocol inbound ssh` | VTY | ensemble autorisé SSH |
| `protocol inbound telnet` | VTY | ensemble autorisé Telnet |
| `protocol inbound all` | VTY | ensemble autorisé large ; services réellement actifs distincts |
| `acl <id> inbound` | VTY | référence ACL et direction |
| `acl <id>` | global | ouvre objet ACL ; qualifier formes nommées et types avant mapping |
| `rule permit source <ip> <wildcard>` | ACL basique | action, source et wildcard ; ne pas traiter wildcard comme masque de réseau |
| `rule <...>` | ACL basique | S1 p.161 décrit aussi identifiant, nom, action deny, source any, time-range, vpn-instance, logging et fragment ; grammaire exacte à importer avant acceptation |
| `tftp-server <...> acl <id>` | global | S1 p.161 mentionne option IPv6 ; attachement ACL, ne prouve pas activation du service |

**Défauts particuliers :** S1 indique une différence entre le fichier de configuration initial et une configuration ne contenant pas `protocol inbound` (SSH pour le fichier initial, ensemble large en l'absence de la directive selon la procédure). Ne pas réduire cette distinction à une valeur unique. Les règles ACL basiques sont absentes par défaut selon la procédure S1 p.161 ; absence de règles ≠ preuve d'un comportement de filtrage déterminé. Le guide indique également un changement de mot de passe au premier accès dans le contexte décrit p.8. Vérifier chaque condition dans le Command Reference exact.

### 5.3 Telnet et VTY : formes observées hors périmètre cible (S8/S9)

| Forme observée | Interprétation locale | Décision |
|---|---|---|
| `~undo telnet server disable` | serveur activé dans l'exemple S8 | ne pas généraliser |
| `~undo telnet ipv6 server disable` | forme IPv6 à qualifier | non qualifiée A/B |
| `~telnet server port 23` | port configuré dans l'exemple | ne pas injecter 23 comme défaut A/B |
| `telnet server acl 2000` | attachement ACL | conserver référence, vérifier release |
| `~undo stelnet server enable` | forme d'annulation observée | sémantique exacte à qualifier |
| `~user-interface maximum-vty 5` | limite VTY de l'exemple S9 | ne pas généraliser les bornes ni le défaut |
| `~undo user-interface vty security-policy disable` | directive de politique | sémantique à documenter |

### 5.4 NTP (C uniquement, S6 p.65–99)

| Famille attestée | Contexte | Faits et contrôles nécessaires |
|---|---|---|
| `ntp-service authentication enable` | global | activation de l'authentification |
| `ntp-service authentication-keyid <id> authentication-mode <algorithm> <secret-form>` | global | ID, algorithme, présence de secret ; ne jamais exporter le secret |
| `ntp-service reliable authentication-keyid <id>` | global | référence clé de confiance |
| `ntp-service unicast-server <address> authentication-keyid <id>` | global | serveur et clé référencée |
| `ntp-service refclock-master <stratum>` | global | source locale, pas un serveur distant |
| `ntp-service server source-interface <interface>` | global | référence d'interface source |
| `ntp-service broadcast-server <...>` | interface | rôle de diffusion ; options clé/version/port selon guide |
| `ntp-service broadcast-client` | interface | rôle client broadcast |
| `ntp-service max-dynamic-sessions <n>` | global | limite des sessions dynamiques |
| `ntp-service authentication-password complexity-check enable` | global | contrôle de complexité |

Algorithmes documentés dans les contextes consultés : MD5, HMAC-SHA256, AES-128-CMAC, AES-256-CMAC ; listes dépendantes du mode. Ne pas accepter toutes les combinaisons. Résoudre ID de clé, confiance, serveur, VRF, interface source, mode client/serveur. Une configuration ne prouve pas la synchronisation. Observations séparées : `display ntp-service sessions`, `display ntp-service status`, `display ntp-service trace` (C). Défauts : non établis ici.

### 5.5 SNMP et journalisation (C uniquement, S6 p.128–141, 264–276)

| Famille attestée | Contexte | Faits à retenir |
|---|---|---|
| `snmp-agent` | global | activation déclarée de l'agent |
| `snmp-agent acl <id-or-name>` | global | ACL globale référencée |
| `info-center enable` | global | activation de la gestion des informations |
| `info-center channel <number> name <name>` | global | alias de canal |
| `info-center source <module-or-default> channel <channel> <options>` | global | module, canal, état et sévérité par catégorie log/trap/debug ; options exactes à importer |
| `info-center logfile channel <channel>` | global | canal de journal local |
| `info-center loghost source <interface>` | global | interface source |
| `info-center loghost <address> facility <facility> transport tcp ssl-policy <policy>` | global | destination distante, transport, politique TLS référencée |
| `info-center snmp channel <channel>` | global | canal de notification SNMP |

Le nom de famille ne suffit pas : `info-center loghost source` doit être distingué de la déclaration d'un hôte. Ne pas produire PASS sur un simple nom de politique TLS ou une destination sans résolution. Les familles SNMP communauté, versions, groupes, utilisateurs USM, MIB-view, traps et target-host restent à documenter exhaustivement. Les commandes `display snmp-agent community`, `display snmp-agent sys-info version`, `display snmp-agent target-host` sont des observations distinctes (C). Aucun défaut global SNMP ou Syslog n'est établi pour A/B.

### 5.6 BGP et VPN (C uniquement, S7 p.249 et voisinage)

| Forme attestée | Contexte | Extraction |
|---|---|---|
| `bgp <asn>` | global | processus AS |
| `peer <ipv4> as-number <asn>` | BGP ou famille VPN IPv4 | voisin et AS distant, identité contextualisée |
| `peer <ipv4-or-group> ebgp-max-hop <optional-count>` | BGP | valeur ou paramètre omis ; ne pas substituer de défaut |
| `ipv4-family vpn-instance <name>` | BGP | ouvre famille d'adresse et référence VPN |
| `network <ipv4> <optional-mask-or-length>` | BGP | préfixe annoncé ; masque omis à résoudre par documentation |
| `import-route <protocol> <...>` | BGP ou famille | redistribution ; source et paramètres dépendants du protocole |
| `network <ipv4> <...> route-policy <name>` | famille VPN IPv4 | référence politique d'annonce |

Ne jamais fusionner les voisins par seule adresse : clé minimale = processus + famille + instance + identité du voisin. Qualifier héritage des groupes, précédence, activation par famille, route-policy et authentification. Ne pas déduire une session établie. Le guide C n'établit pas les syntaxes A/B.

## 6. Inventaire des familles manquantes à acquérir (aucune syntaxe supposée)

| ID | Domaine | Éléments à couvrir dans le Command Reference et les exports |
|---|---|---|
| H01 | système | nom, horloge, timezone, DNS, bannières, configuration initiale, gestion fichiers |
| H02 | AAA | schémas authentification/autorisation/accounting, domaines, utilisateurs, rôles, privilèges, RADIUS, HWTACACS, politiques mots de passe |
| H03 | administration | console, VTY, SSH/STelnet, Telnet, FTP/SFTP/TFTP, HTTP(S), NETCONF, API, interfaces source, ACL IPv4/IPv6, PKI, algorithmes |
| H04 | supervision | SNMP v1/v2c/v3, communautés, USM, groupes, vues, traps, ACL, source, Syslog, TLS, NTP, LLDP |
| H05 | interfaces | physiques/logiques, sous-interfaces, agrégats, VLAN, L2/L3, IPv4/IPv6, MTU, état administratif, binding VPN, descriptions |
| H06 | filtrage | ACL nommées/numérotées, familles, règles, plages, wildcard, ports, ordre, time-range, références entrantes/sortantes, uRPF |
| H07 | routage | statique IPv4/IPv6, OSPF/OSPFv3, IS-IS, RIP, BGP, voisins/groupes, authentification, redistribution, interfaces passives |
| H08 | politiques | route-policy, nœuds, conditions et actions, prefix lists, filtres AS-path, communautés, références, ordre |
| H09 | VPN/MPLS | instances VPN, RD/RT, familles, LDP, tunnels, SR-MPLS/SRv6, politiques, IPsec selon plateforme |
| H10 | services IP | DHCP, ARP, ND, ICMP, NAT si applicable, services auxiliaires |
| H11 | résilience | VRRP, BFD, redondance, protection CPU, limitations, QoS |
| H12 | matériel/extensions | cartes, capacités, licences, interfaces virtuelles, blocs propriétaires, paramètres d'usine |

Chaque famille doit avoir un inventaire versionné et une couverture mesurée. Une commande inconnue hors des domaines audités peut rester opaque ; une commande inconnue susceptible de changer un verdict doit bloquer ce verdict.

## 7. Catalogue machine-readable à construire avant le parseur

Un MD est utile comme référence humaine, mais insuffisant comme oracle exhaustif. Conserver en complément un registre JSONL ou YAML versionné, alimenté par les documents réellement récupérés. Exemple de structure **proposée**, pas un extrait du dépôt :

```yaml
id: vrp.vty.protocol-inbound
platform_scope:
  models: [NetEngine-8000-M8]
  releases: [V800R023C00SPC500]
context: [user-interface, vty]
source: S1
source_locator: 'CLI / login troubleshooting'
status: guide_attested
forms:
  - tokens: [protocol, inbound, ssh]
  - tokens: [protocol, inbound, telnet]
  - tokens: [protocol, inbound, all]
undo: null # non vérifié, pas une preuve d'absence
arguments: []
semantic_fact: management.vty.allowed_protocols
cardinality: unknown
precedence: unknown
default:
  status: conditional_unresolved
  cases: []
export_examples: []
unknown_options_policy: preserve_and_flag
secret_fields: []
verification: pending_exact_command_reference_and_capture
```

Pour chaque entrée, recueillir aussi : versions d'introduction/retrait si documentées, restrictions matérielles et de licence, privilège CLI, références croisées, cardinalité, arguments positionnels/optionnels/répétés, contraintes inter-arguments, grammaire de la forme `undo`, comportement sans commande, forme canonique exportée, distinction entre défaut logiciel et configuration livrée à l'usine, statut de collecte, tests associés. Les chaînes de la documentation ne constituent pas des expressions régulières prêtes à exécuter. Les crochets, accolades, barres verticales et astérisques de notation doivent être interprétés selon la convention du manuel exact ; ne pas les traiter comme des caractères présents dans la sortie.

### 7.1 Procédure de collecte exhaustive

1. Sélectionner le modèle exact dans Info-Finder ; choisir la release cible et aucune restriction de catégorie si possible. Exporter via le bouton officiel. Documenter le nombre annoncé et les lignes exportées, la pagination et le filtre. Si export indisponible, récupérer les packages complets auprès de Huawei par voie autorisée.
2. Décompresser uniquement les formats accessibles et autorisés ; relever la table des matières, les références, le nombre de documents/pages, l'édition et SHA-256. Ne pas contourner une restriction d'accès ni inventer des URL de téléchargement.
3. Extraire les fiches de commandes en conservant leur identifiant et leur source ; différencier configuration, observation, diagnostic, maintenance, commandes interactives. Ne pas copier intégralement la prose sous droits dans le registre ; stocker les faits techniques et références utiles.
4. Dédupliquer par modèle, release, vue, signature et contexte matériel, jamais par seul nom. Traiter les commandes de même nom ayant des sémantiques différentes comme des entrées distinctes.
5. Réconcilier références et captures ; signaler explicitement toute divergence. Les modules YANG exacts peuvent aider aux contraintes de valeurs, mais ne fournissent pas une grammaire CLI complète.
6. Mesurer la couverture par famille (fiches acquises / fiches répertoriées, formes testées / formes qualifiées), sans publier de pourcentage si le dénominateur est inconnu.

## 8. Résolution des valeurs implicites et projection

États proposés : `explicit`, `default_observed`, `default_documented`, `derived`, `unknown`, `conflict`, `not_applicable`. L'origine ne doit pas être confondue avec la confiance ou l'activité. Une valeur de défaut ne peut être injectée que si le modèle, la release, le contexte, les préconditions et la complétude permettent de l'appliquer. En cas de divergence entre un défaut documentaire et une capture qualifiée, préserver les deux preuves et signaler le conflit. Une valeur observée dans un export avec défauts peut dépendre d'une configuration explicite et ne doit pas être étiquetée implicite uniquement à cause du type d'export.

Ordre de résolution à définir par famille, non global : déclarations locales, éventuelles références ou héritages, défaut conditionnel, observations opérationnelles distinctes. Les données opérationnelles ne remplacent pas silencieusement les faits déclaratifs. Le contrat commun ne doit pas réduire plusieurs états différents à `false`. Avant mapping, inspecter le code réel du contrat et des adaptateurs au commit sélectionné ; conserver dans une enveloppe Huawei les informations non projetables. Ne pas créer arbitrairement de nouveaux champs du contrat commun.

Exemples d'audit : un serveur SSH autorisé sur les VTY ne prouve pas qu'il est en écoute ; un serveur NTP déclaré ne prouve pas la synchronisation ; une ACL référencée mais absente du fragment n'est pas une ACL vide ; une politique TLS nommée n'est pas une preuve de qualité cryptographique. `PASS` et `FAIL` nécessitent une preuve suffisante et une règle normative applicable ; sinon `NEEDS_REVIEW` ; `NOT_APPLICABLE` seulement si la non-applicabilité est démontrée.

## 9. Architecture et essais comparatifs proposés

Comparer sur le même corpus et avec les mêmes oracles : (1) TTP seul pour extraction contextualisée ; (2) lexer/AST structurel Python ; (3) lexer Python + TTP local par bloc + résolution Python. Le choix hybride est une hypothèse, pas un résultat. Une approche qui ne conserve pas les inconnues ni la provenance ne satisfait pas les exigences d'audit, même si ses captures connues sont correctes.

Critères : exactitude de segmentation, fidélité des arguments et des références, rappel des faits, faux faits, gestion des commandes inconnues, couverture des formes `undo`, provenance exacte, isolation des secrets, consommation mémoire et latence à taille croissante. Mesurer séparément parsing, normalisation, audit et sérialisation. Éviter les scans répétés du fichier par règle, les regex non bornées et la duplication du texte brut dans chaque fait. Limiter taille d'entrée et profondeur de blocs selon des seuils testés et documentés ; pas de valeurs arbitraires imposées ici.

### 9.1 Exemples synthétiques pour le futur banc de test

Ces fragments sont des créations de test, non des captures authentiques. Ils illustrent des propriétés à vérifier ; ils ne constituent pas une déclaration de validité complète sur équipement.

```text
#
sysname LAB-A
#
user-interface vty 0 4
 authentication-mode aaa
 protocol inbound ssh
 acl 2000 inbound
#
acl 2000
 rule permit source 192.0.2.10 0
#
return
```

Oracle : identifier VTY 0–4, mode AAA, protocole SSH, référence ACL 2000 et règle source. Ne pas conclure que SSH fonctionne, qu'AAA possède une méthode valide ni que le filtrage est complet. Une variante où le bloc ACL est absent et la capture partielle doit conserver une référence non résolue.

```text
#
interface GigabitEthernet0/0/0
 ip address 192.0.2.1 255.255.255.0
 future-unknown-command value
#
ip route-static 198.51.100.0 255.255.255.0 192.0.2.2
#
return
```

Oracle : IPv4 /24 et route distincte ; directive inconnue conservée au bon contexte (la commande future-unknown-command est volontairement inventée pour le test de robustesse). Le contenu inconnu ne doit ni être ignoré silencieusement ni fabriquer un fait. Ajouter mutations de ponctuation, marqueurs, indentation, lignes vides, fin tronquée, encodage invalide, valeurs hors bornes, doublons, secrets factices, et champs multilignes quand leurs formes seront qualifiées.

### 9.2 Corpus indépendant à acquérir

- Captures appariées ordinary/defaults du même état sur A et B, plus version et startup ; distinguer chaque sous-modèle. Captures d'usine et configurations personnalisées séparées.
- Laboratoires officiels documentés, configurations publiques avec provenance/licence, puis scénarios indépendants synthétiques couvrant chaque branche. Ne pas appeler une configuration documentaire « production ».
- Prévoir un lot holdout non utilisé pour le développement ; oracles rédigés indépendamment des sorties du moteur, basés sur documents et observations. Inclure des configurations longues, partielles, incohérentes, avec références manquantes et extensions inconnues.
- Conserver métadonnées et hashes ; dédupliquer sans écraser la diversité des releases. Vérifier les fichiers pour secrets avant publication. Ne jamais stocker des mots de passe, clés privées, communautés ou jetons réels dans Git.

## 10. Portes de validation pour la mission Codex

| Porte | Livrable et condition de passage | État |
|---|---|---|
| H0-A | modèle/release, documentation originale, inventaire complet des familles prioritaires, restrictions et défauts sourcés | bloquée par acquisition incomplète |
| H0-B | captures appariées, marqueurs, contexte, complétude et grammaire d'export qualifiés | non réalisé |
| H1 | catalogue versionné, couverture mesurable, oracles indépendants et analyse des parseurs existants | non réalisé |
| H2 | comparaison expérimentale des trois approches, choix justifié | non réalisé |
| H3 | conception de l'adaptateur et projection après inspection du contrat actuel | non autorisé à ce stade |
| H4 | tests unitaires, intégration, holdout, confidentialité, performances, non-régression Cisco/Juniper | non réalisé |
| H5 | catalogue de durcissement qualifié et audit avec preuves | non réalisé |

Ne pas lancer automatiquement H3 à partir de cette seule note. La première mission Codex doit commencer en lecture seule par H0/H1 ; produire un rapport des sources manquantes, sans fabriquer de signatures. Réutiliser la passation J13/J14 : oracle indépendant, défauts corrigés séparément, vérification des sorties publiques (API, CLI, exports, logs), comparaison des échecs par identité. Ne pas prendre les chiffres historiques comme baseline actuelle. Ne pas modifier le dépôt ni publier de configuration sans autorisation explicite.

## 11. Confidentialité et limites

Évaluer toutes les sorties et exceptions pour fuite de secrets. Le texte brut sensible ne doit pas apparaître dans les diagnostics, les lignes de preuve publiques, les rapports, les exports, les traces ou les fixtures. Conserver des preuves assainies et les coordonnées de source ; vérifier aussi les directives inconnues, les valeurs chiffrées et les fichiers de test. Redaction structurée et contrôle de fuite indépendants sont nécessaires. Les valeurs chiffrées ne sont pas automatiquement partageables.

Cette version fournit un socle de conception et un inventaire initial, mais elle ne satisfait pas encore l'exigence d'une documentation complète de toutes les commandes VRP. Les données les plus importantes à obtenir sont les deux Command References complets A/B et les captures `include-default` appariées. Aucune garantie de fiabilité dès la première implémentation ne peut être donnée sans ces éléments et des tests indépendants.
