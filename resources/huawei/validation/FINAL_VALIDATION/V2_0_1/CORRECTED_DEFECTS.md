# Comportements corrigés et sources

Le moteur produit la version **2.0.1** sous le benchmark stable `huawei-netengine-v2.0`. Les 69 identifiants et les listes cryptographiques du catalogue sont conservés. Ce document précise les critères V2.0.1 lorsque la matrice historique V2.0 décrivait le comportement antérieur.

## Routage et filtrage MQC

Les [chapitres ACL du guide IP Services R023](https://www.scribd.com/document/736277582/NetEngine-8000-M14-M8-and-M4-V800R023C00SPC500-Configuration-Guide-07-IP-Services) sont disponibles sous forme de transcription tierce. Les pages 211 à 215 décrivent la classification, les pages 216 à 224 les nœuds et les comportements des ACL de routage, notamment les tableaux 1-18 et 1-19. Le guide présente aussi les bornes greater-equal et less-equal. La [fiche Huawei relative à OSPF](https://info.support.huawei.com/network/ptmngsys/Web/tsrev_s/en/content/s/46_edesk_ospf_cannot_learn/edesk_ospf_cannot_learn_edesk003.html) illustre l’inspection d’une liste de préfixes. [Huawei Cloud](https://support.huaweicloud.com/eu/usermanual-er/rc_01_0015.html) fournit un rappel complémentaire sur la route par défaut et les plages de longueurs. Cette dernière référence ne constitue pas une preuve de comportement sur une carte NetEngine.

**CP-04, CP-05, CP-23 et CP-24.** Le fichier `selection.py` représente un réseau IPv4 sur 32 bits et sa longueur sur six bits. Les bits hôtes sont contraints à zéro. L’univers compte 8 589 934 591 préfixes de /0 à /32. Le modèle travaille par partitions disjointes, sans énumérer toutes les routes. Il traite chaque index par ordre croissant, retire les correspondances, conserve les autorisations et élimine les refus. Les entrées hors plage ou les index concurrents ne peuvent pas établir PASS.

Un /0 exact autorise une route. Un /0 avec less-equal 32 autorise tout l’univers. Un /24 avec des longueurs de 25 à 32 sélectionne 510 réseaux. Les critères d’un nœud se combinent par intersection. Le premier nœud concordant décide, les autres ne s’appliquent qu’au reste. Une ACL référencée en if-match détermine une correspondance, son refus peut donc laisser la route passer au nœud suivant. Les étapes de filtrage prises en charge sont composées par intersection. Le profil exige une chaîne résolue et une sélection finale non vide et strictement plus petite que l’univers. Une liste entièrement bloquante ne démontre pas une sélection utilisable. Le résultat expose les effectifs de chaque étape. Il n’affirme aucune conformité à un plan de routage métier.

**DP-03.** Le couple source et destination IPv4 forme l’espace de paquets du modèle. Les priorités explicites croissantes et, à défaut, l’ordre des associations déterminent les classifiers visités. Les règles ACL et les branches OR consomment seulement les portions encore disponibles. Une autorisation précédente peut masquer tout ou partie d’un rejet. Le non-classifié reste hors des actions de la politique. Le profil demande une chaîne résolue et au moins une portion non vide atteignant un behavior deny. Les politiques mixtes peuvent donc passer.

Le guide R023 décrit aussi un rejet direct sur correspondance ACL deny dans le cas documenté, hors comportement particulier de sampling. Il n’exécute alors pas le behavior. Le moteur expose séparément `acl_direct_deny` et `behavior_drop`. Le premier seul ne satisfait pas le critère historique DP-03. La note p. 214 de cette copie limite AND à une clause ACL dans le contexte de licence décrit. Plusieurs ACL sous AND produisent un diagnostic explicite, sans inventer de résultat sur un autre modèle de licence. OR accepte plusieurs ACL. La [fiche Huawei sur l’ordre MQC](https://info.support.huawei.com/network/ptmngsys/Web/tsrev_s/en/content/s/31_MQC_Configuration_Does_Not_Take_Effect/edesk_MQC_Configuration_Does_Not_Take_Effect_edesk003.html) fournit un contrôle complémentaire.

## Administration et états implicites

Le [guide Basic Configuration R023](https://www.scribd.com/document/736040080/NetEngine-8000-M14-M8-and-M4-V800R023C00SPC500-Configuration-Guide-01-Basic-Configuration), copie Scribd, distingue STelnet et SFTP par famille. La [fiche Huawei NetEngine NETCONF](https://info.support.huawei.com/network/ptmngsys/Web/tsrev_ne/en/content/ne/43_edesk_ne_netconf_session_cannot_be_established/edesk_ne_netconf_session_cannot_be_established_edesk001.html) illustre les états distincts des services et ports. Les chemins SSH sont indexés par service, famille et port. L’état d’une écoute ne prouve ni session ni connectivité. Une famille résiduelle ne crée aucun nouveau chemin actif. Les listes cryptographiques conservent les déclarations sources. Une absence sur un service actif échoue à l’exigence explicite de V2. Aucune sémantique de remplacement entre déclarations contradictoires n’est présumée.

**DP-04.** Le guide IP Services R023, section de limitation des diffusions ARP, précise que la plus petite limite s’applique en présence des deux portées. Ethernet routé, sous-interface Ethernet routée, Vlanif et Eth-Trunk peuvent participer. LoopBack, Null, Serial point à point testé, port commuté et interface fermée ne sont pas sélectionnés sur la seule présence d’une adresse IPv4. Cette classification statique est bornée aux types et modes reconnus. Elle ne mesure pas les ressources matérielles.

**DP-16.** Le même guide, p. 580–581, impose la cohérence du maximum et du minimum globaux TCP. La V2 demandait déjà une paire positive dès qu’une borne est renseignée. Les deux valeurs égales sont admises. Une seule borne échoue à la complétude du profil et les deux absentes donnent N/A. La valeur attendue n’est jamais fabriquée à partir de zéro, d’une MTU ou d’un MSS opérationnel. Aucune valeur native numérique et aucun héritage local de cette paire n’ont pu être établis pour la cible. L’ajustement MSS d’une interface de transit et les réglages TCP6 sont d’autres propriétés.

## MP-31 et niveaux d’accès NTP

Le [guide System Management R023](https://www.scribd.com/document/736040114/NetEngine-8000-M14-M8-and-M4-V800R023C00SPC500-Configuration-Guide-02-System-Management), transcription Scribd, p. 84 et procédure de contrôle des accès, donne l’ordre suivant. La trace historique figure dans le [registre V1](../../Huawei_Audit_Control_Catalog_V1/SOURCE_REGISTRY.json). Les PDF mentionnés sous `02_SOURCES` ne sont pas livrés dans le dépôt.

| Priorité | Niveau | Heure locale demandée | Requête de contrôle | Synchronisation locale sur le distant | Application du profil |
|---:|---|---|---|---|---|
| 1 | peer | Oui | Oui | Oui | Le pair ou serveur distant de chaque association doit être autorisé par une ACL restrictive |
| 2 | server | Oui | Oui | Non | Accès serveur, après les droits peer |
| 3 | synchronization | Oui | Non | Non | Service de temps seul, admissible avec restriction effective |
| 4 | query | Non | Oui | Non | Consultation, insuffisante pour distribuer l’heure |
| 5 | limited | Limitation de débit | Aucun droit démontré | Non | Ne démontre aucune sélection de pairs ou de clients autorisés |

Les références numériques et nommées sont séparées par famille, y compris lorsqu’une commande cite deux ACL. Les associations et l’écoute traitées par ce parcours sont IPv4. Une ACL IPv6 ne satisfait pas leur exigence. Les autorisations de service sont calculées après les permissions prioritaires. Une autorisation générale ou une union ouvrant tout l’espace ne démontre pas une restriction. L’ACL peer seule n’établit pas la restriction spécifique du rôle serveur exigée par le profil. Les niveaux query et limited sont rapportés sans leur accorder les droits de synchronisation. La limitation de fréquence des dix déploiements ne remplace donc pas une ACL peer.

## Preuves

Chaque entrée de preuve lie le JSON Pointer de la déclaration à celui du fait, avec son origine, sa valeur résolue, sa clé de syntaxe, sa clé sémantique et la transformation. Les valeurs implicites restent dans la résolution sans ligne inventée. Le rapport HTML affiche le même objet de preuve échappé. Les 37 transformations des déploiements sont les suivantes.

| Syntaxe | Fait | Nombre | Interprétation |
|---|---|---:|---|
| shutdown | shutdown_undo | 14 | État administratif ouvert faux |
| v1_snmp_group_acl | snmp_v3_group | 10 | Identité de groupe et paramètres ACL conservés |
| ntp_server_disabled | ntp_server_enabled | 10 | Serveur désactivé |
| ssh_source_all_positive | ssh_source_all | 2 | Écoute générale active |
| telnet_enable | telnet_disable | 1 | État actif vrai dans le champ historique |

Les [preuves contrôlées](EVIDENCE_VALIDATION.csv) permettent de vérifier les pointeurs sans stocker une autre copie des valeurs des équipements dans le CSV.
