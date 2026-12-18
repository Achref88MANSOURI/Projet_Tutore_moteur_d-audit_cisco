# Conditions de verdict par évaluateur

La matrice associe chaque contrôle à une ligne de ce document par la colonne comparateur. Chaque échec ou succès requiert un objet applicable et des preuves compatibles avec la vue. Une commande inconnue, une référence ambiguë ou une contradiction pertinente donnent NOT_VERIFIABLE. L’absence d’objet donne NOT_APPLICABLE uniquement pour un inventaire facultatif qualifié.

| Comparateur | Objet et observation | PASS | FAIL | NOT_APPLICABLE ou indéterminé |
|---|---|---|---|---|
| original | Déclaration ou objet V1, avec son critère et ses preuves d’origine. | Comparaison V1 satisfaite. | Déclaration qualifiée hors critère V1. | Inventaire facultatif vide, DCN explicitement désactivé, déclaration ou référence non qualifiée. |
| aaa | Mode d’authentification de chaque console ou VTY déclarée. | Mode AAA. | Mode password déclaré. | Console explicitement désactivée ou aucun objet qualifié. Mode inconnu, vues contradictoires ou trous dans les plages VTY donnent une indétermination. |
| protocol | Protocole entrant de chaque VTY déclarée. | SSH seul. | Telnet ou tous. | Inventaire facultatif vide. Protocole absent, plages ambiguës ou inventaire contradictoire donnent une indétermination. |
| crypto | Liste explicite des primitives du serveur. | Toute la liste relève du profil documenté. | Présence d’une primitive explicitement exclue et reconnue dans la liste. | Liste absente, conflictuelle ou primitive non qualifiée, sans échec établi. |
| listener | Portée IPv4 SSH, SNMP ou NTP. | Interface déclarée et résolue. | Écoute toutes interfaces ou référence démontrée absente. | L’écoute absente du fichier ou non résolue reste indéterminée. |
| acl | Chaque VTY à protocole entrant explicite, ou chaque liaison ACL déclarée selon la fiche. | Référence résolue vers une ACL non vide et qualifiée. | VTY sans ACL, ACL absente ou vide, si la preuve d’absence est suffisante. | Ambiguïté, règle inconnue, famille hors sous-ensemble ou inventaire incomplet. Une liaison optionnelle inexistante n’est pas applicable au constat d’intégrité. |
| ntp_key | Chaque serveur IPv4 unicast public déclaré. | Authentification activée, association, définition et déclaration de confiance concordantes. | Authentification désactivée, association sans clé, clé manquante ou confiance absente démontrée. | Inventaire optionnel vide, activation non établie, clés conflictuelles ou forme inconnue. |
| remote_address | Destinations NTP IPv4 publiques et collecteurs Syslog IPv4 couverts. | Adresses unicast distinctes des adresses propres au contexte. | Destination propre, non unicast, référence VPN démontrée absente ou aucun collecteur qualifié pour MP-19. | Aucun serveur NTP n’est non applicable. Une adresse ou un contexte inconnu empêche de prouver la propriété. |
| syslog_tls | Chaque destination Syslog IPv4 publique. | TCP avec politique SSL définie. | UDP, TCP sans SSL, ou politique SSL référencée démontrée absente. | Inventaire vide, transport implicite, conflit ou preuve insuffisante. |
| traffic_policy | Chaque attachement entrant déclaré et les références qu’il contient. | Politique non vide, classifiers, behaviors et ACL IPv4 indiquées résolus. | Dépendance démontrée absente ou politique vide. | Aucun attachement, ambiguïté ou partie pertinente hors grammaire. |
| vrf | Chaque interface se déclarant rattachée à une VRF. | VRF unique définie. | VRF référencée démontrée absente. | Aucun rattachement déclaré, doublon ou définition non qualifiée. |
| tcp_mss | Deux valeurs globales explicites. | Minimum inférieur ou égal au maximum. | Minimum supérieur au maximum. | Au moins une borne manque ou est contradictoire. |
| usm_block | Équipement avec utilisateurs SNMPv3 déclarés. | Blocage explicitement activé. | Blocage explicitement désactivé. | Inventaire utilisateur vide, état implicite ou déclarations opposées. |
| routing_header | Décision configurée sur le code de routage IPv6 0 par interface IPv6. | Refus résolu suivant la priorité locale, puis système. | Autorisation résolue. | Inventaire IPv6 vide, état pertinent inconnu, absence de décision ou conflit. |
| contextual | Déclarations et vues utiles à l’exigence V1. | Dépend de l’exigence externe. | Dépend de l’exigence externe. | Indétermination motivée par le contexte manquant. DP-19 permet une exclusion lorsque la reprise DAD est explicitement désactivée de manière cohérente. |

Les remédiations historiques des contrôles à politique restent documentées par la V1.0. Les constats V1.1 rendent visibles les limites nécessaires à leur interprétation.
