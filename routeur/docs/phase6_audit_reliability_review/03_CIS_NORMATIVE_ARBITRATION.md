# Phase 6 — Arbitrage normatif CIS

## NTP

Le catalogue local décompose explicitement :

- 2.3.1.1 : présence de `ntp authenticate` ;
- 2.3.1.2 : définition d'une `ntp authentication-key` ;
- 2.3.1.3 : présence de `ntp trusted-key` ;
- 2.3.1.4 : clé associée à chaque `ntp server`.

La documentation Cisco indique qu'une trusted-key correspond à une clé
définie et que `ntp server ... key <id>` référence cet identifiant. Cette
cohérence est essentielle, mais la transformer en FAIL de l'un des quatre
contrôles changerait son oracle local. Elle est donc exposée sous l'identifiant
non-CIS `NTP-REL-01`.

Sources officielles consultées :

- https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/bsm/command/bsm-cr-book/bsm-cr-n1.html
- https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/bsm/configuration/15-2mt/bsm-time-calendar-set.html

## OSPF

Le contrôle 3.3.2.1 porte sur la politique MD5 d'area. Le contrôle 3.3.2.2
demande une clé MD5 sur l'interface et sa description emploie « Enable MD5
authentication ». Le moteur applique donc un prédicat conservateur conjoint :
mode MD5 effectif sur chaque interface applicable et clé MD5 locale utilisable.

Cisco documente `ip ospf authentication null` comme un override explicite de
l'authentification configurée au niveau de l'area. Une clé
`message-digest-key` qui subsiste ne rend pas MD5 effectif. La politique d'area
reste néanmoins littéralement présente, donc 3.3.2.1 n'est pas réécrit par
l'override d'interface.

Sources officielles consultées :

- https://www.cisco.com/c/en/us/support/docs/ip/open-shortest-path-first-ospf/13697-25.html
- https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/iproute_ospf/command/iro-cr-book/m_ospf-a1.pdf

## ACL VTY

Le benchmark local emploie `<vty_acl_number>` pour 1.2.4 et 1.2.5. Le command
reference Cisco IOS définit `access-class access-list-number` et précise que
toutes les commandes acceptant une ACL numérotée n'acceptent pas une ACL
nommée, avec VTY comme exemple.

Une ACL nommée observée dans un texte fourni n'est donc ni automatiquement
compatible, ni automatiquement rejetée par une image non identifiée. La version
textuelle `version 15.2` ne qualifie pas l'image exacte. Le verdict reste
NEEDS_REVIEW jusqu'à une preuve de plateforme/acceptation.

Sources officielles consultées :

- https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/security/a1/sec-a1-cr-book.pdf
- https://www.cisco.com/c/en/us/td/docs/routers/ios-xe/security-vpn/security-vpn/m_sec-acl-named.html

## ACL permissive

Les deux contrôles locaux vérifient la création et l'association. Un ACL
`permit any` peut satisfaire ce prédicat syntaxique sans constituer une politique
sûre. Les raisons de PASS restent donc limitées à « unique, populated,
inbound, matching family » et ne certifient pas l'efficacité de la politique.
