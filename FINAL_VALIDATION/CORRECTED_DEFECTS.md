# Corrections et vérification des causes

Le parcours V2 remplace les décisions de `audit_v1/static_rules.py` pour le nouveau profil. Les règles historiques restent exécutables. Les [cas indépendants](../routeur/tests/huawei_fixtures/v2/cases.json) et les [tests Python](../routeur/tests/test_huawei_v2.py) exercent la transaction de production.

| Cause historique | Correction V2 et portée | Vérification |
|---|---|---|
| Blocage contextuel avant inventaire | Applicabilité déterminée avant la demande de contexte. Une fonction inactive sort du périmètre, une protection obligatoire manquante échoue. | `inactifs`, `multicast-contexte` et MP-25 actif sans ACL |
| Seules les liaisons déjà présentes étaient examinées | Inventaires des lignes, comptes, services, associations, pairs par famille, redistributions, liens et définitions. | `acces-faible`, `bgp-hors-famille`, `vpn-incomplet` |
| Résolution unique confondant absence et ambiguïté | État avec origine, valeur, référence au défaut et lignes. Conflits et références cassées suivent des voies distinctes. | États implicites, plages superposées, contraste déclaration et défaut |
| Portée d’écoute déduite sans activation | États SSH, SNMP explicite ou implicite, serveur et client NTP, interface résolue et familles séparées. | `netconf-v6`, `netconf-v6-acl-v4`, `acl-sans-service` |
| Algorithmes faibles rejetés avant le comparateur | Domaines de reconnaissance distincts des ensembles admis. Listes client et serveur indépendantes. | `acces-faible`, `ssh-off` et mutant MP-21 |
| Référence ACL confondue avec filtrage | Résolution du nom ou numéro, famille, règles hors métadonnées, ordre et soustraction de l’espace déjà traité. | `acl-vide`, `acl-absente`, `acl-nommee`, `acl-permit-masque`, `cpu-exemption-generale` |
| Même lecture des refus pour tous les consommateurs | Accès, sélection de trafic et blacklist évalués séparément. La première campagne V2 donnait 295 PASS et 39 FAIL. La correction de CP-26 sur le refus sélectif a donné 296 et 38 aux cycles suivants. | `multicast`, `multicast-rompu`, `filtrage-deny-acl` |
| Filtrage entrant réduit à l’existence d’objets | Parcours des priorités, classifiers, ACL et actions du behavior, avec diagnostic sur une intersection non démontrable. | `filtrage`, `filtrage-permit`, `filtrage-sans-acl` |
| Références non contextualisées | Identités VRF, familles et RD, source locale contre destination distante, association NTP et confiance, définitions SSL. | Cas VPN, NTP non fiable et journaux mixtes |
| Confusion entre familles BGP et processus | Vérification de l’activation du pair dans sa famille et du caractère contraignant de route-limit. Les politiques et préfixes sont résolus. | `bgp-familles` et `bgp-alerte` |
| Incertitude locale masquant une autre preuve | Dépendances par vue, type de directive et objet. Priorité du témoin décisif indépendant et agrégation existentielle pour les destinations. | `nd-isole`, `acl-isolee`, `mixte` et mutations d’agrégation |
| Confusion entre règles IPv6 et absence de politique | Règles locales et héritées, priorité locale ND, traitement ciblé de RH0, séparation entre DAD et reprise, budgets externes déclarés. | `ipv6`, `ipv6-faible`, `nd-portee`, `ipv6-heritage` |
| Dépendance au format historique et au nombre fixe du batch | Chargeur indépendant, validation des identifiants réellement attendus par V2 et exports liés à la même opération. | CLI, API, Web sur HTTP, ZIP, rapprochement HTML et JSON |

## Directives récupérées

[Le relevé par ligne](DIRECTIVE_CHANGES.csv) rapproche les deux sorties du parseur sans recopier les configurations. Les dépendances indiquées sont les liens directs par clé du catalogue. Les effets indirects dépendent du consommateur.

- Sur les dix déploiements, les 92 lignes incluent 40 listes SSH client, 16 routes VPN, 10 groupes SNMP avec ACL, 8 désactivations SNETCONF, 6 routes avec préférence, 3 descriptions VLAN, 2 désactivations de pair, 2 imports statiques VPN, 2 routes IPv6, 1 préfixe, 1 réseau BGP et 1 déclaration sensible VTY occultée.
- Sur les quinze fichiers historiques, les trois lignes concernent la désactivation DCN globale, ARP statique et ND Miss. Ce dernier est une propriété système et ne rejoint pas l’énumération ND locale.
- Les vingt faits `user_password` non qualifiés des dix scénarios restent opaques. Le moteur ne déduit pas la longueur des secrets. Les mesures de résolution concernent les faits suffixés `_reference`, distincts des relations supplémentaires parcourues par les comparateurs.

Les [limites documentaires](DOCUMENTARY_EVIDENCE.md) et les [conditions d’acceptation](FINAL_ACCEPTANCE_REPORT.md) précisent la portée des corrections.
