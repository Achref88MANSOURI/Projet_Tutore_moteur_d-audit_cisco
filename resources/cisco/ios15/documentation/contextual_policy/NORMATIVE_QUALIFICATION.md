# Qualification avant implémentation

Source locale consultée intégralement pour ces rubriques, CIS Cisco IOS 15 Benchmark v4.1.1, fichier de tmp/ios15-consolidation/pack/reference. Pagination imprimée. Les deux derniers contrôles conservent la décision humaine. Les comparaisons métier sont des constats supplémentaires.

|ID|Titre CIS|Page et classement|Audit du benchmark et limite du constat ajouté|
|---|---|---|---|
|1.2.4|Create 'access-list' for use with 'line vty'|40 L1 Automated|show ip access-list, vérifier les origines de gestion, contenu de toutes les listes référencées|
|1.2.5|Set 'access-class' for 'line vty'|42 L1 Automated|show run section vty, vérifier chaque plage et la liaison entrante. La cohérence CIS de la liste reste vérifiée séparément|
|1.5.5|Set the ACL for each 'snmp-server community'|77 L1 Automated|show run include snmp-server community, vérifier chaque association de communauté|
|1.5.6|Create an 'access-list' for use with SNMP|79 L1 Automated|show ip access-list, confronter les permissions aux gestionnaires approuvés, distinguer les principaux v3|
|1.5.7|Set 'snmp-server host' when using SNMP|81 L1 Automated|show run include snmp-server, présence si notifications requises. Approbation de chaque adresse en supplément|
|1.5.8|Set 'snmp-server enable traps snmp'|83 L1 Automated|même extrait, activation et catégories demandées si pertinentes|
|3.2.1|Set 'ip access-list extended' to Forbid Private Source Addresses from External Networks|158–159 L2 Manual|show ip access-list, examiner les sources internes et réservées, l'ordre et les exceptions|
|3.2.2|Set inbound 'ip access-group' on the External Interface|160 L2 Manual|show run section interface, vérifier l'entrée des frontières déclarées|

Pour 3.2.1, le constat retient comme socle conservateur les plages de l'exemple de remédiation p.159 (0/8, 10/8, 127/8, 169.254/16, 172.16/12, 192.0.2/24, 192.168/16, 224/3). Ce choix technique explicite ne transforme pas l'exemple en nouvelle obligation CIS. Ajouter les réseaux internes déclarés. Les exceptions et l'examen du moindre privilège restent humains.

## Références de plateforme

* [Cisco IOS 15S, IP Access List Overview, IP Access List Process et Wildcard Masks](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/sec_data_acl/configuration/15-s/sec-data-acl-15-s-book/sec-access-list-ov.html). Première correspondance, refus implicite en fin de liste effective, masque bit à bit. Les ACL standard portent sur la source. Exiger une liste IPv4 étendue pour le contenu frontalier. Une wildcard discontinue n'est pas un préfixe.
* [IOS 15SY, Controlling Access to a Virtual Terminal Line, Restrictions](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/sec_data_acl/configuration/15-sy/sec-data-acl-15-sy-book/sec-cntrl-acc-vtl.pdf#page=1). Restreindre la qualification VTY aux numéros standard. La seule chaîne de version 15 ne qualifie pas toutes les images nommées.
* [IOS 15S, Creating or Modifying Access Control for an SNMP Community](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/snmp/configuration/15-s/snmp-15-s-book/nm-snmp-snmpv1.html). Distinguer la vue MIB de l'ACL des gestionnaires.
* [IOS 15S, SNMP Version 3, Configuring SNMP Version 3](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/snmp/configuration/15-s/snmp-15-s-book/nm-snmp-snmpv3.html). Les options access existent au groupe et à l'utilisateur. Sans preuve de priorité, identité et exhaustivité, ne déduire ni union ni intersection.
* [IOS 15.0S, Configuring SNMP Support, Configuring the Router to Send SNMP Notifications](https://www.cisco.com/en/US/docs/ios-xml/ios/snmp/configuration/15-0s/nm-snmp-cfg-snmp-support.html). Hôte traps ou informs, port, catégories et commande globale sont distincts. Évaluer l'activation déclarée, sans garantie de transport ni de réception.
