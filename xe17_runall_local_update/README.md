# IOS XE 17 — running-config all / audit d'un routeur isolé

**Base inspectée :** `9b6be0a820f6847fa78cb1343b198467e4e66247`, branche main, dépôt `Achref88MANSOURI/Projet_Tutore_moteur_d-audit_cisco`.

## Contrat de la mission

Entrée initiale XE17 : une seule capture non filtrée `show running-config all`. L'interface ne demande pas de choix de complétude, de profil ni de captures supplémentaires. Le flux IOS15 historique est conservé. Le profil CIS cumulatif XE17 reste 84 contrôles (51 Automated, 33 Manual). Le résultat concerne un seul routeur, pas une topologie ni la certification CIS. Les commandes show complémentaires sont préparées pour un usage Python local facultatif, **pas activées dans l'interface/API XE17**. Les tests des configurations et des verdicts sont réservés à l'équipe.

## 1. Code préparé

| Phase | Code et portée |
|---|---|
| 1 | `parser/run_all_source.py` et modifications ciblées des requêtes Python/HTTP/JS. Préflight, commandes d'origine, pagination, erreurs CLI, concaténation, fin de capture, numéros de lignes préservés. Métadonnées de source dans le rapport. Quatre groupes TTP pour l'autorisation HTTP AAA EXEC et par niveau de privilège, validation, normalisation distincte, provenance et couverture. Extension additive de RouterContractV1 et régénération de son JSON Schema. |
| 2 | `audit/catalog/xe17_local_scope.json`, `docs/control_scope.csv` : 84 entrées, procédure CIS, dépendances non exclusives, exceptions et topologie. `audit/local_scope.py` applique la politique demandée sans changer la classification CIS. |
| 3 | Registre XE17 facultatif séparé, réutilisant les 12 adaptateurs de commande existants. Qualification par preuve scellée, version et hostname observés pour la comparaison facultative. Pas de suppression des gardes IOS15 dans les résolveurs historiques. |
| 4 | `show_parsers/xe17_local.py`, `schemas/xe17_show_rows.py`, extension additive du contrat opérationnel : HTTP/HTTPS, NTP, inventaire IPv4, détail d'interface, aperçu des ACL et des parameter-maps WebAuth. |
| 5 | `audit/resolvers/xe17_local.py` : comparaison conservatrice des scalaires SSH, HTTP, CDP et Syslog; observations candidates pour revue manuelle. Une contradiction dégrade en NEEDS_REVIEW, jamais de promotion automatique sur cette première version. `xe17_local_operation.py` orchestre le flux Python avec les preuves scellées. |

Les changements sur les fichiers existants sont encodés dans `apply_update.py` avec ancres uniques. L'overlay ne remplace pas le moteur. Ne pas copier l'ancien package d'audit XE17 par-dessus le dépôt.

## 2. Ce que la source permet d'affirmer

Une sortie sans echo CLI peut être déclarée `running_config_all`, mais son origine reste `declared_only`. Un echo `show run all` ou `show running-config all` sans filtre donne `command_echo` (pas authentification du routeur). Le pied `end` est un contrôle structurel, pas une garantie de capture exhaustive; l'absence d'`end` réduit la complétude à `partial`. Une capture avec echo classique, filtre, erreurs CLI, pagination ou commandes concaténées est rejetée. Les lignes d'enveloppe supprimées sont remplacées par des lignes vides pour conserver la correspondance des numéros. Le préflight utilise l'inventaire existant pour exclure les bannières/certificats opaques. Les secrets restent du ressort des protections existantes. Les limites de taille ne changent pas.

Aucune valeur par défaut n'est inventée. Une valeur imprimée par `show running-config all` ne prouve pas une modification volontaire. Les champs historiques `*_setting=configured` décrivent une commande reconnue dans la source fournie, pas son origine humaine. La source n'atteste pas les clés persistantes, les utilisateurs SNMPv3 cachés, l'état des services ni le matériel réel.

### Lacune précise du parseur corrigée

Le code `xe17.py` normalisait seulement le sélecteur d'authentification HTTP et la liste login AAA. Les commandes `ip http authentication aaa exec-authorization LIST` et `ip http authentication aaa command-authorization LEVEL LIST` (ainsi que leurs formes `no`) sont des relations distinctes. Elles peuvent coexister avec la liste login. Le patch sépare leur stockage et la famille `xe17_http_authorization` de `xe17_http_authentication`, sans faire passer une autorisation pour une authentification. Si l'authentification enable et une autorisation AAA coexistent, le prédicat reste conservateur. Cisco documente ces commandes et leur niveau 0–15. La limite HTTP de 16 dans le contrat actuel reste inchangée : Cisco documente des exceptions de plateforme, mais aucune borne universelle XE17 de remplacement n'est établie ici. Ne pas élargir arbitrairement les bornes.

Le support exhaustif des commandes supplémentaires de `show run all` ne peut pas être démontré par inspection seule. La couverture existante doit être examinée sur les vraies captures, en particulier les variantes de paramètres par défaut, les `no`, les lignes physiques, les interfaces, les listes AAA, les protocoles modernes et les contextes VRF. Ne pas créer un second interpréteur de configuration dans l'audit.

## 3. Périmètre CIS

Les procédures Audit sont classées : 56 running-config, 4 running-config all, 24 show spécialisées. Ce sont les sources prescrites, non le nombre de verdicts automatiquement démontrables. Les dépendances de la matrice sont non exclusives. Les 3 contrôles topologiques (3.1.4, 3.2.1, 3.2.2) restent NEEDS_REVIEW. Les 17 contrôles à exception/contextualisation métier sont signalés dans la matrice; si leur prédicat produit FAIL, la politique locale le transforme en NEEDS_REVIEW en conservant le motif et les preuves. Exemple : service DHCP actif, loopbacks supplémentaires, tunnels nécessaires, ACL dépendant de la politique autorisée. Aucun écart n'est déclaré conforme ni aucune exception approuvée. Les 33 Manual gardent leur statut d'exécution. Les autres contrôles ne sont pas convertis automatiquement en PASS/FAIL du fait d'une capture all. Les ambiguïtés normatives du référentiel restent en revue.

## 4. Adaptateurs facultatifs

- Existants : `show version`, `show line [N]`, `show ip ssh`, `show crypto key mypubkey rsa`, `show snmp`, `show snmp community`, `show snmp user`, `show snmp group`, `show snmp host`, `show snmp engineid`, `show cdp`, `show logging`. Les adaptations de qualification ne prétendent pas couvrir toutes les variantes XE17; les anciens parseurs restent inchangés.
- Nouveaux : `show ip http server status`, `show ip http server secure status`, `show ntp associations`, `show ip interface brief`, `show ip interface INTERFACE`, `show ip access-lists [ACL]`, `show ip admission status banners`. L'alias historique WebAuth indiqué par CIS n'est pas automatiquement assimilé au format moderne; les variantes doivent être qualifiées sur le matériel. Les ACL sont un aperçu de l'ordre des actions et séquences, pas une interprétation exhaustive des opérandes. La capture NTP ne prouve pas la validité des clés. Un parameter-map affiché ne prouve pas son association effective. Les données non reconnues restent inconnues. Aucun des nouveaux adaptateurs ne revendique un inventaire exhaustif.
- Restants : parsing complet des ACE (object-groups, IPv6, time-range, etc.), format WebAuth classique et association de parameter-map, EIGRP interfaces, NTP detail, destinations de `show logging`, `show archive log config`, qualification de chaque famille de sortie par modèle/release. Les données RSA, SNMP, lignes nécessitent également une validation réelle avant tout verdict opérationnel XE17. La matrice cite ces commandes en tant que besoins futurs, pas support acquis.

`analyze_run_all(text)` utilise le pipeline réel. `inspect_with_optional_show(text, show_outputs)` est une fonction locale facultative. Elle construit ses propres preuves, ne prend aucun JSON d'observations importé, ne fusionne pas les captures avec RouterContractV1 et ne modifie pas le résultat du flux web. L'identité par hostname et la correspondance de version ne sont pas une preuve cryptographique d'identité ni de simultanéité des captures. Les divergences entre champs configurés et observés sont des revues, pas un FAIL/PASS imposé. Ne pas activer le mode enrichi XE17 dans les endpoints publics à cette étape.

## 5. Intégration

Décompresser dans `C:\Users\achre\tutoré\network-config-normalizer-ttp\xe17_runall_local_update`.

Depuis la racine et avec l'environnement existant :

```powershell
.\.venv\Scripts\python.exe .\xe17_runall_local_update\apply_update.py --repo .
```

Le dry-run vérifie le HEAD exact, les ancres et l'absence de modifications locales des cibles. Si le HEAD a évolué ou une cible est modifiée, **ne pas forcer** : faire une intégration manuelle par Codex. Après revue, `--apply` écrit les fichiers, régénère le schéma V1, vérifie les imports, le catalogue, le registre et `git diff --check`; restauration des fichiers cibles en cas d'échec. Aucun commit/push. Aucun scénario de configuration, mock, simulation ou oracle n'est ajouté ni exécuté par l'installateur.

## 6. Validation réelle et limitations

Réalisé ici : inspection des sources à travers le connecteur GitHub, lecture des 84 sections du PDF fourni, confirmation des ancres de modifications dans les fichiers publiés, vérification des classifications de la matrice, compilation syntaxique des modules livrés. Le clonage direct du dépôt a échoué (résolution DNS github.com); la bibliothèque TTP n'est pas disponible dans cet environnement. L'installation, les modèles combinés, le pipeline TTP réel, le serveur, les exports, la compatibilité IOS15 et les sorties sur équipement n'ont donc pas été exécutés ici. Le code est une proposition d'intégration révisable, pas une garantie de bon fonctionnement du dépôt complet. Les tests techniques de raccordement sont à faire par Codex; la validation des fichiers reste à l'équipe.

## 7. Références

- CIS Cisco IOS XE 17.x Benchmark v2.2.2 fourni (84 recommandations, pages imprimées dans la matrice), notamment pp. 41, 47, 49, 51, 74, 99, 101, 109, 111, 117, 120, 134, 147, 160–167.
- Cisco IOS XE 17, [Managing Configuration Files](https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/syst-mgmt/b-system-management/m_cm-config-files-0.html).
- Cisco IOS XE 17.9 [System Management Commands](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9600/software/release/17-9/command_reference/b_179_9600_cr/system_management_commands.html) (explication du mot-clé all; référence switch, pas qualification universelle des routeurs).
- Cisco [HTTP Services Command Reference](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/https/command/nm-https-cr-book/m_nm-https-cr-cl-sh.html) et [IOS XE 17 HTTPS configuration](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/https/configuration/xe-17/https-xe-17-book/HTTPS--HTTP_Server_and_Client_with_SSL_3-0.html).
- Cisco [Verify NTP Status with show ntp associations](https://www.cisco.com/c/en/us/support/docs/technical-details/220303-verify-ntp-status-with-the-show-ntp-asso.html).
- Cisco [Security Command Reference, show ip access-lists / show ip admission / show ip interface](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/security/s1/sec-s1-cr-book/sec-cr-s4.html).
- Cisco [IOS XE 17 terminal gateway interfaces](https://www.cisco.com/c/en/us/td/docs/cloud-systems-management/network-automation-and-management/terminal-services-gateways/sw-config/tg1100swcfg-xe-17-2-book/tg_slots.html).
- Cisco [IP Named ACLs, routeurs IOS XE](https://www.cisco.com/c/en/us/td/docs/routers/ios-xe/security-vpn/security-vpn/m_sec-acl-named.html).

Les références historiques documentent des formes CLI candidates et non la garantie de disponibilité sur chaque image IOS XE 17.
