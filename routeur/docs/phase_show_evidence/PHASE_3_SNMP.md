# Phase 3 — Implémentation SNMP et qualification limitée

Travail du 2026-11-29, sur `f8b95aa` avec corrections locales 2B/2D préservées.
Ce document décrit l'implémentation et ses vérifications techniques ; il ne constitue pas la validation indépendante de la Phase 3.

## Sources consultées

- Benchmark local : `C:\Users\achre\Downloads\CIS_Cisco_IOS_15_Benchmark_v4.1.1_ARCHIVE(3).pdf`, pages PDF 70 à 89, procédures SNMP des pages imprimées 69 à 88 uniquement. AES128 minimum confirmé pour 1.5.10 ; 1.5.1 conditionnel à l'absence de besoin métier. Le PDF cite `show snmp community` pour le message d'agent désactivé ; l'adaptateur utilise `show snmp`, explicitement documenté par Cisco pour ce même état.
- [Cisco IOS SNMP Support Command Reference](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/snmp/command/nm-snmp-cr-book/nm-snmp-cr-s1.html), exemples des six commandes. Les utilisateurs homonymes sur des moteurs différents sont explicitement documentés.
- [Cisco — Configure SNMP Community Strings](https://www.cisco.com/c/en/us/support/docs/ip/simple-network-management-protocol-snmp/7282-12.html), réponse négative `%SNMP agent not enabled` et activation par communauté.
- [Cisco — Secure Simple Network Management Protocol](https://www.cisco.com/c/en/us/support/docs/ip/simple-network-management-protocol-snmp/20370-snmpsecurity-20370.html), exemples AES256, `Group-name` et modèle `v3 priv`.
- [Cisco — Configure SNMPv3 Trap on Cisco cEdge Router](https://www.cisco.com/c/en/us/support/docs/routers/sd-wan/215989-snmpv3-trap-configuration-example-on-cis.pdf), variante de groupe avec `contextname`. Source de format uniquement, sans transposer son benchmark IOS-XE à IOS 15.

## Formats et limites

| Commande | Format reconnu et preuve | Limites explicites |
|---|---|---|
| `show snmp user` | Blocs User name / Engine ID / storage-type / auth / privacy / groupe ; Group-name ou Group name, casse indifférente, Rowstatus séparé ou active inline, ACL inline | Identité (pseudonyme, Engine ID). AES128/192/256, DES, 3DES, NONE et UNKNOWN distincts. Champ manquant ou label inconnu bloque l'exhaustivité ; doublon d'identité ou de champ rejette la capture. Aucun filtre implicite des moteurs distants. |
| `show snmp engineID` | Identifiant local puis en-tête Remote Engine ID / IP-addr / Port et lignes de moteurs | En-tête distant nécessaire à l'exhaustivité ; moteur local seul reste partiel. Requis conditionnellement pour corréler des homonymes ou des utilisateurs configurés distants. |
| `show snmp community` | Blocs Community name / Index / SecurityName / storage-type avec état et ACL facultative | Seules catégories public/private/other conservées ; aucune chaîne, index ou SecurityName exportés. Read-only de storage-type ne prouve jamais RO. ACL omise = inconnue, pas absente. |
| `show snmp group` | Blocs groupname / security model, contexte, vues, état, ACL | Identité (groupe, modèle, contexte), pas de fusion des homonymes. Valeurs de noms/vues/contexte pseudonymisées. Une vue manquante ou un niveau v3 inconnu bloque l'exhaustivité. |
| `show snmp host` | Notification host / udp-port / type, user / security model, traps | Communauté de destination jamais conservée ; pseudonyme utilisateur seulement pour v3. Identité absente ne prouve pas une destination qualifiée. Formats VRF ou autres colonnes non qualifiés : pas de PASS déduit. |
| `show snmp` | Message exact d'agent désactivé ; forme statistique avec Chassis, compteurs input/output et état SNMP logging | Un compteur isolé ne qualifie pas l'agent. Les valeurs des compteurs ne prouvent jamais un usage métier. |

Les adaptateurs utilisent un lecteur Python commun des champs nommés, avec validation stricte des blocs, plutôt que d'introduire des templates permissifs pour ces formats. TTP et RouterContractV1 restent inchangés. Les structures fermées sont validées dans OperationalEvidenceV1, scellées par la transaction existante et relues par EffectiveConfiguration. Une sortie vide, filtrée, paginée ou non reconnue ne constitue jamais un inventaire vide qualifié.

## Prédicats enrichis

- 1.5.10 : violation indépendante explicite avant les inconnues ; contradictions config/show sur un même utilisateur → REVIEW, sauf autre violation indépendante. PASS exige inventaire utilisateur complet déclaré et qualifié, AES pour tous les moteurs pertinents, couverture configurée et identités cohérentes. Agent désactivé sans cible v3 configurée contradictoire → N/A ; aucune suppression des utilisateurs persistants n'est affirmée.
- 1.5.1 : besoin non requis + agent désactivé → PASS, actif → FAIL, inconnu → REVIEW ; besoin requis → N/A ; besoin inconnu → REVIEW même si l'agent est désactivé. Une contradiction d'état config/show reste REVIEW.
- 1.5.2/1.5.3 : témoin interdit explicite ou inventaire opérationnel qualifié, afin de couvrir les communautés implicites. Absence dans running-config seule ne donne plus PASS en mode enrichi ; mode historique inchangé.
- 1.5.5/1.5.6 : associations observées et définitions ACL existantes corrélées, sans accepter une ACL NAT/VTY comme association SNMP. Une ACL omise dans un show reste inconnue. La politique des adresses autorisées n'est pas certifiée.
- 1.5.7 : besoin de notifications déclaré séparément, destination configurée ou opérationnelle qualifiée ; pas d'affirmation sur autorisation métier, joignabilité ou livraison. Besoin inconnu → REVIEW, non requis → N/A.
- 1.5.9 : modèles, contextes et niveaux de groupe observés ; groupe priv ne remplace jamais la preuve d'algorithme utilisateur.
- 1.5.4 et 1.5.8 : permissions RW et commandes d'activation des traps restent des prédicats de configuration ; seul l'état technique de l'agent peut compléter l'applicabilité. Aucun bitmap de traps n'est traduit en commandes configurées.

## Intégration et vérifications

- Mode historique : 88 contrôles, 85 automatiques et 3 manuels. Mode enrichi : 89, 86 automatiques et 3 manuels. RSA 2.1.1.1.3 reste exclu ; catalogue normatif inchangé.
- Périmètre enrichi identifié dans le rapport et vérifié par le parent HTTP ; exports historiques dérivés du rapport courant. Les faits opérationnels restent disponibles dans la réponse détaillée, pas dans l'export JSON réduit.
- Interface existante : deux sélecteurs oui/non/inconnu, besoins structurés dynamiques, captures conservées et contexte réinitialisé au changement de configuration/famille.
- Vérifications techniques terminées, commandes ci-dessous. Source et fixtures de format documentaires ; mutations négatives synthétiques. Aucun verdict d'une campagne indépendante n'est anticipé.

```powershell
.\.venv\Scripts\python.exe -m pytest -q --tb=short tests/test_operational_snmp.py tests/test_ui_enriched.py
# 34 réussites, 60,95 s (avant le dernier test de garde-fou ACL).
.\.venv\Scripts\python.exe -m pytest -q --tb=short tests/test_operational_snmp.py -k 'observed_acl_does_not or implicit_community_inventory'
# 2 réussites, 31 désélectionnés, 5,48 s, après le dernier garde-fou.
.\.venv\Scripts\python.exe -m pytest -q --tb=short tests/test_operational_snmp.py::test_http_worker_initial_enrichment_exports_and_scope
# 1 réussite, 13,80 s, revalidation du parcours HTTP final.
.\.venv\Scripts\python.exe -m pytest -q --tb=short tests/test_operational_tty.py -k 'detail_uses_exec_column or blank_timeout_column or absence_partial_inventory'
# 6 réussites, 7 désélectionnés, 4,55 s.
```

Compilation ciblée de tous les fichiers Python modifiés et imports réussis ; `git diff --check` réussi. Scripts ponctuels : deux configurations synthétiques comparées intégralement à l'évaluateur CIS de HEAD exécuté en mémoire avec le même contexte scellé → rapports configuration_only identiques (88 résultats, profils, scope). Témoins C3/C7 après intégration SNMP → REVIEW / LINE_ID_MISMATCH ou CONFLICTING_LINE_TYPE, capture sans faits invalides, réponse JSON strictement validée ; besoin `show line 2` / 1.2.8 conservé. Le parcours HTTP vérifie 88/89, comptes 85/86 automatiques et 3 manuels, captures renvoyées lors de l'analyse suivante, export actualisé, confidentialité et validation Pydantic parent/worker. Le harnais UI vérifie les deux déclarations métier et leur remise à zéro. Les tests de scellement rejettent une projection modifiée et un contexte de configuration réimporté depuis JSON.

## Procédure manuelle et suites

1. Redémarrer le serveur après les changements Python/schémas : `.\.venv\Scripts\python.exe webapp.py` (ne pas conserver un ancien parent HTTP, incident 2C connu).
2. Importer une configuration IOS, analyser, vérifier 89 contrôles et les besoins SNMP. Déclarer séparément SNMP requis et notifications requises ; relancer.
3. Importer les TXT demandés, déclarer leur complétude uniquement si elle est connue et conserver les captures précédentes lors des analyses suivantes. Vérifier le besoin conditionnel engineID si applicable.
4. Vérifier AES complet, DES, privacy manquant, sortie vide, capture rejetée et contradiction. Les fichiers sont des captures manuelles dont origine et fraîcheur ne sont pas authentifiées.
5. Exporter les résultats actualisés en JSON/CSV/HTML ; vérifier le contrôle 1.5.1, les 89 résultats et l'absence de valeurs de communautés/credentials. Un appel API configuration_only doit toujours produire 88 contrôles.

Corpus : exemples documentaires et mutations synthétiques uniquement ; aucune capture réelle IOS 15 nouvellement qualifiée. Rendu visuel et sélecteur natif non automatisés. Les anciens tests d'infrastructure Phase 1 qui attendent un adaptateur SNMP absent ou l'égalité intégrale des deux modes sont historiques et n'ont pas été rejoués. Pas de campagne exhaustive SNMP/ABC/DE/528, pas de Phase 4. Validation indépendante à réaliser par l'équipe.
