# J13.2 — corrections et décisions

Référence avant correction : main `1712ffc7aeaf8ddc98de827650a086b76a7dce62`.
Les configurations et attentes de `Junos_6_tests/` et les résultats J13.1 sont conservés.

| Défaut | Correction ciblée | Preuve de régression |
|---|---|---|
| J13-001, P0 : valeur secrète réutilisée hors chemin sensible | `privacy.ExportPolicy` découvre les rôles après projection/expansion. La sérialisation de `JunosConfiguration`, les preuves et le DTO final utilisent cette politique. L'identité interne reste disponible pour qualification et évaluation. | LAB-06 : 21 → 0 occurrences dans la réponse réelle, avant toute écriture du harnais; tests hostname/description/bannière, courts/longs/spéciaux, plusieurs catégories, CLI/HTTP/JSON/HTML/ZIP. |
| Même cause : ancêtre nommé ntp, clé IKE typée, versions/listes/groupes/commandes inconnues | Rôles de données distincts des mots structurels, ancêtre NTP contigu, traitement ascii-text/hexadecimal, protection des métadonnées et omission du texte des commandes non supportées. | Cas synthétiques indépendants dans `test_juniper_consolidation.py`; revue intermédiaire `privacy_review.md`, corrigée ensuite. |
| Alias récupérables par dictionnaire | Communautés, comptes et URI utilisent HMAC-SHA256 avec clé aléatoire éphémère, sans stockage Git. Alias d'un compte réutilisant un credential corrélé à l'alias public de ce credential. | Empreinte SHA non salée absente, alias cohérents, corrélation opérationnelle préalable au masquage. |
| J13-002, P1 : enveloppes XML non consommables | `projection.canonicalize` projette seulement contents sous syslog host/file et client-address-list sous snmp/client-list. Les déclarations natives restent disponibles; faits avec native_path, positions littérales et lignes physiques. | Triplets SET/hiérarchique/XML; 6.12.1–6, 5.3/5.4; LAB-06 compte un seul hôte qualifiant. |
| Même cause : input/filter-name | Projection limitée à interfaces/unité/famille inet ou inet6/filter/input ou output. Une autre forme inconnue produit une issue; 3.10 qualifie la référence avant résolution. | Deuxième triplet, filtre défini/attaché, instances et logical system; shared-name inconnu reste NEEDS_REVIEW. |
| Faux inventaire complet XML | Refus de rpc-error, erreur de réponse externe, configuration vide et identités name multiples. | Reproductions minimales et adversaires QA; aucune absence autorisée par une réponse rejetée. |
| J13-003 et Finger : portée statique confondue avec listener | 6.10.6/8/9 suivent la procédure d'absence de directive active. PASS uniquement sur absence qualifiée, sans déclaration d'écoute réelle. `_listener_state` reste inchangé pour les autres usages. | Actif/inactif, groupe appliqué/non appliqué, candidate/partial, héritage inconnu, bannière, observation non supportée. |
| Syslog : exclusions/filtres/destinations internes comptés | Sélecteurs qualifiés, facility none exclue, filtres match/match-strings non comptés, conflits positifs ambigus en revue. Identités IP canoniques, hôtes locaux/réservés écartés. La priorité locale sur une facility héritée est résolue. | Quorum 1/2, exclusions actives/inactives/héritées, doublons IPv6, inventaire incomplet et faux PASS initial reproduit par spécialiste. |
| Syslog messages : profil usine pris pour preuve active | 6.12.6 requiert les sélecteurs actifs de la procédure CIS; une version qualifiée seule n'établit pas le contenu de messages. | Cas indépendant; comparaison enrichie avant/après des scénarios historiques. |

## Consolidation sémantique

`semantics.bgp_peers` mutualise Neighbor → Group → Protocol et le repli explicite
de l'AS local. La normalisation matérialise `effective_bgp` : identité, portée,
paramètres, provenance et degré de résolution; l'audit réutilise ce même résolveur.
Les valeurs nulles restent inconnues. RESOLVED décrit la qualification de
l'inventaire/activation/authentification/multihop; un AS ou type nul reste inconnu,
sans valeur inventée. Les identités restent séparées par logical system/instance.

`common_projection.project_common` renseigne les VRF globales, routes à next-hop IP
simple et processus BGP représentables avec AS local explicite. Les logical systems,
next hops qualifiés et politiques Junos restent natifs. security/nat/vpn/qos/mpls/
multicast/pki n'ont pas reçu de faux équivalent Cisco. RouterContractV1 est inchangé.

6.7.3 reste **partiellement automatisé** : absence décisive évaluée; boot-server
présent en revue faute de preuve temporelle qualifiée. Un show NTP courant, un
hostname déclaré ou un JSON de faits ne prouvent ni DNS/OOB au boot ni indépendance
d'un tunnel ou protocole indisponible à l'amorçage. Le catalogue expose cette limite
sans modifier la classification normative Automated du CIS.

## Attentes historiques corrigées ouvertement

Trois cas de `test_juniper_audit_independent.py` ont été alignés sur les procédures
CIS pp.427–434 : absence committed complète → PASS statique, directive active
telnet/ftp avec sous-feuille synthétique disable → FAIL statique. Le test Telnet
est renommé pour décrire cette portée. Les conditions candidate/partial et DHCP
restent indépendantes. Il ne s'agit pas d'une assertion de port fermé.

`test_juniper_scenarios.py` garde le JSON J12 original et applique des transitions
normatives explicites à ses totaux diagnostiques. Les 1 246 couples de sept
transactions historiques sont comparés par identité dans
`scenario_non_regression.json`; seules les transitions documentées sont admises.
Aucune attente des 85 annotations J13.1 n'a été changée.

Sources et limites de version : [revue normative](normative_review.md),
[revue XML](xml_scope_review.md). Les revues intermédiaires sont conservées,
sans présenter leurs constats antérieurs aux corrections comme l'état final.
