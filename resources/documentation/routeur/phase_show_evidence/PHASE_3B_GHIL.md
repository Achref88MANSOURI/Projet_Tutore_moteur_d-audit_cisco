# Phase 3B — Corrections ciblées G/H/I/L

Base : `2a80593`, workspace propre au démarrage le 2026-11-29. Aucun sous-agent, commit, push ou changement du corpus indépendant.

## Causes confirmées localement

- G : le TTP extrait bien les deux ports de la ligne 108 ; le dictionnaire du normaliseur ne contient pas bootpc/bootps. L'ACE échoue, l'ACL référencée devient incomplète et la publication est refusée.
- H : la ligne 60 est extraite avec `options=echo-reply`, mais le contrat ne représente pas son type et le décodeur ne valide pas cette option. L'ACL référencée est donc refusée.
- L : `match ip dscp ef` n'a pas de règle TTP. VOICE est incomplet, la suppression se propage à WAN-QOS puis la référence d'interface bloque l'export.
- I : les lignes 90/91/93 demeurent UNRECOGNIZED sans qualification d'indépendance ; `relevant_gap()` bloque ainsi le résolveur du mot de passe. Les commandes portent sur filtrage/limite de préfixes, pas sur la sélection du mot de passe.

Avant correction, normalisation G/H/L reproduite en `IncompleteReferenceError`. Aucun mécanisme de blocage des objets ou de validation des références n'a été désactivé.

## Implémentation

- `normalizer/domains/acl.py` : bootpc → 68 et bootps → 67, noms BOOTP réservés à UDP dans une ACE, alias historiques conservés. Opérateur, arité, protocole et plages de ports restent validés ; PortMatch et TTP ACL inchangés.
- `schemas/router_contract_v1.py` et schéma JSON régénéré : icmp_type/icmp_code optionnels, StrictInt 0–255, omis si absents ; type requis pour un code, protocole ICMPv4 requis, incompatibilité avec ports/fragments. `echo-reply` représente uniquement le type 0 ; aucun code 0 implicite.
- Décodeur ACL : liste fermée des noms ICMPv4 documentés et formes numériques type/code, avec options log/log-input/time-range/established/fragments strictes. Suffixe inconnu ou combinaison invalide rejetés. `parser/validation.py` laisse options non qualifié jusqu'au décodage complet dans le normaliseur, y compris log seul.
- Suppression d'ACE : comparaison du prédicat décodé complet (ports, type/code, flags), indépendante du numéro de séquence ; reprojection des bindings des survivantes. Seules les ACE effectivement supprimées, antérieurement complètes, restent dans l'historique appliqué. Les ACE inconnues ne deviennent pas complètes ; le contrôle de publication demeure inchangé.
- `templates/cisco_ios/advanced/qos.ttp` : règle source-numbered advanced_qos_match_dscp_ipv4. `templates/rule_metadata.json` : scope root:class-map ; `parser/run_ttp.py` exige aussi le parent immédiat. `normalizer/domains/qos.py` projette dscp/ef/ipv4 en réutilisant le dispatcher advanced_qos et la validation DSCP existants. Aucun changement du contrat QoS ou de match dscp historique.
- `parser/routing_coverage.py` : formes exactes neighbor … prefix-list NAME in/out et maximum-prefix MAX THRESHOLD restart MINUTES. Voisin/groupe déjà identifié, ASN du processus valide, contexte direct ou address-family reconnue, opérandes bornés et suffixe intégral. MAX qualifié dans le domaine positif 32 bits signé ; seuil 1–100 et délai 1–65535. Les commandes plus larges restent prudentes. Les diagnostics UNRECOGNIZED sont conservés ; `routing_common.relevant_gap()` et le résolveur BGP existants ne changent pas.

Le catalogue historique de couverture des 20 configurations n'est pas recalculé : ce corpus n'a pas été rejoué. Les nouvelles captures sont découvertes par le registre TTP vivant et portent la qualification standard, vérifiée dans les tests ciblés. Aucune statistique historique n'est inventée.

## Sources constructeur utilisées

- [Cisco IOS — access-list (IP extended)](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/security/a1/sec-a1-cr-book/sec-cr-a2.html) : noms UDP, syntaxe ICMP type/code, noms de messages et restrictions fragments.
- [IANA — ICMP Parameters](https://www.iana.org/assignments/icmp-parameters/) : correspondances numériques des noms ICMPv4. Les anciens noms documentés ne constituent pas une recommandation d'utilisation de protocoles dépréciés.
- [Cisco IOS — neighbor maximum-prefix / neighbor prefix-list](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/iproute_bgp/command/irg-cr-book/bgp-m1.html) : syntaxe exacte, contexte et opérandes seuil/restart. Le sous-domaine qualifié reste conservateur lorsque les limites dépendent de la plateforme.
- [Cisco — Troubleshooting TCP/IP](https://www.cisco.com/en/US/docs/internetworking/troubleshooting/guide/tr1907.html) : exemple BOOTP avec UDP 68/67.

## Vérification technique limitée

Corpus lu uniquement : `C:\Users\achre\Downloads\PHASE3_VALIDATION_G_L_V2_AUTOMATISE\PHASE3_VALIDATION_G_L_V2\LAB-{G,H,I,L}\running-config.cfg`. Oracles et autres LAB/variantes non exécutés et non modifiés. Les tests du dépôt peuvent utiliser PHASE3B_CORPUS si ce répertoire change ; ils signalent un skip si le corpus est absent.

Tests : `tests/test_phase3b_targeted.py` — alias/opérateurs historiques, ICMP strict et suppression type/code, provenance, DSCP et contexte direct, politiques BGP et inconnues/auth/héritage, objets/références des quatre LAB, schéma publié, HTTP/worker et périmètres 88/89.

```powershell
.\.venv\Scripts\python.exe -m pytest -q --tb=short tests/test_phase3b_targeted.py tests/test_ios_evidence.py::test_contract_schema_matches_public_file
# 24 passed, 28.03 s.
.\.venv\Scripts\python.exe -m pytest -q --tb=short tests/test_phase3b_targeted.py -k 'icmp_decodes or icmp_unknown_invalid or failed_acl_options'
# 8 passed, 15 deselected, 2.48 s, après préservation des identités time-range historiques.
.\.venv\Scripts\python.exe -m pytest -q --tb=short tests/test_operational_snmp.py::test_communities_groups_acl_and_notifications tests/test_operational_tty.py::test_timeout_witness_and_conflict
# 2 passed, 6.57 s.
.\.venv\Scripts\python.exe -m pytest -q --tb=short tests/test_phase3b_targeted.py::test_corpus_bgp_missing_password_is_fail_applicable
# 1 passed, 4.93 s, avec vérification explicite de l'activation et du secret absent de 198.51.100.1.
.\.venv\Scripts\python.exe -m compileall -q normalizer/domains/acl.py normalizer/domains/qos.py parser/routing_coverage.py parser/run_ttp.py parser/validation.py schemas/router_contract_v1.py tests/test_phase3b_targeted.py
git diff --check
# Réussis ; imports des composants réalisés par les tests, aucun nouvel import manquant.
```

Le parcours HTTP utilise un serveur éphémère et le worker réel sur LAB-L dans les deux modes : HTTP 200, JSON strictement validé, VOICE conservé, exports de 88/89 résultats. Les tests de provenance vérifient la cohérence scellée des documents G/H/L et les lignes sources originales après suppression d'ACE. Les cas négatifs maintiennent le refus de publier une référence à une ACL/QoS incomplète. La valeur SYNTHETIC_SECRET du test BGP ne traverse pas la sérialisation.

Attendus vérifiés ponctuellement : STUDENT-IN conserve cinq ACE et son association, ports eq 68 / eq 67 ; INTERNET-IN conserve quatre ACE dont echo-reply sans code inventé ; VOICE/WAN-QOS, priority percent 20, fair-queue et service-policy output conservés ; LAB-I 3.3.4.1 → FAIL / APPLICABLE avec diagnostics maintenus.

## Limites et reprise

Décodeur de noms ICMPv4 uniquement ; aucune extrapolation des noms vers ICMPv6. Variantes BGP non qualifiées, contexte inconnu, voisin non établi, voisins dynamiques, héritage/authentification ou suffixes inconnus conservent les lacunes prudentes. Aucune extension à d'autres domaines. Revue indépendante complète et campagne V2 à effectuer par l'équipe.

Pour une vérification manuelle, redémarrer le serveur après le changement du contrat, importer séparément G/H/L et constater les objets/références conservés ; importer I et vérifier 3.3.4.1 FAIL / APPLICABLE. Contrôler les exports actualisés, 88 en configuration seule et 89 en enrichi. Aucun ancien parent HTTP ne doit rester chargé avec un schéma obsolète. Phase 4 non commencée.
