# Phase 6 — Analyse des causes racines

## NTP — P0

### Chaîne observée

Le template `services/ntp.ttp` capture correctement :

- `NTPAuthKey.identifier` ;
- les intervalles `NTPTrustedKey.identifier/range_end` ;
- `NTPServer.key_id` et `association_type`.

`normalizer/domains/services.py` et `normalizer/common/ntp_trust.py` rejouent
correctement ajouts, suppressions et remplacements. La configuration minimale
6/6/7 produit donc fidèlement les identifiants 6, 6 et 7.

### Cause racine

`audit/cis.py` évalue les contrôles 2.3.1.1 à 2.3.1.4 séparément.
`cis_relations.ntp_server_keys()` vérifie uniquement qu'un identifiant est
associé à chaque serveur. Aucun composant ne joignait cet identifiant avec les
clés définies et les intervalles trusted-key.

Classification : `EVALUATOR_GAP`, mais hors prédicat CIS officiel. Correction :
diagnostic relationnel `NTP-REL-01`, sans modification des findings CIS.

## OSPF — P1

### Chaîne observée

Le normaliseur conserve deux faits indépendants :

- la clé MD5 locale dans `routing.interface_authentication[].authentication.keys` ;
- le mode local `none` dans `authentication.method` avec
  `mode_setting=configured`.

Le résolveur OSPF donne priorité au mode local explicite sur la politique MD5 de
l'area. Il hérite de l'area seulement lorsque le mode local est inconnu ou
retiré. La clé reste visible mais n'active pas l'authentification.

### Cause racine

La lacune suspectée n'est pas présente dans le code actuel : le moteur distingue
déjà `md5_key_declared` de `effective_authentication_mode`. Le résultat
reproduit PASS pour 3.3.2.1 et FAIL pour 3.3.2.2 avec `authentication null`.

Le risque réel était une régression future ou une lecture du seul fait « clé
présente ». Classification : aucune correction fonctionnelle ; tests positifs,
négatifs, multi-cibles, partiels, suppressions/réintroductions et permutations
ajoutés.

## ACL VTY nommées — P1

### Chaîne observée

Le parsing et la normalisation sont corrects : l'ACL nommée, sa famille, ses
entrées, la direction `in` et la référence VTY sont préservés. La jointure
`line_acls()` résout bien l'objet unique et non vide.

### Cause racine

Le NEEDS_REVIEW provient de la garde : toute référence non numérique demande une
qualification de train IOS. Le benchmark local et le command reference Cisco de
`access-class` décrivent un numéro d'ACL et avertissent que les commandes
acceptant des ACL numérotées n'acceptent pas toutes des ACL nommées.

Une configuration fournie n'atteste pas qu'un routeur l'a acceptée. Sans image
exacte ou preuve opérationnelle, transformer ce cas en PASS ou FAIL serait une
hypothèse. Classification : `PLATFORM_INFORMATION_MISSING` et
`NORMATIVE_AMBIGUITY`. Le NEEDS_REVIEW est conservé.

## Classification des REVIEW systématiques

| Contrôle | Classification | Justification |
|---|---|---|
| 1.1.5 | JUSTIFIED_REVIEW | Le running-config ne prouve pas l'inventaire physique universel des TTY. |
| 1.2.8 | JUSTIFIED_REVIEW | Même limite d'inventaire TTY ; le défaut 600 s ne prouve pas toutes les lignes physiques. |
| 1.5.10 | JUSTIFIED_REVIEW | Les utilisateurs SNMPv3 persistants ne sont pas tous exposés ; `show snmp user` est requis. |
| 3.1.2 | JUSTIFIED_REVIEW | Contrôle manuel fondé sur l'état d'interface observé. |
| 3.1.4 | PLATFORM_INFORMATION_MISSING | Le running-config ne classe pas les interfaces externes/à haut risque. |
| 3.2.1 | JUSTIFIED_REVIEW | Politique privée/externe manuelle et topologique. |
| 3.2.2 | JUSTIFIED_REVIEW | L'interface externe est une information de politique/topologie absente. |
| ACL VTY nommée | PLATFORM_INFORMATION_MISSING | Le train exact et l'acceptation effective de la syntaxe ne sont pas démontrés. |
| ACL SNMP 1.5.6 | NORMATIVE_AMBIGUITY | Le titre demande la création ; la rationale demande une restriction effective. |
| Timeout SSH absent | NORMATIVE_AMBIGUITY | Le catalogue local contient une tension 60/120 s ; aucun défaut n'est forcé. |

## Routage transversal

Les chemins RIP, BGP et EIGRP ont été inspectés dans les résolveurs et dans
`cis_routing`. Ils utilisent le même agrégateur « violation certaine avant
inconnu » et qualifient l'absence de cible. Les dix configurations originales
étant absentes, aucun verdict différentiel leur est attribué.
