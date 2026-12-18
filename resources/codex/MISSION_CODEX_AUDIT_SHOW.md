# Mission Codex — Audit CIS IOS 15 enrichi par les commandes show

## 0. Mission et règles de travail

Agis comme ingénieur Python senior spécialisé Cisco IOS, parsing CLI, sécurité réseau et audit CIS. Implémente par phases une extension du moteur existant permettant d'importer les sorties de commandes `show` après un premier audit du running-config. Le résultat doit être reproductible, testable et conservateur face aux données inconnues.

Workspace principal Windows : `C:\Users\achre\tutoré\network-config-normalizer-ttp`.
Dépôt : https://github.com/Achref88MANSOURI/Projet_Tutore_moteur_d-audit_cisco
Référence d'architecture inspectée : commit `ba1eb086628c711e9dedeea01f546eadce8de364` (27 novembre 2026). Cette référence est antérieure aux corrections locales LAB-E/LAB-F : le workspace courant fait foi. Ne pas revenir à cet ancien commit.

Avant modification : lire les éventuelles instructions AGENTS.md, vérifier `git status`, `git log -1`, l'organisation effective, les tests et dépendances. Préserver le travail local non commité. Ne pas écraser les fixtures ni leurs oracles. Ne pas effectuer de reset, push forcé ou modification de dépôt tiers. Ne pas inventer de résultats ni modifier les attentes pour faire passer les tests. Exécuter les phases dans l'ordre ; valider chaque phase avant la suivante. Si une hypothèse normative ou une syntaxe ne peut être qualifiée, documenter et conserver NEEDS_REVIEW plutôt que contourner la difficulté.

## 1. Périmètre et baseline

Référentiel : CIS Cisco IOS 15 Benchmark v4.1.1 ARCHIVE, niveaux 1 + 2. Le PDF de référence et les configurations originales doivent être retrouvés dans les ressources du projet ; ne pas supposer leur emplacement. Les six scénarios synthétiques et leurs exports se trouvent dans `test/` selon l'organisation actuelle. Ils ne constituent pas des captures opérationnelles réelles.

| LAB | PASS | FAIL | NEEDS_REVIEW | NOT_APPLICABLE | Total |
|---|---:|---:|---:|---:|---:|
| A — CIS-HARDENED | 71 | 0 | 8 | 9 | 88 |
| B — CIS-WEAK | 2 | 64 | 10 | 12 | 88 |
| C — CIS-MIXED | 54 | 23 | 8 | 3 | 88 |
| D — OPS-VRF | 61 | 3 | 7 | 17 | 88 |
| E — TRANSIT-HUB | 70 | 10 | 7 | 1 | 88 |
| F — BRANCH-VPN | 44 | 18 | 8 | 18 | 88 |

Les 528 verdicts et applicabilités des exports validés doivent être comparés individuellement, pas uniquement par totaux. Vérifier également les diagnostics NTP et les JSON normalisés si disponibles. Identifier sans ambiguïté les derniers exports par contenu et date, pas par suffixe de fichier. Signaler toute différence avant de poursuivre.

Périmètres explicites :
- `configuration_only` : comportement actuel, 88 contrôles éligibles dont 85 automatiques et 3 manuels ; 1.5.1 et 2.1.1.1.3 exclus.
- `enriched` : cible finale de 90 contrôles éligibles dont 87 automatiques et 3 manuels, lorsque les deux évaluateurs supplémentaires sont implémentés. Avant cela, annoncer le périmètre réellement disponible. L'absence d'une capture dans ce mode ne justifie ni PASS ni N/A.
- IOS XE 17 : anticiper la réutilisation des parsers mais ne pas appliquer automatiquement le benchmark IOS 15 à XE 17.
- Hors périmètre : connexion SSH automatique, NETCONF/RESTCONF, import groupé de sessions CLI, refonte graphique, refonte générale de la traçabilité existante, nouveaux contrôles VPN/DHCP, correction automatique des routeurs. La provenance minimale des nouvelles preuves est toutefois obligatoire.

## 2. Architecture imposée

Conserver les deux flux indépendants :

```text
running-config -> parser TTP actuel -> RouterContractV1 + ConfigurationEvidence
show outputs   -> parsers par commande -> OperationalEvidenceV1
security_context (déclarations explicites de l'auditeur)
                         |
                         v
           EffectiveConfiguration / résolution des relations
                         |
                         v
           audit_cis_normalized -> AuditReport
```

Ne pas concaténer les CLI, ne pas fusionner par écrasement des JSON, ne pas parser de CLI brute dans `audit/`. Ne pas réimplémenter les mêmes règles dans un deuxième moteur. `audit/engine.py:audit_normalized` correspond aux contrôles historiques ; le point d'entrée CIS est `audit/cis.py:audit_cis_normalized`.

Points d'intégration observés dans le commit de référence (vérifier leur équivalent local) :
- `cis_operation.py`: `analyze`, `_audit_live_result`, orchestration et scellement des faits.
- `web_analysis.py`: `AnalysisRequest`, `AnalysisResponse`, `analyze_request`, `validate_public_response` ; transaction worker isolée, validation stricte, compteurs aujourd'hui fixés à 51 L1 + 37 L2.
- `webapp.py`, `web_analysis_limits.py`: transport HTTP et quotas ; inspecter avant adaptation.
- `audit/configuration_facts.py`: `ConfigurationEvidence`, `FamilyCoverage`, HMAC interne, expiration 300 s ; ne pas affaiblir ce mécanisme.
- `audit/resolvers/effective_configuration.py`: `EffectiveConfiguration.build`, `qualifies`, résolution de valeurs et complétude.
- `audit/cis.py`: registre, garde des faits manquants, dispatch, construction des findings, exclusions.
- `audit/rules/cis_scope.py`: garde TTY qui dégrade actuellement un PASS en REVIEW faute d'inventaire.
- `audit/rules/cis_level2_remaining.py`: SNMPv3, uRPF ; `cis_relations.py`: ACL, SNMP.
- `audit/catalog/execution_scope.py`, `configuration_only_scope.json`, `audit/models.py`: périmètre et DTO. Ne pas falsifier le catalogue ni les métadonnées du benchmark.
- `web/index.html`: appel POST `/api/analyze`, affichage et exports. `export_audit_report` produit un JSON simplifié : préserver ses champs historiques en mode initial.

Réévaluation : renvoyer la configuration brute originale et les captures brutes au worker, reconstruire les preuves dans la même transaction. Ne pas accepter de JSON opérationnel fourni par le client comme preuve qualifiée, ni réhydrater les HMAC exportés. Ne pas stocker durablement la CLI brute par défaut. Un HMAC atteste l'intégrité interne, pas l'authenticité du routeur ni la fraîcheur des captures.

## 3. Phase 1 — Infrastructure des preuves complémentaires

Créer un package dédié (noms indicatifs à adapter) `show_parsers/` avec registre de commandes autorisées, validation commune, parsers, modèles intermédiaires et normalisation. Créer `schemas/operational_evidence_v1.py` et un contexte métier indépendant. Utiliser Pydantic strict, collections bornées, enums, validation des identités. Ne pas modifier RouterContractV1 pour y injecter de l'état opérationnel.

Proposer un contrat de requête additif :

```json
{
  "configuration": "...",
  "os_family": "ios",
  "input_completeness": "complete",
  "audit_mode": "enriched",
  "show_outputs": [
    {"command": "show line", "output": "...", "declared_completeness": "complete", "collected_at": null},
    {"command": "show line 2", "output": "...", "declared_completeness": "complete", "collected_at": null}
  ],
  "security_context": {"snmp_required": null, "snmp_notifications_required": null, "high_risk_interfaces": null, "external_interfaces": null}
}
```

La commande et ses arguments sont des identifiants validés, jamais des instructions shell. Aucun accès réseau nécessaire. Champs nouveaux facultatifs, défauts compatibles avec les appels existants. Ne pas imposer ce contrat exact si une alternative mieux adaptée au code est justifiée.

Chaque capture normalisée contient : identifiant, commande canonique et arguments, portée (globale/interface/ligne/VRF), métadonnées de collecte déclarées, parser/version, résultat de parsing, couverture par champ pertinent, complétude déclarée et qualifiée séparément, diagnostic non sensible, données typées. Distinguer `SUCCESS`, `EMPTY_CONFIRMED`, `PARTIAL`, `UNSUPPORTED`, `INVALID` ; un parsing réussi n'est pas une preuve de complétude. Une capture vide ne signifie jamais automatiquement inventaire vide. Absence explicite, inconnu, false et zéro ne sont pas interchangeables.

Prétraitement commun : BOM, CRLF, séquences terminal autorisées, prompt/echo éventuels, erreurs CLI, pagination `--More--`, lignes tronquées, filtres `| include`/`section`, sortie d'une autre commande, taille maximale. Ne pas supprimer les indices de troncature. Ne pas qualifier un inventaire global à partir d'une sortie ciblée. Ne pas ignorer silencieusement les champs critiques non reconnus. Détecter les doublons et conflits. Corréler identité et temporalité avec les métadonnées réellement présentes ; une identité absente reste non vérifiée. Une capture manuelle peut être falsifiée : afficher cette limite.

Protéger les faits opérationnels via un objet interne lié au document normalisé et à l'opération, avec validation côté serveur. Conserver les sources de configuration et opérationnelles indépendamment. Adapter les pointeurs de preuves avec un identifiant de source/capture et validation de la valeur correspondante. Ne pas fabriquer de pointeurs dans RouterContractV1 pour des faits qui n'y figurent pas. Maintenir la traçabilité existante sans la refondre.

Ajouter des besoins structurés aux résultats détaillés (`reason_code`, commande, arguments, champs/contextes requis, contrôles concernés). Ne pas déduire les besoins depuis les phrases anglaises du rapport. Distinguer besoin de capture, besoin de contexte, contrôle manuel, ambiguïté normative, erreur interne. Dédupliquer les commandes et prévoir les besoins conditionnels.

## 4. Phase 2 — Qualification de plateforme et TTY

### 4.1 show version

Choix : évaluer le template NTC `cisco_ios_show_version.textfsm` et ses tests ; réutiliser TextFSM seulement si les champs et variantes nécessaires sont couverts. Sinon parser Python ciblé. Ne pas ajouter l'ensemble de Genie comme dépendance. Exemple abrégé :

```text
Cisco IOS Software, C1900 Software (...), Version 15.4(3)M8, RELEASE SOFTWARE (fc2)
Router uptime is ...
System image file is "flash:..."
Cisco CISCO1921/K9 ...
```

Normaliser version complète, famille, modèle, image et hostname lorsque présents. Distinguer version IOSd et version IOS XE. Les serials ne sont pas nécessaires dans les exports publics. Une version `15.4` ne qualifie pas automatiquement le train M/T. Les contrôles 1.2.4/1.2.5 sur ACL VTY nommées ne doivent être résolus que si une référence de compatibilité applicable à la plateforme/version est vérifiée. Ne pas supposer que toute version IOS 15 supporte la même syntaxe.

### 4.2 show line et show line <number>

Parser Python tabulaire + lecteur de blocs/machine à états, expressions régulières ancrées. Formats indicatifs à confirmer sur exemples Cisco et fixtures réelles :

```text
   Tty Typ     Tx/Rx    A Modem Roty AccO AccI Uses
*    0 CTY              -    -    -    -    -    0
     1 AUX    9600/9600 -    -    -    -    -    0
     2 TTY    9600/9600 -    -    -    -    -    0
     3 VTY              -    -    -    -    -    0
```

Reconnaître les variantes avec colonne `Line`, identifiants absolus et relatifs, marqueurs de session et types CTY/AUX/TTY/VTY ; ne pas confondre identifiants. Préserver les types inconnus. Détails :

```text
Line 2, Location: "", Type: ""
...
Timeouts:  Idle EXEC   Idle Session ...
           00:05:00    never
```

Associer les colonnes à l'en-tête et non à un offset arbitraire. Convertir le délai Idle EXEC en secondes, `never` = désactivé lorsque la syntaxe est confirmée. Vérifier que l'identifiant du bloc correspond à l'argument de commande. Les délais Idle Session et autres timers ne sont pas le délai EXEC.

Normaliser `absolute_id`, `relative_id` si démontré, `line_type`, `idle_exec_timeout_seconds`, `timeout_state`, `scope` et présence des champs. Corréler `line 2`, `line tty ...`, plages numériques et VTY avec les identifiants corrects ; ne pas deviner la correspondance entre VTY relative et numéro absolu.

Audit 1.1.5 : identifier toutes les TTY puis vérifier les associations AAA requises et la résolution des méthodes via le moteur existant. Une sortie show line ne prouve pas l'authentification. Audit 1.2.8 : vérifier le timeout de chaque TTY, 1–600 s ; zéro/never ou >600 s = FAIL. Conflit config/show = signaler et ne pas conclure à la conformité. Inventaire TTY complet sans TTY = N/A si l'applicabilité le permet. Modifier la garde de `cis_scope.py` uniquement lorsque l'inventaire et les propriétés concernées sont qualifiés. Garder les exigences littérales de configuration distinctes de l'état effectif.

Tests : absence de TTY, TTY numérique, plusieurs TTY, une seule non conforme, inventaire partiel, timeout 600/601/0/never, mauvais identifiant, variantes de colonnes, AAA none, association inexistante, conflit entre captures.

## 5. Phase 3 — SNMPv3, ACL et usage SNMP

### 5.1 show snmp user (priorité haute)

Parser Python nom-valeur par bloc, détection des limites et des champs dupliqués. Le template NTC inspecté attend `Group-name` et `Privacy Protocol` et ne prévoit pas toutes les variantes `Group name`, `Privacy protocol`, `Rowstatus` ; ne pas l'utiliser sans adaptation et tests.

```text
User name: monitoring
Engine ID: ...
storage-type: nonvolatile active
Authentication Protocol: SHA
Privacy Protocol: AES256
Group-name: NMS-GROUP
```

Variante : `storage-type: nonvolatile`, `Rowstatus: active`, `Privacy protocol: AES128`, `Group name: ...`, `active access-list: ...` ou ACL en fin de ligne. Vérifier les formes exactes dans les références Cisco. Normaliser pseudonyme/identifiant utilisateur, Engine ID, groupe, algorithmes auth/privacy, taille AES, état de ligne, ACL et état de présence. Identité au minimum (utilisateur, Engine ID), sans écrasement des homonymes. Ne pas exporter les secrets. Normaliser AES128/192/256, DES/3DES, absence explicite et inconnu séparément. Ne jamais traiter un champ privacy non extrait comme un `None` explicitement observé.

`show snmp engineID` (conditionnel) : distinguer Engine ID local et moteurs distants ; parser Python valeur + tableau. Ne pas écarter les utilisateurs distants sans justification de périmètre.

Audit 1.5.10 (CIS p.87, confirmer la pagination du PDF) : enrichir `snmpv3_user_aes` dans `cis_level2_remaining.py`. Tout utilisateur pertinent explicitement non conforme => FAIL ; tous conformes et inventaire qualifié => PASS ; aucun utilisateur avec absence qualifiée et applicability démontrée => N/A ; inconnu => REVIEW. Vérifier l'exigence exacte AES128 ou supérieur. Un groupe `priv` ne prouve pas à lui seul l'algorithme AES de ses utilisateurs.

### 5.2 show snmp community / group / host

- `show snmp community`: Python par bloc pour `Community name`, `Community Index`, `Community SecurityName`, `storage-type`, `active`, `access-list`. Ne pas conserver les valeurs de communautés ; produire faits non secrets `public`/`private` présents, état et ACL. `storage-type: read-only` n'est PAS le mode d'accès RO. Ne pas inférer RW/RO de ce champ. Utiliser le running-config pour les modes d'accès, qualification de l'inventaire et preuves pré-masquage.
- `show snmp group`: TTP par bloc ou TextFSM adapté ; extraire groupname, security model v1/v2c/v3 auth/noauth/priv, contextname, readview/writeview/notifyview, row status et ACL. Ne pas confondre les groupes homonymes de modèles/contextes différents.
- `show snmp host`: TTP par bloc ; destinations, port, traps/informs, version et modèle de sécurité lorsque présents ; ne pas publier les communautés ou secrets. Vérifier les variantes IPv4/IPv6/VRF réellement documentées.

Corréler les objets et ACL existants pour 1.5.5/1.5.6/1.5.7/1.5.9, et les faits sensibles pour 1.5.2/1.5.3. Une ACL définie pour NAT ou VTY ne prouve pas son usage SNMP. Ne pas transformer l'ambiguïté normative de 1.5.6/1.5.7 en verdict arbitraire. Séparer définition, association, politique et état effectif. Ne pas changer une règle CIS uniquement pour exploiter une donnée nouvelle.

### 5.3 show snmp et 1.5.1

Parser Python ciblé. Reconnaître notamment la réponse documentée `%SNMP agent not enabled` comme état négatif valide (pas erreur générique). Une sortie de statistiques reconnue peut établir l'état actif selon le format qualifié ; des compteurs nuls ne prouvent pas que SNMP est inutilisé. Ne pas se baser uniquement sur des compteurs.

1.5.1 nécessite une déclaration métier `snmp_required` (oui/non/inconnu). Si non requis + agent désactivé : PASS ; non requis + actif : FAIL ; requis : N/A pour l'exigence conditionnelle si la norme confirme cette lecture ; usage ou état requis inconnu : REVIEW sauf preuve suffisante d'une violation. Documenter le cas agent désactivé mais usage inconnu. Pour les notifications, recueillir `snmp_notifications_required` séparément.

Tests : agent disabled vs invalid input, absence qualifiée vs sortie vide, communautés interdites implicites, secrets canaris, mêmes noms d'utilisateur avec moteurs différents, DES et AES mélangés, champ Privacy manquant, bloc tronqué, ACL nommée/numérique/absente/inconnue, conflits config/show, politique inconnue.

## 6. Phase 4 — RSA et SSH

### 6.1 show crypto key mypubkey rsa

Parser Python par bloc de clé + `cryptography` pour le décodage cryptographique réel. Formats Cisco à reconnaître :

```text
Key name: ROUTER-KEY
Key type: RSA KEYS 2048 bits
Usage: General Purpose Key
Key Data:
  30820122 300D0609 ...
```

D'autres sorties ne déclarent pas la taille, ou comportent plusieurs clés (signature, encryption, general purpose). Collecter le bloc hexadécimal complet, valider les caractères, taille et format, puis décoder DER via `cryptography.hazmat.primitives.serialization.load_der_public_key`. Vérifier `isinstance(key, RSAPublicKey)` et lire `key.key_size`. Ne pas estimer la taille en comptant les caractères hexadécimaux. Tester les formats DER réellement documentés et signaler les autres. Ne jamais décoder ni exporter une clé privée.

Normaliser nom, usage, taille déclarée, taille décodée, état de cohérence, empreinte publique si nécessaire. Ne pas conserver le blob complet si inutile. Si les deux tailles divergent, signaler conflit et empêcher PASS. Si le bloc est présent mais invalide/tronqué, ne pas se rabattre silencieusement sur la taille annoncée. Qualifier la taille explicitement annoncée lorsqu'aucun blob n'est fourni et que le format est reconnu.

Résoudre la clé effectivement utilisée pour SSH (`ip ssh rsa keypair-name`, règles de sélection documentées pour la version, clés à usage spécifique). Vérifier si le contrat actuel conserve le nom de clé ; n'ajouter qu'un champ rétrocompatible si nécessaire, avec tests. La présence d'une clé de 2048 bits quelconque ne suffit pas. CIS 2.1.1.1.3 : taille effective >=2048 bits => PASS, clé pertinente inférieure => FAIL, sélection ambiguë => REVIEW. Cas SSH désactivé/absence de clé : traiter selon le benchmark, pas selon une règle inventée.

### 6.2 show ip ssh

Parser Python ciblé. Exemples à vérifier : `SSH Enabled - version 2.0`, `Authentication timeout: 60 secs; Authentication retries: 3`, messages disabled. Normaliser état, version réellement annoncée (1.99 ne doit pas être arrondie à 2), timeout, retries et éventuel nom de clé si affiché. Distinguer paramètre configuré de valeur effective. Le seuil CIS SSH timeout 60/120 reste une question normative : ne pas le résoudre par la seule présence de la commande show.

Tests RSA : clés publiques DER générées en test (1024, 2048, 3072), taille explicite, plusieurs clés, nom choisi non conforme, clé inconnue, blob incomplet, non-RSA, incohérence taille déclarée/décodée. Tests SSH : 1.5/1.99/2.0, disabled, 60/120, champs absents, contradiction config/show. N'utiliser aucune clé privée réelle.

## 7. Phase 5 — CDP, Syslog, AUX et valeurs par défaut IOS

Le périmètre de la Phase 5 couvre sept contrôles. Il utilise les captures `show cdp` pour 2.1.2, `show logging` pour 2.2.1/2.2.3/2.2.5 et l'inventaire puis le détail `show line N` pour 1.2.11. Les contrôles 2.1.3 et 3.1.1 exploitent la configuration et les défauts Cisco qualifiés. L'audit conserve 88 contrôles en configuration seule et 90 en enrichi.

La résolution corrèle configuration et observations scellées. Un conflit reste `NEEDS_REVIEW`. Les événements après l'en-tête du buffer Syslog sont exclus des propriétés projetées. Les transports entrants et sortants sont distincts. L'inventaire associe AUX 0 à la cible absolue de la collecte. Les champs absents conservent une couverture inconnue.

Les formats, matrices de décision, limites et vérifications techniques sont documentés dans [le rapport Phase 5](docs/phase_show_evidence/PHASE_5_CDP_LOGGING_AUX.md).

### Périmètre différé — Interfaces, ACL et contexte topologique

#### show ip interface [interface]

Parser TTP par bloc d'interface + contrôles Python de couverture des champs. Le template NTC `cisco_ios_show_ip_interface.textfsm` inspecté ignore les lignes Proxy ARP et uRPF sans extraire leurs valeurs ; Genie extrait Proxy ARP mais le mode uRPF n'a pas été identifié dans le parser consulté. Ne pas utiliser ces résultats comme preuve suffisante sans extension/test.

```text
GigabitEthernet0/0 is up, line protocol is up
  Internet address is 198.51.100.2/30
  Inbound access list is 150
  Outgoing access list is not set
  Proxy ARP is disabled
  Local Proxy ARP is disabled
  IP verify source reachable-via RX, allow default
```

Formats indicatifs : vérifier les variations exactes sur IOS. Normaliser interface canonique, VRF, état administratif/opérationnel si démontré, ACL entrante/sortante avec état explicite, Proxy ARP et Local Proxy ARP séparés, uRPF mode `rx`/`any`, allow-default, options ACL et état de présence. Absence de ligne uRPF ne prouve pas désactivation sans format/version qualifiés. Ne pas confondre `show ip interface brief` avec la commande détaillée. Préserver les sous-interfaces et VRF ; ne pas assimiler lien down à interface hors périmètre.

#### show ip access-lists [name]

Adaptateur Python par en-tête ACL + lignes ACE ; réutiliser les modèles et fonctions sémantiques ACL du normaliseur existant. Séparer syntaxe de sortie et syntaxe de configuration. Reconnaître séquences, standard/extended, actions, protocoles, host/any/wildcards, ports, options et compteurs `(N matches)`. Ne pas considérer les compteurs comme preuve de conformité. Préserver ordre, deny implicite et clauses inconnues. Ne pas trier les ACE arbitrairement. Ne pas prouver qu'une ACL est restrictive sur la seule présence d'un deny ; tenir compte des règles antérieures et de la politique attendue.

#### Contexte et audit

Contexte déclaré séparément : interfaces externes, interfaces à risque, éventuelles exemptions uRPF, réseaux internes/autorisés et politique de filtrage ; listes inconnues distinctes des listes explicitement vides. Une interface peut avoir plusieurs rôles. Ne pas inférer le rôle d'après NAT outside, nom WAN, adresse publique ou description : ce sont des indices uniquement. Valider les références et la complétude déclarée de la politique.

- 3.1.4 : enrichir `strict_urpf` avec les cibles qualifiées et leurs propriétés. Respecter les exigences CIS et les exceptions de topologie documentées, pas de PASS global par simple présence de rx sur une interface.
- 3.1.2, 3.2.1, 3.2.2 : garder classification MANUAL ; fournir une assistance basée sur les preuves et permettre une conclusion manuelle explicitement attribuée à l'auditeur. Ne pas présenter une décision manuelle comme un résultat automatique.
- Vérifier la portée de l'ACL et son application en entrée ; ne pas assimiler définition à application.

Tests : plusieurs interfaces, sous-interfaces, VRF, proxy/local proxy différents, rx/any/absent/allow-default, ACL non définie, ACL permise trop tôt, sortie filtrée, contexte incomplet, conflit entre sources, absence confirmée d'interface cible.

## 8. Phase 6 — Intégration API, scope et UI

Faire évoluer le registre et les résolveurs au lieu d'ajouter une cascade d'overrides des statuts après l'audit. Les évaluateurs reçoivent les faits validés, jamais la CLI. Si un FAIL explicite fiable existe, une autre information manquante ne doit pas le masquer ; en cas de contradiction concernant le même fait et la même cible, qualifier le conflit. Aucun PASS universel sans couverture des cibles et propriétés pertinentes. Réévaluer tout le périmètre, y compris les anciens PASS, à chaque nouvel import. L'audit initial reste consultable ; comparer les verdicts sur les contrôles communs et présenter séparément les contrôles ajoutés.

Adapter les validations qui supposent exactement 88 contrôles : calculer selon le mode et le catalogue, vérifier unicité et cohérence des compteurs/exclusions. Ne pas supprimer les vérifications strictes. Préserver les exporteurs existants en mode initial ; versionner les ajouts nécessaires au mode enrichi et distinguer preuves de config / show / déclarations auditeur. Adapter `validate_public_response`, la provenance et les pointeurs aux nouvelles sources sans refonte générale. Les rapports ne contiennent pas de secrets.

Interface : après upload config et audit initial, afficher une section « Compléter l'audit », avec une carte par commande demandée (copier commande, coller texte ou importer TXT, contrôles associés, portée, état parsing/complétude, suppression/remplacement). Champs dynamiques pilotés par les besoins structurés du backend. Proposer show version si utile ; montrer aussi les deux contrôles exclus dans une section d'extension. Demander le contexte métier séparément, avec valeur inconnue par défaut. `show line <number>` doit être demandé uniquement pour les lignes identifiées dont les propriétés requises manquent. Bouton « Réévaluer l'audit » : renvoyer config et captures via API. Afficher changements de verdict et besoins restants, sans simuler la réussite. Réinitialiser les captures quand la config change ; empêcher mélange entre routeurs. Ne pas utiliser localStorage pour la CLI brute, ne pas afficher HTML injecté par les captures. Limites par capture, total, nombre et temps de traitement ; erreurs génériques non sensibles, pas de CLI dans logs/tracebacks. Donner conseil `terminal length 0` avant collecte, à exécuter manuellement si supporté ; ne pas modifier la configuration du routeur.

## 9. Dépendances et choix techniques

| Besoin | Choix |
|---|---|
| Running-config | TTP actuel (lock inspecté : ttp 0.10.1, ttp_templates 0.6.18 ; vérifier local) |
| Tables et blocs simples | Python standard (`re`, dataclasses ou modèles Pydantic) |
| Blocs répétitifs interface/SNMP group/host | TTP + validation Python |
| show version | TextFSM + template NTC testé, ou Python si plus robuste |
| RSA | cryptography, version compatible verrouillée après test |
| Contrats | Pydantic déjà présent |
| Tests | pytest existant |
| Genie | référence de formats et fixtures, pas dépendance runtime centrale |

Ne pas introduire de LLM pour décider du parsing ou des verdicts. Épingler les versions et vérifier licences/provenance des templates ou fixtures réutilisés. Éviter les nouvelles dépendances si elles ne couvrent pas les champs nécessaires. Ne pas copier de longs passages du benchmark dans le dépôt.

## 10. Documentation et corpus à vérifier

Sources de départ (vérifier les pages, éditions, exemples et restrictions exactes avant d'utiliser une syntaxe ou une règle) :
- Cisco Terminal Services Command Reference : https://www.cisco.com/c/en/us/td/docs/ios/termserv/command/reference/tsv_book/tsv_s1.html
- Cisco IOS SNMP Command Reference : https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/snmp/command/nm-snmp-cr-book/nm-snmp-cr-s1.html
- Cisco IOS Security Command Reference RSA : https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/security/s1/sec-s1-cr-book/sec-cr-s3.html
- Cisco IOS Security Command Reference IP : https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/security/s1/sec-s1-cr-book/sec-cr-s4.html
- Cisco IP Addressing Services / IP Routing command references : rechercher les pages exactes `show ip interface`, `show ip access-lists`, uRPF et `show version` pour les trains cibles sur cisco.com.
- NTC templates : https://github.com/networktocode/ntc-templates (inspecter templates et fixtures tests, notamment `cisco_ios_show_snmp_user.textfsm`, `cisco_ios_show_ip_interface.textfsm`, `cisco_ios_show_version.textfsm`, `cisco_ios_show_access-list.textfsm`).
- Cisco Genie : https://github.com/CiscoTestAutomation/genieparser (IOS/IOS XE, `show_interface.py`, `show_snmp.py`, `show_crypto.py`, `show_platform.py`).
- TTP : https://ttp.readthedocs.io/ ; TextFSM : https://github.com/google/textfsm ; cryptography : https://cryptography.io/en/latest/hazmat/primitives/asymmetric/serialization/

Créer une matrice de qualification par commande : source URL, version/plateforme, format exact, champs CIS, limitations, fixture, résultat obtenu. Distinguer exemples documentaires, captures publiques, captures réelles locales et mutations synthétiques. Les exemples de ce document sont abrégés et ne doivent pas être traités comme des sorties complètes. Les valeurs attendues doivent être établies indépendamment du parser. Si aucune capture réelle IOS 15 n'est disponible, le signaler ; ne pas en fabriquer une en la présentant comme réelle.

## 11. Validation, tests et critères d'acceptation

Pour chaque phase : tests unitaires de parser, normalisation, résolution, audit intégré, validation API et sécurité. Tester les mutations de champs critiques, variantes de format et données contradictoires. Vérifier en particulier :
- 528 verdicts/applicabilités initiaux inchangés sans données supplémentaires, diagnostics NTP identiques ; normalisation historique inchangée sauf extension justifiée et rétrocompatible.
- Tous les cas positifs/négatifs annoncés dans les phases, ainsi que erreurs CLI, pagination, capture tronquée, sortie filtrée, champ critique non reconnu, capture erronée, mauvais équipement, donnée falsifiée, preuve expirée, doublon, dépassement de quota, échec d'un parser, redaction de secrets et XSS.
- Une seule non-conformité pertinente n'est pas masquée par un autre objet conforme ; un inventaire partiel ne produit pas de PASS universel ni de N/A injustifié.
- Réévaluation identique avec mêmes entrées, aucun changement d'état global, aucune mutation du document initial. Les sorties non liées à un contrôle ne changent pas son verdict.
- Vérifier le scénario réel Cisco 1921 IOS 15.4 si sa configuration est disponible ; ne pas exporter ses secrets.
- Tester les 90 contrôles dans le mode enrichi final, y compris l'absence de captures, sans changer le nombre de contrôles manuels. Vérifier exports HTML/CSV/JSON et compteurs selon les modes.

Livrables dans `docs/show_evidence/` : diagnostic initial, architecture retenue, matrice de qualification Cisco, décision de dépendances, contrat et API, tests et résultats observés, comparaison détaillée avant/après, limitations et commandes non supportées. Pour chaque phase, indiquer fichiers modifiés, causes confirmées, commandes de tests exécutées et résultats réels ; mentionner tests non exécutés. Commits atomiques si autorisés. Aucun push automatique.

Critère de clôture : extension opérationnelle sans données supplémentaires obligatoire, sans affaiblissement de la confiance ni nouvelle régression. Ne pas revendiquer une certification CIS ou une compatibilité générale IOS/XE sur la seule réussite de six scénarios synthétiques.
