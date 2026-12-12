# Moteur d’audit de configurations Cisco

Ce projet tutoré de SUP’COM analyse les configurations de routeurs Cisco IOS 15 et IOS XE 17. À partir d’un fichier CLI, il construit un JSON commun conforme à `RouterContractV1`, puis évalue les contrôles du référentiel CIS de la famille sélectionnée. Les mêmes entrées, le même profil et la même version du moteur produisent les mêmes décisions d’audit.

L’analyse peut être complétée par des sorties `show` collectées manuellement. Le moteur les qualifie, les rapproche de la configuration et restitue les verdicts avec leurs motifs, leurs preuves et leurs limites. L’application s’exécute localement.

## Sommaire

- [Extrait des tests réalisés](#extrait-des-tests-réalisés)
- [Fonctionnalités](#fonctionnalités)
- [Référentiels et périmètre](#référentiels-et-périmètre)
- [Architecture et fonctionnement](#architecture-et-fonctionnement)
- [Installation et démarrage](#installation-et-démarrage)
- [Guide de l’interface web](#guide-de-linterface-web)
- [Collecte des observations](#collecte-des-observations)
- [Guide CLI](#guide-cli)
- [API et intégration Python](#api-et-intégration-python)
- [Interprétation des résultats](#interprétation-des-résultats)
- [Rapports et exports](#rapports-et-exports)
- [Organisation du code](#organisation-du-code)
- [Technologies](#technologies)
- [Validation et fiabilité](#validation-et-fiabilité)
- [Sécurité et limites](#sécurité-et-limites)
- [Documentation complémentaire](#documentation-complémentaire)
- [Contexte académique et auteurs](#contexte-académique-et-auteurs)

## Extrait des tests réalisés

Le dossier [Demonstration_Cisco_IOS_XE17/](Demonstration_Cisco_IOS_XE17/) présente un extrait des campagnes de validation du moteur Cisco IOS XE 17, selon le CIS Benchmark v2.2.2 (Level 1 + Level 2). Chaque scénario contient la configuration source, les captures `show` complémentaires, le JSON normalisé, les résultats d’audit JSON, les preuves opérationnelles et le rapport HTML final.

| Scénario | Domaine principal | Assertions réussies | Rapport final |
| --- | --- | ---: | --- |
| [01 — OSPF multi-aires](Demonstration_Cisco_IOS_XE17/01_OSPF_Multi_Aires/) | Routage OSPF et authentification | 34/34 | [HTML](Demonstration_Cisco_IOS_XE17/01_OSPF_Multi_Aires/report.html) |
| [02 — Agence avec écarts de sécurité](Demonstration_Cisco_IOS_XE17/02_Agence_Ecarts_Securite/) | Administration, DHCP, double WAN et non-conformités volontaires | 37/37 | [HTML](Demonstration_Cisco_IOS_XE17/02_Agence_Ecarts_Securite/report.html) |
| [03 — AAA RADIUS et VRF](Demonstration_Cisco_IOS_XE17/03_AAA_RADIUS_VRF/) | Authentification et accounting centralisés | 34/34 | [HTML](Demonstration_Cisco_IOS_XE17/03_AAA_RADIUS_VRF/report.html) |
| [04 — VPN IKEv2 Hub](Demonstration_Cisco_IOS_XE17/04_VPN_IKEv2_Hub/) | VPN IPsec, profils IKEv2 et tunnels | 41/41 | [HTML](Demonstration_Cisco_IOS_XE17/04_VPN_IKEv2_Hub/report.html) |
| [05 — Dual-stack SNMPv3](Demonstration_Cisco_IOS_XE17/05_Dual_Stack_SNMPv3/) | IPv4/IPv6 et supervision SNMPv3 | 34/34 | [HTML](Demonstration_Cisco_IOS_XE17/05_Dual_Stack_SNMPv3/report.html) |
| **Total** | | **180/180** | |

La campagne du 2 décembre 2026 a traité **5 configurations**, reconnu **72/72 captures `show`** et projeté **425/425 commandes pertinentes recensées**. Après enrichissement, 238 des 255 instances Automated ont obtenu un verdict conclusif (`PASS`, `FAIL` ou `NOT_APPLICABLE`), soit **93,33 %**. Il s’agit d’un taux de résolution, et non d’un taux d’exactitude.

- [Description détaillée des scénarios](Demonstration_Cisco_IOS_XE17/README.md)
- [Méthodologie et résultats des tests](Demonstration_Cisco_IOS_XE17/TESTS.md)

Ces résultats portent sur des configurations et captures de laboratoire reconstituées. Ils ne constituent pas une validation exhaustive sur des équipements physiques. Les conditions d’exécution, notamment l’état local modifié du dépôt, sont documentées dans `TESTS.md`.

## Fonctionnalités

| Fonctionnalité | Description |
| --- | --- |
| Parsing TTP | Extrait les commandes et leurs paramètres dans leur contexte CLI. |
| Normalisation | Produit une représentation JSON commune conforme à `RouterContractV1`. |
| Audit CIS | Évalue les contrôles du benchmark sélectionné en tenant compte des preuves et de l’applicabilité. |
| Audit enrichi | Qualifie les sorties `show` importées et réévalue les contrôles concernés. |
| Résolution | Rapproche les références entre interfaces, ACL, VRF, groupes AAA et objets de routage, NTP ou VPN. |
| Provenance | Relie les preuves aux chemins JSON et, lorsque l’association est établie, aux lignes CLI pertinentes. |
| Diagnostics | Signale des incohérences de configuration en dehors du catalogue CIS. |
| Constats techniques | Documente ce que les preuves établissent pour certains contrôles Manual. |
| Restitution et exports | Propose un tableau de bord local, un rapport HTML autonome, des résultats JSON et un téléchargement ZIP. |

## Référentiels et périmètre

| Caractéristique | Cisco IOS 15 | Cisco IOS XE 17 |
| --- | ---: | ---: |
| Version du benchmark CIS | 4.1.1 | 2.2.2 |
| Identifiant du benchmark | `CIS_IOS15_V4_1_1` | `CIS_IOS_XE_17_V2_2_2` |
| Contrôles au catalogue | 90 | 84 |
| Automated | 87 | 51 |
| Manual | 3 | 33 |
| Contrôles classés Level 1 | 53 | 75 |
| Contrôles classés Level 2 | 37 | 9 |
| Périmètre en configuration seule | 88 | 84 |
| Périmètre en mode enrichi | 90 | 84 |

Le dashboard et l’API web appliquent le profil cumulatif **Level 1 + Level 2**. En configuration seule, IOS 15 exclut deux contrôles qui portent sur la désactivation de SNMP lorsqu’il est inutilisé et sur la taille des clés RSA. Ce périmètre comprend 85 contrôles Automated et 3 Manual. Le mode enrichi réintègre les deux contrôles. Leur verdict dépend des observations et du contexte disponibles.

IOS XE 17 dispose de son propre catalogue. Parmi ses 51 contrôles Automated, 42 correspondent à des prédicats historiques réutilisés et adaptés au périmètre XE, et 9 disposent de prédicats spécifiques. Le moteur applique des vérifications propres à XE sur la couverture, les valeurs effectives et les relations entre objets. Il conserve les identifiants et la classification du catalogue XE, y compris les 33 contrôles Manual. Un évaluateur disponible peut rendre `NEEDS_REVIEW` si les preuves restent insuffisantes.

## Architecture et fonctionnement

```mermaid
flowchart TD
    IOS["Configuration IOS 15<br/>running-config"] --> INV["Inventaire des commandes et blocs CLI"]
    XE["Configuration IOS XE 17<br/>show running-config all"] --> PRE["Qualification structurelle de la source XE"]
    PRE --> INV
    INV --> TTP["Extraction TTP et validation des paramètres"]
    TPL["Templates et métadonnées de règles"] --> TTP
    TTP --> NORM["Normalisation par domaine et contrôle du contrat"]
    NORM --> V1["RouterContractV1"]
    NORM --> FACTS["ConfigurationEvidence liée à l’analyse"]
    V1 --> SELECT{"Sélection du benchmark"}
    FACTS --> SELECT
    SELECT --> CIS15["Moteur CIS IOS 15"]
    SELECT --> CISXE["Moteur CIS IOS XE 17<br/>Catalogue et garde-fous XE"]
    HIST["Prédicats historiques IOS 15"] --> CIS15
    HIST -.->|Correspondances du catalogue XE| CISXE
    CIS15 --> RES["Résolveurs de configuration et d’audit"]
    CISXE --> RES
    RES --> REP["Rapport d’audit et preuves"]
    NORM --> PROV["Carte de provenance des propriétés"]
    PROV --> REP
```

```mermaid
flowchart LR
    CFG["Audit de la configuration"] --> NEED["Besoins de preuve"]
    NEED --> SHOW["Captures show importées"]
    SHOW --> INPUT["Validation des entrées"]
    INPUT --> ADAPT["Adaptateurs du registre sélectionné"]
    ADAPT --> OBS["OperationalEvidenceV1"]
    OBS --> QUAL["Qualification et rapprochement avec la configuration"]
    CFG --> QUAL
    QUAL --> ENR["Verdicts enrichis et besoins restants"]
```

1. **Prétraitement.** L’inventaire repère les commandes, sous-modes et blocs opaques tels que les bannières. Pour XE, le contrôle de `show running-config all` examine l’écho et la fin `end`, conserve les coordonnées des lignes et rejette les entrées filtrées, paginées, concaténées ou invalides qu’il détecte. Sans `end`, la capture est partielle. Sans écho, son origine est déclarée et sa complétude est au mieux inconnue.
2. **Parsing et validation.** Une commande est **reconnue** lorsqu’une règle identifie sa forme. Elle est **validée** lorsque les paramètres extraits par TTP satisfont les contraintes contrôlées. Elle est **projetée** lorsque le normaliseur traduit les paramètres pertinents dans le contrat. Une commande non prise en charge peut laisser une propriété indéterminée. La projection peut également rester incomplète après une reconnaissance et une validation réussies.
3. **Normalisation et résolution.** Les mappings par domaine construisent `RouterContractV1`. La transaction conserve séparément les informations de couverture qui permettent de distinguer un réglage explicite, une valeur inconnue et une absence qualifiée. Les résolveurs relient les objets et examinent les héritages pris en charge. Une ACL définie, par exemple, doit encore être rattachée à la bonne interface ou ligne, dans le bon sens d’application.
4. **Audit.** Les prédicats combinent paramètres, relations, couverture et applicabilité. Avec une preuve qualifiée pour la console 0, le contrôle XE du délai d’inactivité EXEC compare la valeur à l’intervalle de 1 à 600 secondes. Une couverture insuffisante ou une ligne dont l’identité reste incertaine peut conduire à une demande de vérification.
5. **Enrichissement et restitution.** Après l’analyse initiale, le moteur identifie les preuves manquantes. À l’actualisation, il réanalyse la configuration avec les sorties importées. Il associe les observations aux contrôles selon leur identité, leur portée et leur qualification. `OperationalEvidenceV1` conserve ces observations à part du JSON normalisé. Le rapport restitue les verdicts, motifs, recommandations disponibles, diagnostics et preuves.

## Installation et démarrage

L’installation fournie cible **Windows x64 avec Python 3.12**. Prévoir PowerShell, Git et un navigateur récent.

```powershell
git clone https://github.com/Achref88MANSOURI/Projet_Tutore_moteur_d-audit_cisco.git
cd Projet_Tutore_moteur_d-audit_cisco
.\setup.ps1
.\run_ui.ps1
```

`setup.ps1` crée `.venv` si nécessaire et installe hors ligne les versions verrouillées dans `requirements.lock` à partir des paquets de `wheelhouse/`. Pour choisir l’interpréteur lors de la création de l’environnement, préciser son chemin.

```powershell
.\setup.ps1 -Python "C:\chemin\vers\Python312\python.exe"
```

Après installation, le lancement direct utilise le même serveur.

```powershell
.\.venv\Scripts\python.exe webapp.py
```

Ouvrir [http://127.0.0.1:8000](http://127.0.0.1:8000). Le serveur écoute sur `127.0.0.1`. Pour changer de port, définir par exemple `$env:CONFIG_STUDIO_PORT = '8001'` dans PowerShell avant le lancement. Pour arrêter le serveur, utiliser **Ctrl+C**.

## Guide de l’interface web

### Cisco IOS 15

1. Enregistrer la sortie complète de `show running-config` en texte UTF-8.
2. Dans **Configuration source**, choisir **Cisco IOS 15.x — CIS v4.1.1** dans **Système Cisco**. Importer le fichier ou coller son contenu dans **Configuration à analyser**.
3. Cliquer sur **Analyser la configuration**. Le dashboard utilise le mode enrichi dès l’analyse initiale, même avec une liste de captures vide. Il suppose que la configuration fournie est complète.
4. Parcourir **Configuration normalisée** en mode **Code** ou **Arborescence**. Dans **Résultats de l’audit CIS**, filtrer les contrôles et cliquer sur **Afficher** pour consulter les preuves et motifs.
5. Dans **Compléter l’audit**, importer les sorties demandées et renseigner la **Complétude déclarée**. Pour SNMP, déclarer séparément le besoin de supervision ou gestion et celui de notifications. Laisser **Inconnu** lorsque le contexte manque.
6. Cliquer sur **Actualiser l’audit**, examiner les résultats et les **Contrôles restant en revue**, puis utiliser **Exports**.

### Cisco IOS XE 17

1. Enregistrer la sortie non filtrée de `show running-config all`. Conserver l’invite, la commande et la fin de capture, y compris `end` lorsqu’elle est complète.
2. Choisir **Cisco IOS XE 17.x — CIS v2.2.2**, importer le texte ou le coller, puis cliquer sur **Analyser la configuration**. La première analyse XE utilise le mode **Configuration seule**.
3. Lire le **Résumé de l’analyse** pour la qualification de la source et examiner **Résultats de l’audit CIS**.
4. Dans **Compléter l’audit**, importer les captures demandées, notamment `show version` lorsque le moteur doit qualifier la plateforme. Renseigner la **Complétude déclarée**, puis cliquer sur **Actualiser l’audit**.
5. Consulter les preuves et les transitions éventuelles entre verdict configuré et enrichi. Choisir le format dans **Exports**.

## Collecte des observations

Collecter les sorties sur le même équipement que la configuration et à un moment représentatif de son état. Enregistrer un fichier TXT par commande, avec son invite et son écho. Éviter les filtres et la pagination, puis déclarer la complétude réelle. Dans **Compléter l’audit**, suivre les demandes du moteur ou ouvrir **Ajouter une capture parmi les commandes disponibles**. Le sélecteur affiche les commandes prises en charge pour le référentiel courant. Les crochets signalent un argument facultatif.

| Registre | Domaine | Commandes disposant d’un adaptateur |
| --- | --- | --- |
| IOS 15 et XE 17 | Version et identité | `show version` |
| IOS 15 et XE 17 | Lignes console, AUX et VTY | `show line` pour l’inventaire TTY, `show line <numéro>` pour un détail |
| IOS 15 et XE 17 | SSH et RSA | `show ip ssh`, `show crypto key mypubkey rsa` |
| IOS 15 et XE 17 | SNMP | `show snmp`, `show snmp user`, `show snmp engineid`, `show snmp community`, `show snmp group`, `show snmp host` |
| IOS 15 et XE 17 | Journalisation et CDP | `show logging`, `show cdp` |
| XE 17 | HTTP et HTTPS | `show ip http server status`, `show ip http server secure status` |
| XE 17 | Synchronisation | `show ntp associations` |
| XE 17 | Interfaces | `show ip interface brief`, `show ip interface <interface>` |
| XE 17 | Aperçus ACL IPv4 et WebAuth | `show ip access-lists [ACL]`, `show ip admission status banners` |

Les adaptateurs extraient des propriétés précises. Un aperçu ACL peut fournir des actions et des séquences sans établir le détail de la politique de filtrage. Le tableau NTP décrit les associations reconnues et leur état. `SUCCESS` indique que l’adaptateur a reconnu la sortie. La complétude qualifiée dépend notamment de la couverture de l’adaptateur, de la complétude déclarée et de l’identité. Les propriétés sont qualifiées individuellement comme `OBSERVED`, `EXPLICIT_ABSENCE` ou `UNKNOWN`. Manipuler les captures selon les [précautions et limites d’entrée](#sécurité-et-limites).

Sur XE, le rapprochement qui utilise une observation pour réévaluer un contrôle exige un `show version` concordant avec l’identité et la version issues de la configuration, ainsi qu’une capture qualifiée pour la propriété recherchée.

## Guide CLI

### Normaliser une configuration

```powershell
.\.venv\Scripts\python.exe cli.py .\configuration.txt --os-family ios --output .\outputs\normalized
```

Le résultat est `outputs/normalized/normalized.json`. Pour IOS XE, utiliser `--os-family iosxe`.

### Lancer un audit en configuration seule

Les exemples supposent un fichier utilisateur complet de la famille choisie. Pour XE, fournir la sortie de `show running-config all`. Choisir `partial` ou `unknown` lorsque la complétude l’exige.

```powershell
.\.venv\Scripts\python.exe audit_cli.py .\configuration.txt --os-family ios --benchmark CIS_IOS15_V4_1_1 --input-completeness complete --output .\outputs\audit-ios15

.\.venv\Scripts\python.exe audit_cli.py .\configuration.txt --os-family iosxe --benchmark CIS_IOS_XE_17_V2_2_2 --input-completeness complete --output .\outputs\audit-xe17
```

Le dossier de sortie doit être nouveau et distinct du fichier d’entrée. Il reçoit `Audit_<hostname>.zip`, qui contient `report.html`, `normalized.json` et `audit.json`. IOS 15 impose le profil cumulatif. Avec XE 17, `--profile-level 1` limite l’analyse au Level 1. Le niveau par défaut est 2 et inclut le Level 1, sauf avec `--only-level`. Cette CLI traite la configuration seule. Les captures complémentaires passent par le dashboard, `/api/analyze` ou le point d’entrée Python.

## API et intégration Python

### Routes HTTP locales

| Méthode | Route | Rôle |
| --- | --- | --- |
| `GET` | `/api/health` | Indique l’état du serveur, le contrat et la disponibilité du point d’entrée. |
| `GET` | `/api/catalog` | Expose le catalogue, le périmètre, les familles et les commandes opérationnelles avec leurs arguments. |
| `GET` | `/api/manifest` | Expose le manifeste des contrôles et les métadonnées de leurs règles. |
| `POST` | `/api/normalize` | Normalise la CLI et retourne `normalized` et `duration_ms`. |
| `POST` | `/api/audit` | Valide un `normalized` importé et retourne une projection JSON de l’audit avec les diagnostics. |
| `POST` | `/api/analyze` | Traite la CLI et les observations éventuelles dans un processus isolé et retourne l’analyse détaillée. |

Les routes de métadonnées acceptent `?benchmark=CIS_IOS15_V4_1_1` ou `?benchmark=CIS_IOS_XE_17_V2_2_2`. Le benchmark IOS 15 est la valeur par défaut de ces routes. Choisir explicitement le benchmark adapté à la famille pour l’audit. `/api/analyze` attend `os_family` et `/api/audit` utilise `platform_family`.

### Entrée de `/api/analyze`

| Paramètre | Valeurs et comportement |
| --- | --- |
| `configuration` | Texte CLI UTF-8 non vide. |
| `os_family`, `benchmark` | Utiliser `ios` avec `CIS_IOS15_V4_1_1` ou `iosxe` avec `CIS_IOS_XE_17_V2_2_2`. La famille par défaut est `ios`. |
| `input_completeness` | `complete`, `partial` ou `unknown` par défaut. Pour XE, le prétraitement qualifie aussi la source. |
| `profile_level`, `include_lower` | Paramètres acceptés pour compatibilité. Le profil web effectif est cumulatif. |
| `audit_mode` | `configuration_only` par défaut ou `enriched`. |
| `configuration_source` | `unknown` par défaut. Le benchmark XE utilise `running_config_all`, renseigné automatiquement si omis. |
| `show_outputs` | En mode enrichi, liste d’objets avec `command` (arguments inclus), `output` et, facultativement, `declared_completeness` et `collected_at`. |
| `security_context` | En mode enrichi IOS 15, accepte les besoins SNMP (`snmp_required`, `snmp_notifications_required`) et les listes `high_risk_interfaces` et `external_interfaces`. Pour XE, omettre ce paramètre ou passer `null`. |
| `include_coverage_diagnostics` | Active le diagnostic de couverture des commandes pour le benchmark XE. |

Exemple sur un fichier utilisateur dont la complétude reste à établir.

```powershell
$body = @{
    configuration = Get-Content -LiteralPath .\configuration.txt -Raw -Encoding UTF8
    os_family = 'iosxe'
    benchmark = 'CIS_IOS_XE_17_V2_2_2'
    configuration_source = 'running_config_all'
    input_completeness = 'unknown'
    audit_mode = 'configuration_only'
} | ConvertTo-Json

$resultat = Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:8000/api/analyze' -ContentType 'application/json; charset=utf-8' -Body ([System.Text.Encoding]::UTF8.GetBytes($body))
$resultat.audit.counts
```

### Réponse de `/api/analyze`

| Champ | Disponibilité et contenu |
| --- | --- |
| `normalized` | Toujours présent. Configuration conforme à `RouterContractV1`. |
| `audit` | Toujours présent. Profil, périmètre, compteurs et résultats détaillés. |
| `provenance` | Toujours présente. Peut être dégradée si les associations ne sont pas utilisables. |
| `diagnostics` | Toujours présents. Liste éventuellement vide de diagnostics hors CIS. |
| `routing_resolution` | Résolution de routage produite par l’analyse. Le contrat admet `null`. |
| `audit_export` | Projection HTTP historique conservée pour les clients API. |
| `duration_ms` | Durée de traitement mesurée par le serveur HTTP. |
| `operational_evidence` | Présent en mode enrichi. Contient les captures projetées, leur qualification et les besoins restants. |
| `configured_audit`, `operation_id` | Présents pour XE enrichi. Donnent le rapport configuré de la même analyse et l’identifiant de l’opération. |
| `evidence_needs` | Présent à la racine en mode configuration seule XE. En mode enrichi, lire `operational_evidence.needs`. |
| `coverage_diagnostics` | Présent pour XE sur demande. Décrit les écarts aux étapes de reconnaissance, validation et projection. |

### Appel Python

`cis_operation.analyze()` orchestre la chaîne à partir du texte CLI et retourne un `ConfigurationAnalysis`. L’objet donne accès au JSON normalisé, à l’audit, à la provenance publique et aux résultats conditionnels. En mode enrichi, passer les captures brutes dans `show_outputs`. Pour partager des résultats, utiliser les projections publiques plutôt que de sérialiser le contexte de preuve interne.

```python
from pathlib import Path

from cis_operation import analyze

resultat = analyze(
    Path("configuration.txt").read_text(encoding="utf-8-sig"),
    os_family="ios",
    benchmark="CIS_IOS15_V4_1_1",
    audit_mode="configuration_only",
    input_completeness="unknown",
)
print(resultat.audit.counts)
```

L’audit d’un JSON importé via `/api/audit` peut exploiter les propriétés présentes. Les preuves liées à la transaction d’origine et la couverture des commandes ne peuvent être rétablies à partir de ce seul JSON. Certains verdicts fondés sur une absence restent alors indéterminés. Pour obtenir une analyse avec provenance et preuve de couverture, fournir la CLI à `/api/analyze` ou à `cis_operation.analyze()`.

Les consommateurs peuvent intégrer les sorties structurées à leurs outils par API ou par fichier. Une intégration SOAR reste une perspective d’exploitation.

## Interprétation des résultats

| Verdict CIS | Signification |
| --- | --- |
| `PASS` | Les preuves qualifiées satisfont l’exigence évaluée dans le périmètre du contrôle. |
| `FAIL` | Un écart à l’exigence applicable est établi. |
| `NEEDS_REVIEW` | Les preuves ou le contexte disponibles laissent la décision ouverte. |
| `NOT_APPLICABLE` | Les éléments disponibles établissent que l’exigence ne s’applique pas. |

**Automated** et **Manual** sont des classifications du benchmark. Le statut d’exécution indique si un évaluateur a traité le contrôle (`EXECUTED`), si aucun évaluateur n’est disponible (`NO_EVALUATOR`) ou si le contrôle relève d’une évaluation manuelle (`MANUAL`). L’applicabilité peut rester indéterminée. Le motif de revue précise le blocage, par exemple un inventaire incomplet, une contradiction entre sources ou un contexte métier à fournir.

Un contrôle Manual peut conserver un verdict officiel `NEEDS_REVIEW` tout en présentant un résultat technique `PASS` ou `FAIL` sur une propriété précise. Lire avec le constat son périmètre, sa source et ses limites. La provenance qualifie l’association aux lignes CLI, de l’origine exacte au simple contexte ou à la source indisponible. Les diagnostics et les constats techniques Manual restent hors des compteurs CIS. Une transition après enrichissement décrit une évolution des éléments disponibles pour l’audit.

Le rapport HTML présente deux ratios, indéterminés lorsque leur dénominateur est nul.

- **Conformité parmi les décisions positives et négatives** = `PASS / (PASS + FAIL)`.
- **Taux de décisions Automated conclusives** = contrôles Automated en `PASS`, `FAIL` ou `NOT_APPLICABLE` / contrôles Automated du périmètre.

## Rapports et exports

Le dashboard télécharge les fichiers séparément ou ensemble dans `Audit_<hostname>.zip`. Le nom d’équipement provient de la configuration normalisée. Après modification de la configuration, des captures ou du contexte, relancer l’analyse avant de télécharger les résultats.

| Format web | Nom généré | Contenu et usage |
| --- | --- | --- |
| HTML | `report.html` | Rapport final autonome pour consultation et impression. |
| Configuration JSON | `normalized.json` | Modèle normalisé RouterContractV1 pour le traitement automatisé. |
| Audit JSON | `audit.json` | Résultats CIS finaux avec profil, compteurs, verdicts, motifs et constats techniques. |
| Preuves opérationnelles JSON | `operational_evidence.json` | Observations structurées et qualification, si des captures ont été traitées. |

Le ZIP contient les trois premiers fichiers et ajoute `operational_evidence.json` lorsque des captures ont été traitées.

### Rapport HTML autonome

Cliquer sur **Télécharger le rapport HTML**, puis ouvrir le fichier dans le navigateur. Le rapport du dashboard est généré localement, contient ses propres styles et interactions et s’ouvre hors ligne.

- **Identification et synthèse**. Équipement, référentiel, mode, compteurs officiels et résultats par famille.
- **Résultats détaillés**. Les fiches regroupent les motifs, preuves et limites. Les constats de non-applicabilité qualifiés restent distincts des verdicts officiels.
- **Preuves opérationnelles**. Les fiches renvoient aux observations associées et à leur qualification.
- **Navigation et impression**. La recherche et les filtres parcourent les fiches. Le bouton **Imprimer / enregistrer en PDF** ouvre l’impression A4 du rapport complet.

## Organisation du code

```text
.
├── parser/
│   ├── inventory.py
│   ├── run_ttp.py
│   ├── validation.py
│   └── run_all_source.py
├── templates/
│   ├── cisco_ios/
│   ├── upstream/
│   └── rule_metadata.json
├── normalizer/
│   ├── engine.py
│   ├── lifecycle.py
│   ├── provenance.py
│   ├── serialization.py
│   ├── common/
│   └── domains/routing/
├── schemas/
│   ├── router_contract_v1.py
│   ├── router_contract_v1.schema.json
│   ├── operational_evidence_v1.py
│   └── xe17_show_rows.py
├── audit/
│   ├── cis.py
│   ├── cis_xe17.py
│   ├── models.py
│   ├── configuration_facts.py
│   ├── diagnostics.py
│   ├── local_scope.py
│   ├── catalog/
│   ├── rules/
│   ├── resolvers/
│   └── mappings/
├── show_parsers/
│   ├── registry.py
│   ├── preflight.py
│   └── transaction.py
├── web/index.html
├── tests/
├── Demonstration_Cisco_IOS_XE17/
│   ├── README.md
│   ├── TESTS.md
│   └── ... (5 scénarios documentés)
├── docs/
├── wheelhouse/
├── cli.py
├── audit_cli.py
├── cis_operation.py
├── xe17_local_operation.py
├── webapp.py
├── web_analysis.py
├── web_analysis_limits.py
├── setup.ps1
├── run_ui.ps1
└── requirements.lock
```

| Composant | Responsabilité | Entrées → sorties |
| --- | --- | --- |
| `templates/` et `parser/` | Les templates définissent les formes d’extraction. L’inventaire découpe la CLI, le runner TTP extrait les champs et `validate_record()` contrôle les paramètres. | Texte CLI → enregistrements contextualisés et validés |
| `normalizer/` | Les mappings par domaine appliquent les transitions de configuration et construisent le document et sa provenance. | Enregistrements → `RouterContractV1` et faits de couverture |
| `audit/cis.py` et `audit/cis_xe17.py` | Appliquent les évaluateurs des catalogues. Le moteur XE utilise ses correspondances historiques, ses prédicats spécifiques et son périmètre local. | Modèle, catalogue et preuves → `AuditReport` |
| `audit/rules/` et `audit/resolvers/` | Les règles évaluent les exigences. Les résolveurs déterminent les relations et rapprochent les preuves utiles à l’évaluation. | Propriétés, références et preuves → relations qualifiées ou décisions motivées |
| `show_parsers/` | Prévalide les sorties, choisit l’adaptateur du registre et construit une transaction d’observation liée à l’audit. | Sorties `show` → `OperationalEvidenceV1` |
| `cis_operation.py` et `xe17_local_operation.py` | Orchestrent la production des preuves et les deux modes d’audit. L’opération XE raccorde l’audit configuré au résolveur d’enrichissement ciblé. | Texte CLI et captures éventuelles → résultat Python |
| `web_analysis.py` et `webapp.py` | Le processus d’analyse contrôle les entrées et construit la réponse détaillée. Le serveur fixe les limites HTTP, lance le processus et ajoute la projection d’export. | Requête locale → réponse API |
| `web/index.html` | Affiche les résultats, construit le document HTML et ajoute la navigation côté navigateur. | Résultats du moteur → tableau de bord et téléchargements |

Pour étendre la couverture, ajouter la prise en charge de la commande dans le template ou l’adaptateur concerné, puis vérifier sa validation et sa projection. Si la propriété intervient dans un contrôle, raccorder ensuite le résolveur ou le prédicat au catalogue de la famille visée.

`iosxe17_audit/`, `iosxe17_update/` et `xe17_runall_local_update/` conservent des packages historiques d’intégration. Les points d’entrée utilisent le code actif à la racine et dans les packages décrits dans le tableau.

## Technologies

Le moteur utilise Python, TTP pour l’extraction, Pydantic et JSON Schema pour les contrats. L’interface repose sur HTML, CSS et JavaScript natif, servis par la bibliothèque HTTP standard de Python. PowerShell prépare et lance l’environnement Windows. Pytest sert aux vérifications automatisées. Les versions des paquets figurent dans [requirements.lock](requirements.lock).

## Validation et fiabilité

Les vérifications associent tests unitaires des parseurs et des prédicats, validation des contrats et tests d’intégration de l’extraction jusqu’au rapport. Elles couvrent la qualification des observations, la provenance, le masquage et la non-régression. Les campagnes indépendantes complètent ces tests en comparant les verdicts et l’applicabilité attendus.

| Domaine | Scénarios couverts par les vérifications |
| --- | --- |
| Administration et segmentation | AAA locale et centralisée, RADIUS et TACACS+, SSH, temporisation des lignes, association d’ACL IPv4 et IPv6. |
| Routage | Authentification et participation OSPF, héritage et paramètres BGP, contextes EIGRP. |
| VPN | Tunnels IPsec et relations entre profils IKEv2, trousseaux de clés et paramètres de tunnel. |
| Supervision et journalisation | Communautés SNMPv2c, utilisateurs et groupes SNMPv3, niveaux Syslog et taille du buffer. |
| Synchronisation et services | Clés et associations NTP, authentification HTTP, syntaxe des bannières WebAuth configurées et état CDP observé. |
| Preuves et confidentialité | Captures partielles, contradictions entre sources, lacunes de couverture, lignes masquées et protection des mots de passe, communautés et clés prépartagées. |

Les [chiffres des catalogues](#référentiels-et-périmètre) décrivent le périmètre fonctionnel. Le taux de décisions conclusives dépend des entrées et du profil. Dans le diagnostic de couverture XE, les totaux distinguent les commandes non reconnues, reconnues mais non validées, validées mais non projetées et projetées au sein des familles instrumentées.

## Sécurité et limites

- Le serveur écoute localement et analyse les captures fournies par l’utilisateur. La collecte sur les équipements et l’application des remédiations relèvent de l’opérateur.
- Les sorties publiques masquent les catégories sensibles prises en charge, dont les mots de passe, communautés SNMP et clés prépartagées. Les rapports peuvent encore contenir des informations d’inventaire ou d’adressage. Relire les exports avant de les partager et limiter l’accès aux entrées.
- La preuve distingue les propriétés configurées des observations et les déclarations de collecte de leur qualification. Une invite concordante et une date déclarée ne permettent pas d’authentifier l’équipement, l’origine physique ou la fraîcheur de la capture.
- Les conclusions dépendent des commandes prises en charge, de la couverture de l’entrée et, pour certains contrôles, du contexte métier ou de la topologie. L’outil fournit des constats techniques à l’appui d’un audit, sans certification CIS.

| Limite | Valeur |
| --- | ---: |
| Configuration CLI pour l’analyse web | 2 Mio |
| Corps d’une requête HTTP | 12 Mio |
| Durée maximale du processus d’analyse | 120 secondes |
| Captures complémentaires par analyse | 16 |
| Taille d’une capture complémentaire | 256 Kio |
| Taille cumulée des captures complémentaires | 1 Mio |

## Documentation complémentaire

- [Parsing et normalisation IOS XE 17](docs/IOS_XE_17_PARSING_NORMALIZATION.md)
- [Intégration du référentiel CIS IOS XE 17](docs/IOS_XE_17_CIS_AUDIT_INTEGRATION.md)
- [Qualification de `show running-config all` et des observations](docs/IOS_XE17_RUN_ALL_LOCAL_AUDIT.md)
- [Audit enrichi et parcours web XE 17](docs/IOS_XE17_DYNAMIC_EVIDENCE_UI.md)
- [Format d’export de l’audit JSON](docs/SIMPLIFICATION_JSON_AUDIT_CIS.md)
- [Dossier technique sur les observations opérationnelles](docs/phase_show_evidence/)
- [Schéma JSON de `RouterContractV1`](schemas/router_contract_v1.schema.json)

## Contexte académique et auteurs

Ce travail s’inscrit dans un projet tutoré de **SUP’COM** consacré à l’audit et à l’analyse des configurations de routeurs, proxys et SD-WAN. Le dépôt réalise la chaîne d’analyse des configurations de routeurs Cisco.

**Auteurs** · Achref Mansouri et Mohamed Amine Ouni.

## Juniper Junos OS — MX/vMX

Le pipeline Junos accepte les configurations hiérarchiques, `display set` et XML. Il conserve les faits natifs et leur provenance dans une enveloppe versionnée autour de `RouterContractV1`. Le catalogue CIS Juniper OS v2.1.0 contient 178 recommandations : 148 évaluateurs et 30 revues manuelles. Un évaluateur peut conclure `NEEDS_REVIEW`; ce nombre ne signifie pas 148 contrôles automatiquement validés. Voir la [couverture et ses limites](docs/juniper/COVERAGE_REPORT.md) et les [validations](docs/juniper/VALIDATION_REPORT.md).

Exemple complet, depuis la racine du dépôt, avec une configuration **synthétique**. Le dossier de sortie doit être nouveau :

```powershell
.\.venv\Scripts\python.exe routeur/audit_cli.py routeur/tests/juniper_fixtures/scenarios/provider_edge.conf --output tmp/junos-example --benchmark CIS_JUNIPER_OS_V2_1_0 --os-family junos --configuration-source committed --input-completeness complete --source-format hierarchical --profile-level 2
```

L'archive contient `normalized.json`, `audit.json` et `report.html`. Pour une analyse enrichie, utiliser `scenarios/enriched.conf` et ajouter `--observations routeur/tests/juniper_fixtures/scenarios/enriched_version.json`; l'archive contient alors aussi `operational_evidence.json`. Un contexte métier local peut être fourni avec `--context chemin/context.json`, par exemple `{"required_management_services":["ssh"]}`. N'indiquer `complete` et `committed` que si la provenance et la portée de l'entrée le justifient.

Pour la normalisation seule :

```powershell
.\.venv\Scripts\python.exe routeur/cli.py routeur/tests/juniper_fixtures/scenarios/provider_edge.conf --output tmp/junos-normalized --os-family junos
.\.venv\Scripts\python.exe routeur/webapp.py
```

Dans le dashboard local, choisir Juniper Junos, la source et sa complétude, puis le profil CIS. Le contexte JSON et les captures manuelles restent séparés. Le serveur écoute sur `127.0.0.1:8000`; aucun accès à un routeur ni aucune remédiation ne sont exécutés. L'API `/api/analyze` utilise les mêmes champs, avec `os_family: "junos"` et `benchmark: "CIS_JUNIPER_OS_V2_1_0"`.

Documentation : [architecture](docs/juniper/ARCHITECTURE_DECISION.md), [mapping](docs/juniper/NORMALIZATION_MAPPING.md), [preuves opérationnelles](docs/juniper/OPERATIONAL_EVIDENCE.md), [matrice CIS](docs/juniper/CIS_CONTROL_MATRIX.json), [sources](docs/juniper/SOURCES.md), [checkpoint](docs/juniper/PROGRESS.md). Les versions historiques du benchmark ne constituent pas une validation de toutes les versions Junos; les exigences cryptographiques de 2020 sont signalées séparément d'une politique moderne.

## Huawei VRP 8 — parsing et normalisation

Le pipeline `huawei_vrp8` utilise TTP pour traiter les exports UTF-8 de `display current-configuration include-default`. Il reconnaît un sous-ensemble documentaire pour NetEngine 8000 M14, M8 et M4 sur `V800R023C00SPC500`. NE40E est accessible pour le diagnostic natif, avec une qualification de projection indéterminée. Les exports ordinaires, `all` et `inactive` sont disponibles pour l'examen des déclarations et des marqueurs.

```powershell
.\.venv\Scripts\python.exe routeur/cli.py routeur/tests/huawei_fixtures/synthetic_basic.cfg --output tmp/huawei-example --os-family huawei_vrp8 --platform 'NetEngine 8000 M8' --release V800R023C00SPC500 --export-kind include-default
```

`normalized.json` contient les déclarations Huawei, les faits natifs, les diagnostics de qualification et le champ `common`. Ce dernier contient la projection partielle validée de RouterContractV1 ou `null`. Les lignes physiques restent disponibles dans `parsed.statements` et `facts[].lines`. L'option `--os-family auto` reconnaît un en-tête VRP 8 ou un écho caractéristique, et un fragment constitué d'interfaces demande une sélection explicite. Indiquer la complétude uniquement si elle est établie par la collecte.

Depuis le dossier `routeur`, `from huawei import normalize_configuration` fournit l'enveloppe Pydantic. Les fonctions `parse_huawei` et `normalize_huawei` permettent d'inspecter chaque étape. `cli.normalize()` et `cli.convert_file()` acceptent `os_family="huawei_vrp8"` avec les mêmes métadonnées. Le mode `python -m huawei` fournit trois fichiers de diagnostic natif, projection et couverture.

Les chemins d'audit restent dédiés à Cisco et Junos. Voir [la couverture Huawei](docs/huawei/COVERAGE_REPORT.md), [les mappings](docs/huawei/NORMALIZATION_MAPPING.md) et [les tests reproductibles](docs/huawei/VALIDATION_REPORT.md).
