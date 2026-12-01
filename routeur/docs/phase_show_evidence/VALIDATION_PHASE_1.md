# Phase 1 — Infrastructure des preuves complémentaires

Le worker accepte désormais une configuration et des captures manuelles dans la même transaction. Le rapport CIS évalue toujours 88 contrôles, dont trois manuels. Sur les six LAB de référence, les 528 couples verdict/applicabilité correspondent aux exports validés. Le [détail par contrôle](comparaison_528.csv) contient les valeurs de référence et les valeurs observées.

## Point de départ

La branche locale `main` était à `2df47cf`. Le diff suivi était vide. Les éléments non suivis préexistants étaient `.codex/`, `AGENTS.md` et `MISSION_CODEX_AUDIT_SHOW.md`. Le dernier commit contient notamment les corrections de résolution BGP/OSPF et des objets SNMP et IPsec des LAB-E/F. La mission prise en compte est celle de la racine.

L’environnement utilisé est le Python 3.12.14 du venv du dépôt. Le verrou inclut Pydantic 2.14.1, TTP 0.10.1 et pytest 8.4.2. La phase utilise ces dépendances et la bibliothèque standard. Le PDF local CIS Cisco IOS 15 v4.1.1 ARCHIVE, dans les Téléchargements, a l’empreinte SHA-256 du catalogue, `7a54074e91143d1ad6ecea3964d1ed4948775d01a863cfb53ab54d1facd4ed34`.

## Contrat et intégration

| Élément | Décision |
|---|---|
| Entrée | `POST /api/analyze` et `cis_operation.analyze` acceptent `audit_mode`, `show_outputs` et `security_context`. Le mode par défaut est `configuration_only`. Le mode `enriched` accepte zéro capture. Le schéma rejette les faits précalculés et les champs supplémentaires. |
| Ressources | Maximum de 16 captures, 256 Kio UTF-8 par sortie et 1 Mio cumulé. Le worker conserve les limites HTTP existantes et son délai de 120 secondes. Les commandes sont des identifiants locaux. Le registre ne déclenche aucune exécution sur un équipement. |
| Registre | Douze commandes de base. Les arguments acceptés couvrent les numéros absolus de ligne, les noms d’interface et les noms ou numéros d’ACL. La casse des interfaces est normalisée. Une commande hors registre est rejetée à l’entrée. Une commande reconnue sans adaptateur produit `UNSUPPORTED` si son enveloppe est exploitable. |
| Prétraitement | Le lecteur traite BOM, CRLF, couleurs SGR, prompts et échos. Il signale notamment pagination, marqueurs de troncature, contrôles de terminal inattendus, erreurs CLI, filtres et divergence de commande. Il préserve la réponse négative documentée de `show snmp` pour son futur adaptateur. |
| État d’une capture | Identifiant dans l’opération, cible et portée, heure déclarée avec fuseau, comparaison des noms d’équipement disponibles, version du lecteur, état de parsing, couverture par champ, valeurs typées et diagnostics fermés. L’inventaire déclaré complet doit également être reconnu exhaustif par un adaptateur. La complétude porte sur la cible de la commande. |
| Inconnues et conflits | Une sortie vide produit `INVALID`. Un marqueur de pagination produit une capture incomplète. Les entrées répétées pour une cible sont signalées et écartées de la qualification. Des textes différents déclenchent un conflit à examiner, même s’ils ont été collectés à des instants distincts. Les listes métier inconnues et explicitement vides restent distinctes. |
| Transaction | La normalisation produit le document et ses faits de configuration scellés. Le worker vérifie cette preuve vivante, construit les observations depuis les captures brutes et scelle leur projection, déclarations métier incluses. La vérification lie le document, l’identifiant d’opération, la durée de validité de la preuve de configuration et le HMAC des observations. |
| Provenance | Un pointeur opérationnel désigne la source, l’opération, la capture et le chemin d’une valeur typée. La résolution contrôle la couverture, le type et la valeur. Les clés de scellement restent en mémoire. Le DTO public transporte les valeurs prévues au schéma et des codes de diagnostic. |
| Besoins | La réponse enrichie groupe les contrôles par demande, dont 1.1.5 et 1.2.8 pour l’inventaire TTY. Le contexte SNMP déclaré pilote la demande complémentaire de 1.5.1. Le modèle représente aussi les demandes conditionnelles. Les besoins manuels proviennent du statut d’exécution. Deux branches SSH transmettent leur ambiguïté normative et le dispatcher identifie les erreurs internes à leur source. |

Exemple minimal de requête utilisable dès cette phase :

```json
{
  "configuration": "hostname R1\nend\n",
  "audit_mode": "enriched",
  "show_outputs": [
    {"command": "show line", "output": "R1#show line\n--More--", "declared_completeness": "complete"}
  ],
  "security_context": {"snmp_required": null}
}
```

Pour cet exemple, `operational_evidence.captures[0]` indique `PARTIAL`, le diagnostic `PAGINATED` et une complétude qualifiée `partial`. Le champ facultatif `operational_evidence` est omis de la réponse historique. Le contrat du routeur, les exports historiques et le calcul des verdicts conservent leur comportement.

## Contributions et revue indépendante

Les quatre sous-agents personnalisés ont rendu leurs conclusions avant l’implémentation. L’agent principal a effectué les modifications.

| Rôle | Contribution retenue |
|---|---|
| `cisco_expert` | Détecter les filtres et la pagination avant qualification, distinguer identifiant relatif et absolu, préserver la réponse SNMP négative. Sources constructeur : [filtres de commandes](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/fundamentals/command/cf_command_ref/show_through_show_fm_summary.html), [lignes terminal](https://www.cisco.com/c/en/us/td/docs/ios/termserv/command/reference/tsv_book/tsv_s1.html), [état SNMP](https://www.cisco.com/c/en/us/support/docs/ip/simple-network-management-protocol-snmp/7282-12.html). |
| `parsing_engineer` | Raccorder les chemins bibliothèque et worker au même point de construction, conserver la forme du DTO historique, utiliser un espace de pointeurs propre aux captures. |
| `cis_expert` | Séparer présence d’un champ, complétude de l’inventaire et applicabilité. Conserver les deux exclusions du mode actuel, les contrôles manuels et les ambiguïtés identifiées. |
| `qa_reviewer` | Retrouver la configuration de LAB-D, tester les quotas en octets, les preuves rejouées, les conflits et les fuites. Relecture indépendante des nouveaux fichiers et du diff de production, puis contre-vérification des corrections. |

| Défaut reproduit pendant la revue | Correction vérifiée |
|---|---|
| Un adaptateur synthétique renvoyait un champ SNMP pour `show line`. La validation annulait la transaction. | La capture seule devient `INVALID/PARSER_ERROR`. Les autres captures et l’audit restent disponibles. |
| Deux sorties différentes pour `Gi0/1` et `gi0/1` échappaient à la détection des conflits. | Elles partagent maintenant la même cible d’interface et produisent `CONFLICTING_OUTPUTS`. |
| Un décalage horaire `+00:99` passait la désérialisation. | Le schéma rejette les minutes hors plage. |
| Le contrat déclarait `NORMATIVE_AMBIGUITY` sans producteur. | Pour `ip ssh time-out 90`, 2.1.1.1.4 expose ce motif et conserve `NEEDS_REVIEW`. |

Une première collecte pytest a aussi révélé une erreur de syntaxe dans la déclaration du pointeur opérationnel. Elle a été corrigée avant l’exécution des tests fonctionnels. Le QA a finalement confirmé les quatre points du tableau par lecture et appels ciblés en mémoire.

## Tests exécutés

Les commandes suivantes utilisent le Python du dépôt depuis sa racine.

| Exécution | Résultat |
|---|---|
| Avant modification, `.\.venv\Scripts\python.exe -m pytest -q -rs` | 241 réussis, 3 ignorés, 597,14 s |
| Première suite ciblée après correction de la collecte | 29 réussis |
| Après revue, `.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider tests/test_operational_evidence.py --tb=short` | 32 réussis, 13,98 s |
| Suite finale, `.\.venv\Scripts\python.exe -m pytest -q -rs --tb=short` | 273 réussis, 3 ignorés, 512,04 s |
| Tests optionnels avec les captures externes | Avant modification, A et E réussis. Après modification, A, C et E réussis, 19,28 s. |
| `git diff --check` | Code retour 0 |

Les trois sauts de la suite standard proviennent de chemins relatifs à `test/`, qui contient uniquement les artefacts de LAB-F. Pour l’exécution complémentaire, un plugin pytest en mémoire a résolu le chemin du fichier de chacun des trois tests dans les Téléchargements. Exemple reproductible dans le venv :

```python
from pathlib import Path
import pytest

class ExternalLabFiles:
    def pytest_collection_modifyitems(self, items):
        for item in items:
            item.module.Path = lambda relative: Path.home() / "Downloads" / Path(relative).name

targets = [
    "tests/test_aaa_ntp_lab_reliability.py::test_lab_a_reproduction_if_available",
    "tests/test_routing_semantic_coverage.py::test_supplied_lab_c_reproduction_when_available",
    "tests/test_bgp_ospf_audit_resolution.py::test_lab_e_expected_routing_results_if_available",
]
raise SystemExit(pytest.main(["-q", "-p", "no:cacheprovider", *targets], plugins=[ExternalLabFiles()]))
```

Les tests ciblés couvrent notamment le parcours HTTP réel jusqu’au worker, la bibliothèque, les schémas d’entrée/sortie, les états de capture, les dates, les doublons, le canari de confidentialité, les erreurs d’adaptateur, les quotas UTF-8, le rejet de faits fournis par le client, l’expiration, la modification et le rejeu d’une preuve. Les chemins positifs `SUCCESS` et `EMPTY_CONFIRMED` sont exercés avec des adaptateurs synthétiques injectés uniquement dans les tests. Un appel complémentaire avec `provenance_max_bytes=1` a vérifié la provenance dégradée, la présence de l’identité d’opération et l’absence de la balise canari dans la réponse.

## Comparaison des six LAB

Les configurations et exports ont été lus localement dans les Téléchargements. Pour D, le fichier source se trouve dans `IOS15_validation_avancee/`. La sélection vérifie le contenu des 88 cartes et les totaux attendus, puis retient l’export valide le plus récent. Le script imprime son SHA-256 complet. Le rapprochement se fait par identifiant CIS et compare individuellement le verdict et l’applicabilité.

| LAB | HTML retenu | SHA-256 HTML, préfixe | PASS | FAIL | REVIEW | N/A | Écarts sur 88 |
|---|---|---|---:|---:|---:|---:|---:|
| A | LAB-A-CIS-HARDENED (1).html | cd0acd9ac5cc | 71 | 0 | 8 | 9 | 0 |
| B | LAB-B-CIS-WEAK (2).html | ab10aa29e2aa | 2 | 64 | 10 | 12 | 0 |
| C | LAB-C-CIS-MIXED (2).html | 6fbc34d9d081 | 54 | 23 | 8 | 3 | 0 |
| D | LAB-D-OPS-VRF (1).html | 8ef1bf7bb78f | 61 | 3 | 7 | 17 | 0 |
| E | LAB-E-TRANSIT-HUB (2).html | 88b52bee030a | 70 | 10 | 7 | 1 | 0 |
| F | LAB-F-BRANCH-VPN (1).html | d94e714ea7e0 | 44 | 18 | 8 | 18 | 0 |

Commande finale :

```powershell
.\.venv\Scripts\python.exe -m docs.phase_show_evidence.compare_labs --csv docs/phase_show_evidence/comparaison_528.csv
```

Le CSV est créé exclusivement sur un chemin neuf. Pour répéter la vérification, omettre `--csv` ou choisir un nouveau nom. Les six documents normalisés correspondent intégralement aux JSON de référence. Le comparateur vérifie aussi le titre, le statut et le résumé du diagnostic NTP dans les HTML.

Une exécution additionnelle du même comparateur a chargé le moteur `2df47cf` depuis une archive Git temporaire isolée. Pour chaque LAB, les empreintes du rapport d’audit détaillé et des diagnostics complets, preuves incluses, coïncident avec celles du moteur final. Le CSV livré comprend 528 clés uniques et zéro différence.

Le scénario Cisco 1921 IOS 15.4 était également accessible sous deux noms pour un même contenu. Le worker du commit de référence, le worker final en mode configuration seule et le worker final avec une capture synthétique paginée ont donné le même audit de 88 contrôles, le même document normalisé et les mêmes diagnostics. La capture synthétique a produit `PARTIAL`. Seules les comparaisons ont été conservées.

## Fichiers de cette phase

| Fichiers | Intervention |
|---|---|
| `schemas/operational_evidence_v1.py` | Nouveau contrat strict des cibles, observations, déclarations, besoins et pointeurs. |
| `show_parsers/__init__.py`, `registry.py`, `inputs.py`, `preflight.py`, `needs.py`, `transaction.py` | Nouveau package pour le registre, les entrées bornées, le prétraitement, les demandes structurées et le scellement. |
| `cis_operation.py`, `web_analysis.py`, `webapp.py` | Construction partagée dans la transaction, validation, projection publique et transport HTTP. |
| `audit/cis.py` | Transmission optionnelle de codes de motif depuis le dispatcher et deux explications SSH. Les conditions et valeurs de retour des verdicts restent identiques. |
| `tests/test_operational_evidence.py` | Tests unitaires, transactionnels, API et régressions issues de la revue. |
| `docs/phase_show_evidence/` | Présent rapport, [comparateur reproductible](compare_labs.py) et [comparaison individuelle](comparaison_528.csv). |

## Limites du résultat

Le registre de production comporte zéro adaptateur spécifique. Les douze commandes sont reconnues pour l’admission et le diagnostic de leur enveloppe. Les marqueurs de troncature et les échos explicites peuvent être détectés dès cette phase. La reconnaissance positive d’un format, d’une propriété ou d’un inventaire vide exige un adaptateur qualifié. Aucune demande de détail par numéro TTY n’est générée tant que l’inventaire des lignes reste indisponible.

Le nom d’hôte d’un prompt et la date déclarée peuvent documenter une correspondance ou une incohérence. Une capture manuelle reste falsifiable et sa fraîcheur demeure inconnue. Les données reçues dans cette phase ne participent à aucun prédicat CIS. Les essais portent sur l’infrastructure locale, les six scénarios synthétiques et le fichier de configuration 1921. La qualification des formats Cisco par plateforme, l’interface de collecte et le périmètre enrichi de 90 contrôles relèvent des phases suivantes.
