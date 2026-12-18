# Architecture Juniper MX / Junos — décision exécutée

L'intégration autorisée le 8 décembre 2026 remplace le statut de préparation J0. Les résultats et limites de validation sont suivis dans [PROGRESS.md](PROGRESS.md). Les paragraphes de l'étude J0 conservés plus bas sont historiques; leurs chemins proposés ne décrivent pas les modules finalement créés.

## Décision et implémentation effectives

Approche hybride par constructeur : conserver TTP et les deux parcours Cisco, ajouter des adaptateurs Junos hiérarchique, set et XML vers des faits structurés et des prédicats déterministes. Aucune traduction en pseudo-CLI IOS, aucun LLM à l'exécution, aucun framework d'orchestration applicatif.

| Frontière | Code effectif | Responsabilité |
| --- | --- | --- |
| Sélection | `routeur/platforms.py:identify`, entrées CLI et HTTP | Suggestion positive de famille/format; benchmark et famille doivent concorder. Les API Cisco gardent leurs défauts historiques; une entrée Junos identifiée y est rejetée. |
| Syntaxe | `routeur/juniper/parser.py:parse`, `tokenize` | Adaptateurs set/accolades/XML, limites, positions physiques, chaînes et listes, inactifs et ordre. XML sans DTD/entités externes. Scripts de modification et captures syntaxiquement invalides refusés. |
| Normalisation | `juniper/normalize.py:normalize`, `resolve` | Feuilles sœurs des options cumulées, groupes littéraux et priorités locales, masquage contextuel et états non résolus par portée. Les valeurs littérales citées restent distinctes des directives. |
| Modèles | `juniper/models.py:JunosConfiguration`, `Fact`, `BusinessContext` | Enveloppe versionnée contenant le cœur V1 inchangé, déclarations et faits effectifs, provenance et contexte métier explicite. Aucun login class converti en VTY. |
| Preuves | `juniper/evaluation.py:View`, sceau privé dans `normalize.py` | Pas de confiance accordée à un JSON importé. Source, complétude, références, observations et defaults qualifiés restent distincts. Agrégation universelle FAIL si un objet viole, sinon revue si incomplet. |
| Audit | `juniper/catalog.py`, `rules.py:AUTOMATED_RULES`, `audit.py:audit_configuration` | 178 entrées provenant de la matrice, 148 prédicats Automated explicites, 30 recommandations Manual conservées en revue assistée. Modèles communs AuditReport/Finding/Evidence et statuts réutilisés. |
| Opérationnel | `juniper/operational.py`, `View.qualified_platform`, helpers PKI | Captures manuelles allowlistées, XML et texte qualifiés, certificats publics vérifiés localement. Une observation ne réécrit jamais la configuration; les sources de preuve utilisées sont liées au finding. |
| Orchestration | `juniper/operation.py:analyze_request`, `web_analysis.py`, `webapp.py`, `audit_cli.py` | Reconstruction de la transaction depuis configuration/captures brutes, worker isolé, validation de la réponse, catalogue/manifeste, profils, affichage et exports existants. |

Les modules plats sous `routeur/juniper/` réduisent le nombre de points d'extension partagés. RouterContractV1 n'a pas été modifié. Les seules extensions des modèles communs sont des valeurs Junos supplémentaires dans les scopes et une union de réponses; les payloads Cisco restent identiques.

## Expérience ayant confirmé le choix

`python -m juniper.compare --output docs/juniper/PARSER_EXPERIMENT.json` compare réellement le parseur spécialisé et le template TTP Juniper installé, sur sept cas annotés d'adresses actives (set, hiérarchique, XML, deactivate, groupe appliqué/non appliqué, commentaires/chaînes). Le parseur réussit 7/7, sans adresse fausse positive ou manquée. Le template donne 1/7 résultats qualifiés corrects; seuls deux cas ont son format d'entrée requis, et deactivate laisse une adresse faussement active. Les formats hors préconditions ne sont pas des bugs de TTP : ils démontrent le besoin d'un adaptateur supplémentaire. Le template exige un export set avec héritage déjà développé et ne conserve pas les positions nécessaires à nos preuves.

Le fichier JSON conserve durées et pics mémoire réellement observés, sur un passage synthétique incluant les frais d'import. Ce n'est ni un benchmark statistique ni une mesure globale d'exactitude CIS. La suite indépendante couvre aussi listes, valeurs multilignes, ordre des termes, wrappers XML, priorités et limites. Un exemple public MX480/14.2 anonymisé a été conservé avec sa licence; son absence de point-virgule après un champ masqué provoque le rejet attendu. Il ne qualifie pas Junos 14.2.

## Limites conservatrices assumées

Groupes conditionnels/wildcards, apply-path, interface-range et héritage non résolu ne sont pas simulés approximativement : les portées affectées sont indéterminées et les décisions concernées restent en revue. Une configuration avec expansion native peut être importée comme une source distincte, sans authentifier sa provenance. Les règles Manual et la preuve de connectivité NTP au démarrage ne deviennent pas des PASS par simple présence d'une commande. Les écarts entre exigences 2020 et recommandations modernes sont séparés du verdict CIS.

## Étude J0 conservée — historique

## Références externes inspectées

Lectures GitHub ciblées via le connecteur, sans clone ni exécution de code tiers. Les suites annoncées par les projets ne constituent pas des validations indépendantes.

| Référence / instantané | Observations vérifiées | Réutilisation envisagée et limites |
| --- | --- | --- |
| ConfigIQ, `Sivaguru-2008/network-compliance`, commit `b53f637f4034262769ae734d20b4cf85bb421941`, 2026-11-27 | [JunosParser](https://github.com/Sivaguru-2008/network-compliance/blob/b53f637f4034262769ae734d20b4cf85bb421941/auditor/parsers/junos.py) produit des statements depuis set/accolades; activité calculée après collecte des chemins deactivate; un deactivate ultérieur désactive aussi un set antérieur et ses descendants. `find()` filtre les actifs. `parse` et `_normalize_*` construisent observations, transports, timeout converti en secondes, ACL de management, AAA, SNMP, syslog et NTP. | Exemple utile de séparation syntaxe/observations et provenance. [SecurityBaselineModel / ParserProvenance](https://github.com/Sivaguru-2008/network-compliance/blob/b53f637f4034262769ae734d20b4cf85bb421941/auditor/models/baseline.py) portent états, évidence, identité du parseur et empreinte. Ce modèle n'est pas RouterContractV1. Pas de résolution de groupes/héritage observée. |
| ConfigIQ, tests et règles | [test_parser_junos.py](https://github.com/Sivaguru-2008/network-compliance/blob/b53f637f4034262769ae734d20b4cf85bb421941/tests/test_parser_junos.py) couvre parité set/accolades, inactive, deactivate du parent, provenance et citations. [loader.py:discover_packs/load_framework](https://github.com/Sivaguru-2008/network-compliance/blob/b53f637f4034262769ae734d20b4cf85bb421941/auditor/rules/loader.py) assemble framework, intentions communes et remédiations constructeur, avec parcours SQLite puis fichiers. [security_controls.json](https://github.com/Sivaguru-2008/network-compliance/blob/b53f637f4034262769ae734d20b4cf85bb421941/auditor/rules/security_controls.json) contient des prédicats sur faits normalisés; ne pas supposer un catalogue YAML Juniper. | README se présente comme prototype et annonce une grande suite; ni suite exécutée ni qualification MX démontrée ici. Les correspondances CIS tierces ne prouvent pas l'exactitude normative. [Licence Apache-2.0](https://github.com/Sivaguru-2008/network-compliance/blob/b53f637f4034262769ae734d20b4cf85bb421941/LICENSE); si copie future, vérifier notices, attribution et provenance des fichiers concernés. Aucun code copié en J0. |
| ConfigSentry, commit `954eb2d323f91f5e6ddb77abed67dd6c028ceed4`, 2026-10-26 | [JunosConfig, _braces_to_set, _set_lines](https://github.com/Piriyangan/ConfigSentry/blob/954eb2d323f91f5e6ddb77abed67dd6c028ceed4/configsentry/parsers.py) aplatisse set/accolades et exclut inactive en accolades. `_set_lines` conserve les lignes set sans appliquer deactivate aux statements précédents. [engine.py](https://github.com/Piriyangan/ConfigSentry/blob/954eb2d323f91f5e6ddb77abed67dd6c028ceed4/configsentry/engine.py) applique directement patterns/YAML et produit preuve textuelle avec positions. | Bonne illustration de catalogues séparés par plateforme; pas de normalisation commune comparable à V1. Le défaut deactivate exclut une réutilisation directe pour notre audit. Pas de résolution d'héritage constatée. |
| ConfigSentry, règles et tests | [rules/junos.yaml](https://github.com/Piriyangan/ConfigSentry/blob/954eb2d323f91f5e6ddb77abed67dd6c028ceed4/configsentry/rules/junos.yaml) contient 20 règles propres au projet; [tests/test_audit.py](https://github.com/Piriyangan/ConfigSentry/blob/954eb2d323f91f5e6ddb77abed67dd6c028ceed4/tests/test_audit.py) et samples Junos : parité des statuts set/accolades pour certains cas, inactive en accolades; deactivate set non couvert dans les tests inspectés. | Un seul commit retourné par l'API lors de la recherche : maturité limitée à ce qui est observable. [MIT](https://github.com/Piriyangan/ConfigSentry/blob/954eb2d323f91f5e6ddb77abed67dd6c028ceed4/LICENSE); attribution requise en cas de copie future. Les identifiants locaux ne sont pas des identifiants CIS vérifiés. |
| CiscoConfParse2, commit `003b131f7557d649a91a8f8ef4910358a5fc07eb`, 2026-12-05, version annoncée 0.9.24 | [CiscoConfParse.handle_ccp_brace_syntax, convert_junos_to_ios, BraceParse](https://github.com/mpenning/ciscoconfparse2/blob/003b131f7557d649a91a8f8ef4910358a5fc07eb/ciscoconfparse2/ciscoconfparse2.py) convertissent accolades en relations parent/enfant indentées. `BraceParse` reconstruit des indices : une ligne logique n'est pas garantie égale à une ligne physique originale. [tests/test_Models_Junos.py](https://github.com/mpenning/ciscoconfparse2/blob/003b131f7557d649a91a8f8ef4910358a5fc07eb/tests/test_Models_Junos.py) vérifie interfaces/units/relations et contient un xfail sur is_intf. | Bibliothèque généraliste avec tests et activité récente, sans preuve de résolution sémantique des groupes/deactivate dans les chemins inspectés. Set requiert un adaptateur; aucun mapping V1 fourni. [pyproject.toml](https://github.com/mpenning/ciscoconfparse2/blob/003b131f7557d649a91a8f8ef4910358a5fc07eb/pyproject.toml) : Python >=3.11, GPL-3.0-only et plusieurs dépendances supplémentaires, dont PyYAML>=6.0.4 face à notre verrou 6.0.3. Compatibilité de redistribution à examiner avant adoption; aucune installation proposée en J0. |

## Référentiel officiel et périmètre MX

La [page CIS Juniper](https://www.cisecurity.org/benchmark/juniper) affiche **Juniper OS 2.1.0**. Elle annonce un PDF gratuit pour usage non commercial et renvoie vers un [formulaire de téléchargement](https://learn.cisecurity.org/benchmarks); les archives passent par WorkBench. L'accès web n'a pas livré le PDF, mais un document local est apparu pendant J0 à la racine : [CIS Juniper OS Benchmark v2.1.0](<../../../CIS_Juniper_OS_Benchmark_v2.1.0 PDF.pdf>). Il n'a été ni créé ni modifié par cette mission et n'est pas à publier automatiquement.

Inspection visuelle de la couverture et des pages imprimées 1 et 11 (pages PDF 1, 2 et 12) : **v2.1.0, 23 novembre 2020**, 498 pages PDF. SHA-256 : `9b3eec47f323bce1b46425d03bd892196f6d4b3d9442bbb27d8dc703450942ac`. L'Overview inclut explicitement MX dans le socle JUNOS et cite des essais sur **MX240 / Junos 15.1R7** et **vMX / 18.3R1.9**. Il exclut de son périmètre certaines fonctions spécifiques SRX et EX/QFX. Cela établit une portée MX historique, pas une qualification de toute image Junos récente. Les profils et exigences individuelles restent à lire de façon ciblée en J4; aucun identifiant de contrôle Juniper n'a été produit.

La page imprimée 1 renvoie aux [conditions CIS SecureSuite](https://www.cisecurity.org/cis-securesuite/cis-securesuite-membership-terms-of-use/), dont l'URL actuelle redirige vers les conditions par produit; la rubrique Free PDF Use y pointe vers [CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/legalcode). Disponibilité locale et autorisation de redistribution/intégration commerciale sont distinctes; les droits pour l'usage final restent à qualifier. Le prérequis de disponibilité du document est donc levé, mais la qualification normative par version et contrôle reste nécessaire.

La documentation Juniper publique est accessible, certaines URL redirigent vers HPE. Les pages [display set](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-pipe-display-set.html), [deactivate](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/deactivate.html) et [display inheritance](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-pipe-display-inheritance.html) établissent les distinctions entre export, inactivité et héritage. Les [groupes](https://www.juniper.net/documentation/us/en/software/junos/cli/topics/topic-map/configuration-groups-usage.html) peuvent dépendre du modèle, de la Routing Engine et du temps. Les [logical-systems](https://www.juniper.net/documentation/us/en/software/junos/logical-systems/topics/topic-map/security-logical-systems-for-routers-and-switches.html) ont leur propre contexte sur MX; support et limites dépendent de la plateforme/version. Ces documents ne démontrent pas l'applicabilité de CIS 2.1.0 à toute la gamme. Aucun numéro de Junos cible ni modèle MX du futur déploiement n'a été fourni; Junos OS Evolved reste un périmètre distinct à qualifier.

## Comparaison des approches

Évaluation d'architecture, sans prototype exécuté. « À développer » n'est pas une fonctionnalité déjà disponible.

| Critère | TTP Junos | CiscoConfParse2 | Python spécialisé | Hybride recommandé |
| --- | --- | --- | --- | --- |
| Couverture syntaxique | Patterns adaptés à des commandes connues; grammaire globale à ajouter | Accolades/relations; sémantique réseau partielle | Grammaire contrôlée, périmètre explicite à développer | Parseurs dédiés par constructeur; règles communes après mapping |
| Hiérarchique | Prétraitement lexical nécessaire pour chaînes, accolades, listes et commentaires | Natif pour arbres d'accolades | Tokenizer + arbre avec positions | Python Junos; TTP Cisco conservé |
| Set | Templates possibles mais tokenizer/chemins nécessaires | Adaptation de chemins nécessaire | Même arbre que les accolades | Un seul modèle intermédiaire Junos |
| inactive/deactivate | Logique extérieure aux templates | Pas de garantie sémantique établie | Marqueurs et préfixes d'activité à développer | État syntaxique conservé, vue active séparée |
| Groupes/héritage | Résolveur supplémentaire | Non démontré | Résolution bornée ou état non résolu | Pas de simulation générale de Junos au premier incrément |
| Lignes sources | Numérotation possible, transformations à tracer | Indices après conversion à qualifier | Spans physiques dès le lexer | Provenance de l'entrée à chaque fait et héritage |
| Fiabilité | Risque de correspondances partielles hors grammaire | Bon outil de requête; pas une preuve de configuration effective | Contrôle des erreurs et de la couverture; effort initial réel | Erreurs bloquantes pour le périmètre affecté, pas d'absence implicite |
| Contrat | Mapping requis, templates Cisco inutilisables directement | Mapping requis | Mapping typé explicite | Cœur V1 limité + données Junos typées |
| Maintenance/effort | Faible pour set simple; fort dès sémantique avancée | Intégration syntaxique moyenne, sémantique toujours à faire | Effort initial moyen/élevé, surface bornée | Pas de refonte du normalizer Cisco |
| Dépendances | Déjà installé | GPL et nouvelles dépendances/verrou à résoudre | Bibliothèque standard envisageable | Aucune nouvelle dépendance présumée |
| Extension future | Templates nouveaux par plateforme | Requêtes multi-constructeurs | Adaptateurs spécifiques | Registre minimal réutilisable Huawei/Nokia, sans anticiper leurs modèles |

Choix : **hybride à l'échelle de l'application**, avec parseur Python spécialisé pour Junos et TTP inchangé pour Cisco. Pas de conversion en pseudo-commandes IOS; pas d'ajout automatique de CiscoConfParse2. Le parseur Junos doit traiter syntaxe réelle, chaînes échappées, commentaires, listes, multiples statements par ligne, nœuds inactifs et erreurs/troncatures. Les scripts arbitraires activate/delete/replace/insert/rename ne sont pas assimilés à un export final : les refuser ou dégrader explicitement le périmètre affecté tant qu'ils ne sont pas pris en charge.

## Architecture cible minimale

```mermaid
flowchart TD
    A[Entrée et contexte plateforme] --> R[Registre plateforme / format]
    R --> C[Chaîne Cisco TTP existante]
    R --> J[Lexer et arbre Junos avec positions]
    J --> V[Vue active et qualification de l'héritage]
    V --> M[Mapping Junos typé]
    C --> N[Document commun et preuves liées à l'opération]
    M --> N
    O[Captures opérationnelles par plateforme] --> Q[Résolution qualifiée]
    N --> Q
    Q --> B[Sélection explicite du benchmark et évaluateurs]
    B --> F[Findings / preuves / recommandations / rapports]
```

- **Conserver** les chemins Cisco, modèles de findings, contrôles de sources, masquage, limites, principe de transactions et rapporteurs. Ne réutiliser des helpers neutres qu'après examen de leurs préconditions.
- **Généraliser au point d'entrée**, par un petit registre, sans framework de plugins : clé `(vendor, os_family)` et format explicite/qualification. Une détection automatique peut suggérer; en cas de conflit/ambiguïté, rejeter ou demander une plateforme, jamais revenir silencieusement à Cisco. Compatibilité des arguments historiques ios/iosxe conservée.
- **Nouveaux modules proposés**, non créés : `routeur/platforms.py` pour le registre; `routeur/parser/junos/{lexer,syntax,active}.py`; `routeur/normalizer/junos/{mapping,facts}.py`; `routeur/schemas/junos_facts_v1.py`. Garder l'arbre syntaxique interne au parsing. Le mapping n'exécute pas l'audit.
- Groupes : stocker déclarations et références, exclusions et activité. Au premier incrément, les dépendances non résolues rendent les faits concernés inconnus. Une exportation avec héritage déjà développé peut être une source supplémentaire qualifiée, avec format, commande, positions et limites propres; ne pas confondre cette source avec la déclaration originale ni avec l'état opérationnel. Développer un résolveur complet seulement si le corpus justifie son coût.
- **Sélection normative** : registre distinct par constructeur, OS, version du benchmark et profil; qualifier modèle/version du device et source. Catalogue Juniper et évaluateurs séparés dans `audit/catalog/` et `audit/rules/`; aucun fallback IOS. Mutualiser l'exécution et les invariants de verdict, pas les exigences Cisco.
- **Opérationnel** : registre de commandes par plateforme, nouveaux adaptateurs Junos, même séparation capture/résultat/transaction. Ne pas réutiliser les commandes ou defaults Cisco sous prétexte de noms proches.

## Normalisation et compatibilité

Projection immédiate envisageable sans modifier V1 : `Device.vendor/platform/software_version`, hostname, IP, interfaces natives `ge-*/xe-*/et-*`, units via parent/index, NTP et propriétés SSH réellement équivalentes. Laisser les autres données inconnues, et qualifier la complétude par domaine. `disable` administratif est distinct d'une instruction inactive; une absence de service ne prouve pas un défaut effectif. L'ordre des termes de filtre/policy doit survivre au parsing.

Pour couvrir login classes, filtres firewall/termes/actions, policy-statements, groupes et contexte logical-system, proposer en J1 une **enveloppe opt-in versionnée** contenant un `RouterContractV1` inchangé, un contexte plateforme et des faits Junos strictement typés. Les API Cisco et leur JSON restent identiques; les consommateurs historiques ne reçoivent pas l'enveloppe. La provenance et les observations restent des objets séparés liés à l'opération, pas des valeurs effectives injectées dans V1.

Une alternative serait `Extensions.juniper` optionnelle avec exclusion à None. Cela préserve les anciens payloads Cisco, mais les anciens validateurs `extra='forbid'` rejetteraient les nouveaux payloads Junos : ce n'est **pas** une compatibilité universelle. Si un contrat unique enrichi devient nécessaire, introduire une version négociée et des adaptateurs explicites avec fixtures de compatibilité, sans relâcher globalement les contraintes V1. Ne pas coder cette évolution en J0.

## Stratégie d'audit et décisions restantes

Réutiliser le modèle PASS/FAIL/NEEDS_REVIEW/NOT_APPLICABLE, la distinction exécution/applicabilité et la provenance au niveau du fait. Étendre ou versionner les scopes actuellement Cisco avant une réponse Juniper. Chaque règle future devra relier source normative, faits requis, complétude, conditions de plateforme, besoin opérationnel et preuve. Un héritage non résolu bloque uniquement les décisions qu'il peut changer; il ne justifie ni PASS ni N/A.

Préconditions à trancher en prochaine mission : modèle(s) MX et version(s) Junos exacts; statut d'export committed/candidate et portée complète/partielle; qualification des contrôles du PDF CIS disponible et droits de l'usage final; corpus anonymisé jumelé set/hiérarchique, groupes et logical-systems; périmètre d'héritage initial; choix définitif enveloppe/contrat versionné. Ces manques bloquent une affirmation de conformité et la livraison de J4, pas la rédaction du setup J0. Aucune licence du projet local n'a été trouvée dans les fichiers suivis nommés LICENSE; la compatibilité d'une dépendance GPL ne peut donc pas être présumée.
