# Finalisation de l’audit autonome Huawei

La V1.1 est disponible sous l’identifiant `huawei-netengine-v1.1`. Le CLI, l’API Python et le batch ont été exercés sans métadonnées ni politique. Les 69 identifiants d’origine restent présents et reliés à leur exigence originale. La V1.0 reste sélectionnable pour les audits historiques avec politique approuvée.

## Bilan mesuré

| Indicateur | V1.0 rejouée | V1.1 |
|---|---:|---:|
| Configurations originales traitées | 15/15 | 15/15 |
| Contrôles examinés sur le corpus | 1 035 | 1 035 |
| Directives reconnues | 502/565 | 562/565 |
| Directives inconnues | 63 | 3 |
| Faits natifs déclarés | 493/522 | 579/608 |
| Références exportées résolues | 20/20 | 46/46 |
| Contrôles distincts ayant comparé des valeurs | 5/69 | 24/69 |
| Comparaisons par objet | 44 | 151 |
| PASS | 18 | 77 |
| FAIL | 3 | 16 |
| NOT_APPLICABLE | 88 | 428 |
| NOT_VERIFIABLE | 926 | 514 |

Les empreintes des 15 entrées coïncident. Les 565 directives excluent les 219 lignes de structure. Les 46 références sont des résolutions de liens exportées dans ce corpus. Elles ne mesurent pas l’exhaustivité des relations Huawei possibles. Les verdicts V1.0 et V1.1 ont parfois des portées différentes. Les 428 exclusions incluent les inventaires vides de constats techniques facultatifs, par exemple l’intégrité d’une liaison non déclarée. [Statistiques calculées](BEFORE_AFTER_STATISTICS.json).

Les 69 exigences ont été examinées. **47 sont évaluables depuis la configuration seule dans le périmètre documenté**, dont 13 directes, 7 fondées sur une exigence documentée et 27 reformulées en constats techniques. **22 restent contextuelles**. Les 27 constats techniques conservent la limite par rapport à l’exigence métier d’origine. [Matrice des 69 contrôles](CONTROL_ANALYSIS.csv).

Les **55 configurations indépendantes** ont produit **161 verdicts concordants sur 161 attendus** via le CLI de production. Les 69 contrôles ont au moins un oracle explicite de bout en bout. Les 47 contrôles autonomes ont effectivement atteint un comparateur. Parmi eux, 46 ont exercé un PASS et un FAIL. Pour MP-21, le profil de chiffrement recommandé a produit PASS et une valeur non documentée a produit NOT_VERIFIABLE. Un chiffrement explicitement interdit et qualifié en syntaxe serveur R023 reste à établir pour valider sa branche FAIL. Quatre mutations sur quatre ont été détectées. [Oracles et résultats](EXPECTED_VS_ACTUAL.csv) · [Mutations](MUTATIONS.csv).

## Corrections réalisées

- Catalogue versionné et rapports JSON et HTML alignés sur l’exigence effectivement évaluée. Les preuves indiquent les objets, les lignes et les faits nécessaires lorsqu’ils manquent.
- Inventaire VTY indépendant de la présence d’une protection. Détection des plages ambiguës et de la liaison ACL IPv4 absente, vide ou ambiguë. Chiffrements, MAC, KEX et algorithmes de clé SSH sont évalués dans leur domaine documentaire.
- Vérification de la définition des VRF, des objets constituant un chemin de trafic, des ACL et de la chaîne NTP. Distinction entre destination locale, destination distante acceptable et serveur approuvé par l’organisation.
- Qualification des variantes Console, VTY, SSH, Syslog, NTP, MIB, ACL avancées, RP, IPv6 et ARP utiles à la décision. TTP reste le point d’extraction.
- Contrôles de cohérence MSS, de blocage USM explicite et de traitement RH0 ajoutés dans leur portée documentée. [Règles de décision](VERDICT_RULES.md) · [Références](DOCUMENTARY_VALIDATION.md) · [Architecture](ARCHITECTURE_AND_TESTS.md).

## Indéterminations

Les 514 résultats indéterminés se répartissent entre 330 exigences contextuelles, 118 déclarations absentes ou ambiguës, 38 portées d’écoute non explicites, 13 déclarations non résolues, 10 transports Syslog implicites, 3 indéterminations liées à une directive et 2 décisions RH0 absentes. Ce classement compte la première raison portée par un objet indéterminé pour chaque constat. Les preuves par objet gardent les motifs associés. Aucun résultat n’a pour motif principal l’absence de politique CORE-B.

Trois directives restent inconnues sur les 565. Le type ND non qualifié, la variante globale de désactivation DCN et l’entrée ARP statique restent signalés. Les sorties de laboratoire ne permettent pas de conclure à la complétude du vocabulaire sur des équipements réels. Les contrôles de présence ou de référence ne démontrent ni l’usage runtime ni la conformité métier. [Analyse des directives](UNKNOWN_DIRECTIVES.csv) · [Limites](REMAINING_LIMITATIONS.md).

## Utilisation et résultats

Voir le [guide](USAGE.md), le [rapport de non-régression](REGRESSION_REPORT.md) et l’[archive de la campagne originale](../../huawei_batch_results/Huawei_Batch_20261214T223430_306030Z.zip). Les résultats détaillés d’acceptation sont consultables sous `tmp/huawei_autonomous_acceptance_verified` dans le workspace.
