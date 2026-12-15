# Huawei V2.0.1 — réception technique du 15 décembre 2026

Le moteur annonce **2.0.1** sous l’identifiant public **`huawei-netengine-v2.0`**. L’entrée reste la sortie complète de `display current-configuration include-default`. Le profil conserve ses 69 contrôles, dont 48 autonomes et 21 contextuels. Le catalogue, les oracles historiques, les configurations d’origine, les moteurs Cisco et Juniper et RouterContractV1 ont été préservés.

**Périmètre de réception.** Les 25 configurations sont allées au bout des parcours de production. Les 1 725 évaluations ont toutes un verdict, sans erreur technique ni NOT_VERIFIABLE. Les 113 UNKNOWN ont une [dépendance externe identifiée](EXTERNAL_DEPENDENCIES.csv). Les 130 nouveaux tests de décision sont conformes à leurs attentes par API et par CLI. L’exécution directe du lanceur PowerShell reste à confirmer sur un poste autorisant les scripts. La [suite générale](REGRESSION_REPORT.md) se termine avec 1 397 réussites, les 10 mêmes échecs historiques et 5 tests ignorés sur 1 412. Les 553 tests des modules Huawei et les 403 des modules Juniper passent. Aucun nouvel échec n’a été relevé.

## Résultats mesurés

Les colonnes de verdicts comptent les agrégats. Les comparaisons portent sur les objets. Les mesures sont disponibles [avant](BEFORE.json) et [après](AFTER.json).

| Corpus | Version | PASS | FAIL | N/A | UNKNOWN | Diagnostics techniques | Comparaisons par objet |
|---|---|---:|---:|---:|---:|---:|---:|
| 10 enrichies | 2.0.0 | 296 | 38 | 309 | 47 | 0 | 842 |
| 10 enrichies | 2.0.1 | 296 | 38 | 309 | 47 | 0 | 852 |
| 15 historiques | 2.0.0 | 172 | 114 | 682 | 67 | 0 | 1 213 |
| 15 historiques | 2.0.1 | 173 | 113 | 683 | 66 | 0 | 1 215 |
| 53 indépendantes | 2.0.0 | 390 | 549 | 2 609 | 103 | 7 | 4 845 |
| 53 indépendantes | 2.0.1 | 390 | 549 | 2 612 | 100 | 7 | 4 845 |

Les dix configurations enrichies conservent 1 833 directives reconnues sur 1 833 et 177 références déclarées sur 177. Les 20 valeurs opaques liées aux secrets restent protégées. 47 contrôles distincts ont atteint un comparateur sur ce corpus, 42 sur les historiques et 68 sur les cas indépendants. Ces nombres ne se cumulent pas. Les sept diagnostics des 53 scénarios se rapportent aux essais négatifs de portée ND et de terminal mixte. Un échec de terminal démontré peut subsister en présence d’un autre objet invalide.

### Conformité aux attentes

- Les [attentes historiques](ORACLES_before.csv) et [résultats finaux](ORACLES_after.csv) concordent pour **227/227 propriétés ciblées** du corpus enrichi et **265/265 attentes** des 53 scénarios indépendants.
- La concordance des agrégats enrichis reste **226/227**. Dans `NE8-MCAST-05.cfg`, CP-09 satisfait les deux objets cités aux lignes 105 et 114. Les autres interfaces PIM-SM, lignes 122, 130 et 141, nécessitent la connaissance du périmètre de filtrage. L’agrégat reste UNKNOWN. L’attente partielle est conservée.
- Les [130 témoins](NEW_TEST_CASES.json) exposent **40 écarts** sur le moteur d’origine. Les [résultats API](EXPECTED_VS_ACTUAL.csv) et [archives CLI](CLI_COUNTEREXAMPLES.csv) concordent pour 130/130 attentes après correction. Les cibles donnent 33 PASS, 51 FAIL, 18 NOT_APPLICABLE, 8 UNKNOWN et 20 rejets techniques attendus sans verdict. Les 50 diagnostics sur les 8 970 examens de cette campagne négative incluent leurs effets sur des contrôles dépendants. `ERROR` désigne seulement l’absence de verdict associée à un diagnostic dans les fichiers de validation.
- Les [45 mutations](MUTATION_RESULTS.csv) ont été détectées, dont les 19 historiques. Les [vérifications indépendantes](SYMBOLIC_CHECKS.csv) couvrent 6 545 combinaisons de longueurs et 256 comparaisons de sélections ACL sur un domaine réduit.

## Décisions modifiées

Le [registre des changements](VERDICT_CHANGES.csv) contient cinq changements d’agrégat et 94 différences par objet, y compris les créations, suppressions et remplacements d’identifiants. Le tiret correspond à une ligne absente dans une version. Aucun agrégat ne change sur les dix déploiements.

| Contrôle | Configuration | Évolution et justification |
|---|---|---|
| CP-24 | CFG-07 | FAIL → PASS. L’ACL globale aux lignes 17 à 19 refuse un sous-ensemble avant une autorisation générale. La liaison ligne 28 concerne les deux pairs des lignes 26 et 27. Le calcul exclut 511 réseaux canoniques sur 8 589 934 591 et admet 8 589 934 080 réseaux. La propriété technique de sélectivité est établie. L’adéquation métier reste inconnue. |
| DP-04 | CFG-12, acces-protege, temps-local, vpn | UNKNOWN → NOT_APPLICABLE. Aucune interface retenue ne nécessite un budget ARP. |

Les différences par objet se répartissent entre MP-31 (50 lignes liées à l’identification par adresse et VPN), MP-38 (10 lignes de qualification IPv4), DP-04 (32 lignes liées au périmètre ARP) et CP-24 (deux pairs). MP-31 reste en échec sur **10/10** déploiements. La limitation `limited` ne démontre pas l’autorisation sélective des associations par le niveau `peer`.

## Défauts et hypothèses

1. **Inspection du code.** Les anciens tests de présence de permit, l’exigence de rejet par tous les behaviors, la lecture de la première déclaration cryptographique, le zéro substitué à une borne MSS et l’assimilation IPv4/ARP étaient visibles dans le code. Les 37 différences d’identifiants nécessitaient une preuve explicite de transformation.
2. **Reproduction.** Les [écarts avant correction](REPRODUCED_DEFECTS.csv) concernent le routage, MQC, les chemins SSH et NETCONF, ARP, NTP, DCN et RA. La [matrice des causes](ROOT_CAUSE_ANALYSIS.md) distingue les répétitions et le défaut intermédiaire des liaisons NTP idempotentes.
3. **Correctifs.** La sélection symbolique ordonnée, les droits NTP par association, les états résolus des services, les bornes MSS explicites et le périmètre des interfaces ont été mis en œuvre. Le [détail technique et documentaire](CORRECTED_DEFECTS.md) précise les conditions de chaque comparaison. Les [3 221 liens de preuve](EVIDENCE_VALIDATION.csv) des trois campagnes historiques ont été retracés jusqu’à la déclaration et au fait, dont un lien hérité. Les 37 transformations syntaxiques sont conservées et expliquées.
4. **Hypothèses réfutées ou non reproduites.** Les dix FAIL NTP ne constituent pas une erreur commune du corpus. L’inversion des déclarations SSH concurrentes n’a pas donné de faux PASS sur la version initiale. Le changement de représentation des bornes MSS n’a pas modifié les six verdicts de référence. Les identifiants de syntaxe et de fait peuvent légitimement différer.
5. **Limites.** Les corpus synthétiques ne prouvent ni le comportement physique des cartes ni les sessions, la topologie, les flux métier ou les budgets de capacité. L’analyse de routage couvre les formes IPv4 qualifiées et les activations établies. Le modèle MQC couvre les critères d’adresses interprétés et distingue le rejet direct ACL de l’atteinte d’un behavior deny. Les sélections trop complexes et les combinaisons non qualifiées sont signalées techniquement. Les associations NTP étudiées sont IPv4. Les valeurs natives MSS non confirmées restent sans valeur inventée. Le guide R023 consulté est disponible en transcription tierce pour plusieurs chapitres. La validation exhaustive sur matériel et sur toutes les variantes VRP demeure ouverte.

## Emplacements et exécution

Le lot touche `routeur/huawei/{parser,normalize,v1_syntax,v2_syntax}.py` et `routeur/huawei/audit_v2/{__init__,decision,resolution,management,control,forwarding,selection,ntp}.py`. Les tests sont dans `routeur/tests/test_huawei_v201.py`. Les scripts, oracles et mesures de réception sont dans ce dossier. Le [checkpoint](../../routeur/docs/huawei/PROGRESS.md) référence ce bilan.

Depuis la racine du dépôt, avec le même environnement Python que la V2, le parcours unitaire et le batch se lancent ainsi.

```powershell
.\.venv\Scripts\python.exe routeur\audit_cli.py config.cfg --output resultat --os-family huawei_vrp8 --benchmark huawei-netengine-v2.0
.\.venv\Scripts\python.exe .\run_huawei_batch.py --input ".\test-huwei\Huawei_R023_Deployment_Corpus_10\configs" --output ".\huawei_batch_results"
```

[Archive finale des dix déploiements](../../huawei_batch_results/Huawei_Batch_20261215T142217_187305Z.zip) · [Archive locale des quinze historiques](../../tmp/201oldafter/Huawei_Batch_20261215T142257_579240Z.zip). Les emplacements sous `tmp` sont des sorties locales de travail. Les statistiques et matrices de ce dossier restent lisibles indépendamment des archives.
