# J13.1 — Validation indépendante des six configurations

**J13_VALIDATION_COMPLETE.** La campagne et le diagnostic sont terminés; ce statut ne signifie pas que le moteur est exempt de défauts. Aucun fichier applicatif, test existant, catalogue ni fichier du corpus n'a été corrigé. Tous les livrables de cette mission sont dans ce dossier.

| LAB | Parsing sémantique | Normalisation sémantique | Verdicts concordants | Faux PASS | Faux FAIL | Autres écarts |
| --- | --- | --- | ---: | ---: | ---: | --- |
| LAB-01 | 12/12; 0 R, 0 NC | 12/12; 0 R, 0 NC | 12/14 | 0 | 0 | 2 revues inattendues |
| LAB-02 | 17/19; 0 R, 2 NC | 17/19; 0 R, 2 NC | 17/17 | 0 | 0 | 0 |
| LAB-03 | 13/19; 6 R, 0 NC | 13/19; 6 R, 0 NC | 12/14 | 0 | 0 | 2 revues inattendues |
| LAB-04 | 10/15; 5 R, 0 NC | 15/15; 0 R, 0 NC | 9/11 | 0 | 0 | 2 revues inattendues |
| LAB-05 | 15/15; 0 R, 0 NC | 15/15; 0 R, 0 NC | 10/12 | 0 | 0 | 2 revues inattendues |
| LAB-06 | 14/15; 0 R, 1 NC | 14/15; 0 R, 1 NC; incompatibilité XML | 14/17 | 0 | 1 | 2 revues inattendues; 1 concordance avec comptage erroné; exposition de secret |

R = valeur effective non résolue à ce stade; NC = libellé descriptif non comparable. Les collections liées à une identité sont comptées comme un fait, pas comme autant de faits que d'adresses. La comparaison sémantique peut lire un conteneur XML natif équivalent sans modifier le modèle; le défaut de compatibilité avec les règles reste visible séparément. Une case sémantique CORRECT ne prouve donc pas la consommation correcte du fait par l'audit.

## Résultats globaux et dénominateurs

Le manifest, les six JSON et le CSV concordent : **85 attentes, 18 contrôles distincts**. Six rapports complets de 178 contrôles sont conservés, soit 1 068 findings. Les 983 findings non annotés restent hors du calcul d'exactitude. Les anciens 260 tests Juniper n'ont pas été utilisés comme oracle ni relancés pour justifier ces résultats.

Lecture primaire CIS statique, sous les hypothèses déclarées committed/complete et vMX/18.3R1.9 : **74/85 verdicts concordants (87,06 %)**, aucun faux PASS ciblé, un faux FAIL, dix NEEDS_REVIEW à la place d'un PASS. Deux NEEDS_REVIEW attendus pour 6.7.3 sont justifiés. Une concordance, LAB-06/6.12.2, repose sur un comptage incorrect : **73/85 correspondances sans anomalie de raisonnement identifiée (85,88 %)**. Ce second chiffre n'est pas une certification de toutes les branches des évaluateurs.

Les cinq attentes FTP absentes sont admissibles pour la procédure statique CIS, mais ambiguës si on exige d'inférer l'arrêt effectif du listener. La sensibilité excluant ces cinq cas donne **74/80 (92,50 %)**. Aucun attendu original n'a été modifié. La revue distingue cette ambiguïté de l'erreur de corpus : aucune erreur certaine n'a été démontrée. Les états effectifs non observés ne sont pas substitués à la procédure de configuration. Aucun oracle d'applicabilité distinct n'est fourni; les 85 résultats ciblés ne contiennent pas NOT_APPLICABLE. Zéro erreur d'applicabilité observée n'est donc pas une validation exhaustive de cette dimension.

Faits : 95 unités attendues, dont trois libellés de communautés sans identité exacte (NC); 92 comparables en principe. Parsing : 81 correctes, 11 effectives non résolues. Normalisation : 86 correctes, six effectives BGP non matérialisées, aucune valeur attendue manquante/incorrecte, aucun faux positif ni perte d'information sur cet échantillon. Les cinq chemins XML incompatibles avec les consommateurs ne sont pas comptés artificiellement comme des valeurs disparues : les données sont conservées mais mal exploitées. Les propriétés BGP non matérialisées ne sont pas reconstruites par l'adaptateur. Une trace séparée des vrais résolveurs de l'audit vérifie les trois voisins et leurs 14 attributs attendus, avec clés groupe/voisin distinctes et agrégation FAIL.

## Matrice de confusion — lignes attendues, colonnes observées

| Attendu / observé | PASS | FAIL | NEEDS_REVIEW | NOT_APPLICABLE |
| --- | ---: | ---: | ---: | ---: |
| PASS | 44 | 1 | 10 | 0 |
| FAIL | 0 | 28 | 0 | 0 |
| NEEDS_REVIEW | 0 | 0 | 2 | 0 |
| NOT_APPLICABLE | 0 | 0 | 0 | 0 |

## Défauts confirmés et ordre de priorité

1. **P0 — J13-001 : confidentialité des exports.** Une communauté synthétique est également le nom d'hôte du LAB-06. Elle est pseudonymisée dans SNMP, mais sa chaîne reste dans le champ hostname et ses preuves dérivées de la réponse publique. Reproduction mémoire et pointeurs dans secret_masking_diagnosis.json, sans valeur brute. Les copies de validation sont désormais masquées transversalement par le harnais; le moteur n'a pas été corrigé. Ce défaut d'export ne crée pas un faux PASS CIS supplémentaire : 5.1 vérifie la liste normative des noms courants, pas la politique moderne de choix de secrets.
2. **P1 — J13-002 : contrat sémantique XML/consommateurs.** Les enveloppes contents et client-address-list restent dans les chemins sans issue de couverture. 6.12.1 devient un faux FAIL; 6.12.2 garde le FAIL attendu avec zéro hôte qualifiant calculé au lieu d'un. L'effet sur 5.4 est reproduit séparément mais exclu du score, car non annoté dans ce LAB. Voir xml_diagnosis.json et LAB-06/diagnostics.json.
3. **P2 — J13-003 : portée des services.** 6.10.6 et 6.10.8 demandent une preuve de listener effectif alors que le rapport annonce une portée de configuration. Dix revues inattendues; FTP reste documenté avec sa divergence de défauts historiques. Recommander de séparer les deux portées, sans injecter un défaut non qualifié.

Les propositions et tests futurs sont détaillés dans ROOT_CAUSE_ANALYSIS.md et anomalies.json. **Aucune correction J13.2 n'est commencée.**

## Contrôles sensibles et preuves

- 4.1.1/LAB-03 : les clés de TRANSIT-A ne protègent pas le pair de TRANSIT-B. La trace réelle trouve deux pairs protégés, un non protégé; FAIL agrégé correct.
- LAB-04 : SSH v2 et UTC hérités, root-login allow local prioritaire, groupe UNUSED non appliqué, Telnet et troisième NTP inactifs; bannière sans effet sur les services. La normalisation résout les cinq faits laissés en attente au stade syntaxique.
- 3.9/LAB-05 : une adresse par famille et instance, donc PASS; ne pas additionner globalement IPv4/IPv6/default/BLUE. 3.10 : filtre IPv6 défini mais non attaché à lo0.0, donc FAIL. Les filtres et leur ordre sont comparés séparément des attachements.
- LAB-06 : un hôte any/info et un any/warning; warning ne couvre pas info. Une liste SNMP référencée existe (5.3), ce qui ne suffit pas à prouver toutes ses restrictions (5.4 hors oracle). Le boot-server présent ne prouve pas la joignabilité au démarrage.

Chaque ligne d'audit conserve profil, applicabilité observée, justification attendue/observée, pointeurs et faits réellement utilisés, source/lignes et couverture. Les 85 ensembles de pointeurs sont vérifiés sur le modèle réellement produit. Les six transactions publiques concordent avec les sorties par étapes sur les 1 068 couples verdict/applicabilité. Les libellés source_file diffèrent volontairement entre l'API (input) et l'exécution par fichier (basename), sans modifier les faits.

## Corpus, sources et limites

Les six configurations ont été inspectées avant exécution : structure, unités, adresses, relations BGP, groupes, inactivité, instances, filtres et contexte. Contrôles indépendants lexical/XML/IP/JSON/CSV dans corpus_preflight.py et corpus_review.json. Les métadonnées de scenario.json seules alimentent le moteur : famille, format, source, complétude, profil, modèle déclaré et contexte équivalent. Aucun oracle ni aucune preuve opérationnelle fabriquée n'y entre. Le booléen conceptuel « hôtes externes » n'a pas de champ équivalent; cette limite de mapping est conservée, et les adresses viennent de la configuration. Les secrets sont masqués dans toutes les copies générées; un recouvrement secret/hostname impose aussi le masque du hostname dans ces copies.

La revue normative (normative_review.json) couvre les 85 attentes : CIS Juniper OS v2.1.0, notamment pp.96–99 pour 3.9/3.10, pp.427/431–432 pour les services, pp.449/452 pour Syslog, pages imprimées. Les pages physiques PDF sont décalées de +1. L'inventaire historique CIS cite vMX/18.3R1.9; cela ne prouve pas la validité commit de ces configurations synthétiques.

Références externes consultées pour les points ambigus : [défauts de sécurité Junos](https://www.juniper.net/documentation/us/en/software/junos/junos-overview/topics/concept/junos-software-security-default-settings.html), [hiérarchie XML officielle](https://www.juniper.net/documentation/en_US/day-one-books/archive/DO_Navigating_Junos_XML_Hierarchy.pdf#page=13), [niveaux Syslog](https://www.juniper.net/documentation/us/en/software/junos/network-mgmt/topics/topic-map/system-logging.html), [NTP](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/statement/ntp-edit-system.html) et [YANG SNMP Juniper sur miroir Netconfcentral](https://www.netconfcentral.org/modules/junos-conf-snmp/2019-01-01/source/raw/). Le module marqué 2019 porte une description de release 21.3R1.9 : il corrobore les listes XML, sans valider le schéma 18.3R1.9 ni la forme spéciale default. Aucun commit check réel, validateur historique ou observation de boot n'est disponible. Ces limites n'empêchent pas le diagnostic reproductible des défauts ci-dessus.

## Temps indicatifs en millisecondes

| LAB | Parsing | Normalisation nette | Audit | Total des appels mesurés |
| --- | ---: | ---: | ---: | ---: |
| LAB-01 | 4.36 | 10.84 | 175.71 | 193.00 |
| LAB-02 | 2.29 | 3.55 | 106.05 | 113.19 |
| LAB-03 | 3.90 | 4.08 | 138.79 | 148.56 |
| LAB-04 | 2.25 | 3.52 | 96.95 | 104.01 |
| LAB-05 | 3.34 | 5.02 | 209.96 | 220.37 |
| LAB-06 | 1.39 | 3.04 | 96.55 | 101.65 |

Une observation par étape lors du relevé courant; aucun benchmark statistique. La normalisation publique reparsant la source, son parseur est enveloppé uniquement pour chronométrer et rendre son vrai résultat inchangé; l'égalité avec le parsing capturé est vérifiée. La durée nette retranche ce coût. Le total mesuré inclut le parsing autonome et le reparse interne; le total théorique sans doublon figure séparément dans summary.json. Imports, comparaisons et écritures ne font pas partie de ces durées. Les trois CSV de comparaison sont identiques octet pour octet entre deux exécutions; temps et UUID publics sont exclus de ce contrôle de déterminisme.

## Reproduction depuis la racine

```powershell
.\.venv\Scripts\python.exe Junos_6_tests_results/corpus_preflight.py
.\.venv\Scripts\python.exe Junos_6_tests_results/validation_runner.py --run
.\.venv\Scripts\python.exe Junos_6_tests_results/public_pipeline_probe.py
.\.venv\Scripts\python.exe Junos_6_tests_results/audit_trace.py
.\.venv\Scripts\python.exe Junos_6_tests_results/secret_masking_probe.py
.\.venv\Scripts\python.exe Junos_6_tests_results/test_validation_harness.py
.\.venv\Scripts\python.exe Junos_6_tests_results/check_reproducibility.py
.\.venv\Scripts\python.exe Junos_6_tests_results/finalize_validation.py
.\.venv\Scripts\python.exe Junos_6_tests_results/verify_integrity.py
```

Les six autotests portent sur la fidélité du nouveau comparateur, pas sur six contrôles CIS supplémentaires. Les scripts ne mettent jamais les résultats attendus dans une requête de production. Les wrappers d'observation ne changent aucune valeur retournée. En cas d'erreur d'exécution dans un LAB, le harnais enregistre son type sans sortie brute et continue les autres.

## Livrables et intégrité

summary.json, anomalies.json, adjudication.json, les trois CSV globaux, ce rapport et ROOT_CAUSE_ANALYSIS.md; sous LAB-01 à LAB-06 : parsing masqué, normalisation, audit complet, comparaisons, paramètres et diagnostics. Les résultats publics, la trace BGP et les diagnostics spécialisés complètent les preuves. Les anciens dossiers portant les noms longs des scénarios sont des instantanés intermédiaires du harnais initial; ils ne participent pas aux métriques finales et sont signalés comme tels.

L'inventaire initial protège **1 439 fichiers**, dont les **21 fichiers du corpus** et **461 fichiers routeur**. verify_integrity.py compare leurs empreintes et les créations hors dossier de résultats. Aucun fichier original n'a changé, aucun test existant ni suite Cisco n'a été relancé, aucun commit/push ni action sur équipement n'a été effectué. Le contrôle des secrets recherche les littéraux synthétiques de ce corpus; il ne prétend pas être un détecteur universel.
