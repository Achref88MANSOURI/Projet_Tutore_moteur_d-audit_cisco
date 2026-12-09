"""Consolidate observed comparisons and explicit human adjudication, never engine input."""
from collections import Counter
import csv
import json
from pathlib import Path

OUT = Path(__file__).resolve().parent


def load(name):
    return json.loads((OUT / name).read_text(encoding='utf-8-sig'))


def write(name, value):
    (OUT / name).write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


def main():
    summary = load('summary.json')
    assert len(summary['labs']) == 6 and summary['independent_verdict_expectations'] == 85
    assert all(lab.get('catalog_findings') == 178 for lab in summary['labs'])
    with (OUT / 'audit_comparison.csv').open(encoding='utf-8-sig', newline='') as stream:
        comparisons = list(csv.DictReader(stream))
    assert len(comparisons) == 85
    counts = Counter(row['comparison'] for row in comparisons)
    assert counts == {'MATCH': 74, 'INDETERMINATE': 10, 'FALSE_FAIL': 1}
    parity_count = 0
    for number in range(1, 7):
        folder = OUT / f'LAB-{number:02}'
        public = json.loads((folder / 'public_response.json').read_text(encoding='utf-8'))['audit']
        staged = json.loads((folder / 'audit.json').read_text(encoding='utf-8'))
        lhs = {f['check_id']: (f['status'], f['applicability']) for f in public['findings']}
        rhs = {f['check_id']: (f['status'], f['applicability']) for f in staged['findings']}
        assert lhs == rhs
        parity_count += len(lhs)
    write('public_api_parity.json', {'compared_control_status_and_applicability_pairs': parity_count,
          'differences': 0, 'method': 'Public transaction versus staged audit; no oracle supplied to either producer'})
    assert all(row['correct'] for row in load('LAB-03/bgp_audit_trace.json')['comparisons'])
    privacy = load('secret_masking_diagnosis.json')
    assert privacy['status'] == 'CONFIRMED' and not privacy['raw_value_persisted']
    static_adjudication = []
    for row in comparisons:
        cid, lab = row['cis_id'], row['lab']
        wrong_basis = lab == 'LAB-06' and cid == '6.12.2'
        static_adjudication.append({
            'lab': lab, 'cis_id': cid, 'expected': row['expected'], 'observed': row['observed'],
            'label_match': row['comparison'] == 'MATCH',
            'correct_label_but_incorrect_computation': wrong_basis,
            'normative_scope': 'CIS configuration audit; complete committed synthetic snapshot',
            'expectation_valid_for_static_scope': True,
            'effective_default_ambiguity': cid == '6.10.8' and row['expected'] == 'PASS',
            'review_assessment': 'LEGITIMATE_UNKNOWN_BOOT' if cid == '6.7.3' and row['observed'] == 'NEEDS_REVIEW'
                else 'UNJUSTIFIED_FOR_STATIC_SCOPE' if row['comparison'] == 'INDETERMINATE' else None,
            'anomaly_id': 'J13-002' if lab == 'LAB-06' and cid in ('6.12.1', '6.12.2')
                else 'J13-003' if row['comparison'] == 'INDETERMINATE' else None,
        })
    write('adjudication.json', {'expectations': static_adjudication,
         'note': 'Does not alter the corpus. Static CIS scope and effective listener-state uncertainty remain distinct.'})
    anomalies = [
        {'id': 'J13-001', 'priority': 'P0', 'severity': 'high confidentiality impact', 'labs': ['LAB-06'],
         'category': 'EVIDENCE_ERROR', 'secondary_categories': ['NORMALIZATION_ERROR'],
         'cis_controls_affected': [], 'outside_verdict_accuracy': True,
         'expected': 'No credential literal in any exported response field',
         'observed': 'Community is pseudonymized in its SNMP path but its literal survives as hostname and in derived evidence',
         'configuration_lines': {'LAB-06': [5, 101]},
         'responsible': [{'file': 'routeur/juniper/normalize.py', 'symbol': '_redact', 'line': 52},
                         {'file': 'routeur/juniper/operation.py', 'symbol': 'analyze_request', 'line': 42}],
         'root_cause': 'Redaction follows the semantic location only; a credential repeated in a different field is not masked there.',
         'evidence': 'secret_masking_diagnosis.json', 'raw_secret_in_report': False,
         'technical_reference': 'Reproduced on the unmodified public transaction; input hostname and community are equal in memory.',
         'proposed_correction': 'Mask exports across fields after internal identity/evaluation resolution, with consistent aliases and proof references; retain useful nonsecret classifications.',
         'recommended_regression': 'Reuse a credential in hostname, description and banner; assert absence of its literal across the full public response without altering audit decisions.',
         'implemented': False},
        {'id': 'J13-002', 'priority': 'P1', 'severity': 'cross-format normalization and evidence defect',
         'labs': ['LAB-06'], 'category': 'NORMALIZATION_ERROR',
         'secondary_categories': ['EVIDENCE_ERROR'], 'cis_controls_affected': ['6.12.1', '6.12.2'],
         'additional_observed_control_outside_oracle': '5.4 (excluded from accuracy)',
         'expected': 'One any/info host, second host any/warning; native XML list values usable by canonical audit consumers',
         'observed': 'Native contents/client-address-list wrappers survive without compatibility issues; consumer sees zero qualifying syslog hosts',
         'configuration_lines': {'LAB-06': [25, 30, 37, 44, 105, 109, 111, 112, 113]},
         'responsible': [{'file': 'routeur/juniper/parser.py', 'symbol': '_xml.visit', 'line': 168},
                         {'file': 'routeur/juniper/normalize.py', 'symbol': 'normalize', 'line': 129},
                         {'file': 'routeur/juniper/rules.py', 'symbol': '_syslog_hosts', 'line': 1158}],
         'root_cause': 'The XML structural representation and rule path contract are not projected into a common semantic path vocabulary.',
         'evidence': 'xml_diagnosis.json; LAB-06/diagnostics.json; original configuration lines',
         'technical_reference': 'Official Juniper contents/name XML examples and Juniper-authored SNMP YANG; exact historical schema qualification remains open.',
         'proposed_correction': 'Project recognized XML containers during normalization, preserve declarations and provenance; unsupported shapes must disqualify absence-based decisions.',
         'recommended_regression': 'XML/set parity for syslog selectors and client lists, actual qualifying count 1, inactive entries, namespace and instance scope; preserve physical lines.',
         'implemented': False},
        {'id': 'J13-003', 'priority': 'P2', 'severity': 'overconservative verdict in declared static scope',
         'labs': ['LAB-01', 'LAB-03', 'LAB-04', 'LAB-05', 'LAB-06'], 'category': 'SCOPE_ERROR',
         'secondary_categories': ['AUDIT_RULE_ERROR', 'DEFAULT_VALUE_ERROR'],
         'cis_controls_affected': ['6.10.6', '6.10.8'], 'divergence_count': 10,
         'expected': 'PASS in the CIS configuration-only absence test under complete committed coverage and resolved inheritance',
         'observed': 'NEEDS_REVIEW because the helper requests an effective listener state/default',
         'configuration_lines': {'LAB-01': [16, 21], 'LAB-03': [16, 21], 'LAB-04': [2, 8, 13, 14, 15, 16],
                                 'LAB-05': [16, 21], 'LAB-06': [19, 24]},
         'responsible': [{'file': 'routeur/juniper/rules.py', 'symbol': '_listener_state', 'line': 124},
                         {'file': 'routeur/juniper/rules.py', 'symbol': '_listener_prohibited', 'line': 134},
                         {'file': 'routeur/juniper/rules.py', 'symbol': 'AUTOMATED_RULES', 'line': 1378}],
         'root_cause': 'A static declaration audit is coupled to a stronger operational listener-state requirement.',
         'evidence': 'normative_review.json; adjudication.json; per-LAB comparisons',
         'technical_reference': 'CIS printed pp.427/431; FTP default conflict p.432 versus general Juniper defaults; factory DHCP exception.',
         'proposed_correction': 'Explicitly separate the CIS static scope from effective state; use covered active configuration for the former and retain operational uncertainty for the latter. Do not inject an unqualified FTP default.',
         'recommended_regression': 'Complete/incomplete/candidate snapshots, active service FAIL, local deactivate, applied/unapplied groups and banner words; keep effective-state uncertainty distinct.',
         'implemented': False},
    ]
    write('anomalies.json', {'confirmed_root_causes': anomalies,
        'corpus_errors_confirmed': [], 'conditional_corpus_ambiguities': ['Five absent-FTP PASS expectations when interpreted as effective listener-state proof'],
        'legitimate_unknowns': [{'lab': lab, 'cis_id': '6.7.3', 'reason': 'No boot-time OOB reachability/DNS observation'}
                               for lab in ('LAB-01', 'LAB-06')]})
    summary['status'] = 'J13_VALIDATION_COMPLETE'
    summary['adjudicated_audit'] = {
        'primary_scope': 'CIS static configuration audit', 'valid_comparable_expectations': 85,
        'primary_exclusions': [], 'label_matches': 74, 'label_accuracy_percent': round(74 / 85 * 100, 4),
        'false_pass': 0, 'false_fail': 1, 'unexpected_needs_review_static_scope': 10,
        'legitimate_needs_review': 2, 'applicability_errors_observed': 0,
        'applicability_expectations_explicitly_documented': 0,
        'unjustified_binary_conclusions_for_expected_unknown': 0,
        'matching_labels_with_incorrect_computation': 1,
        'matches_without_identified_reasoning_anomaly': 73,
        'rate_without_identified_reasoning_anomaly_percent': round(73 / 85 * 100, 4),
        'sensitivity_excluding_five_ambiguous_ftp_expectations': {'valid_comparable': 80, 'label_matches': 74,
                                                               'label_accuracy_percent': 92.5},
        'note': 'No expected applicability field exists, and no NOT_APPLICABLE verdict occurs in the targeted 85. This is not exhaustive applicability validation.'}
    summary['fact_comparability'] = {'unit': 'A scalar or identity-bound collection/property, as defined in semantic_adapter.py',
        'expected': 95, 'descriptive_label_exclusions': 3, 'comparable_in_principle': 92,
        'parse_determinate_correct': 81, 'parse_unresolved': 11,
        'normalized_determinate_correct': 86, 'normalized_unresolved': 6,
        'missing': 0, 'incorrect': 0, 'extraction_false_positives': 0,
        'information_losses_on_compared_expected_facts': 0,
        'normalization_consumer_path_incompatibilities': 5,
        'audit_stage_bgp_attributes_observed_correct': 14,
        'note': 'The six BGP effective properties remain unresolved at the normalization stage; they are not filled by the adapter. Existing audit resolver calls supply the separate observed trace.'}
    summary['confirmed_anomalies_by_priority'] = {'P0': 1, 'P1': 1, 'P2': 1, 'P3': 0}
    summary['original_files_modified'] = False
    summary['existing_tests_or_cisco_suite_rerun'] = False
    summary['validation_harness_self_checks_passed'] = 6
    summary['deterministic_comparison_csvs'] = True
    write('summary.json', summary)

    table = []
    timing = []
    for lab in summary['labs']:
        pc, nc, vc = lab['parse_counts'], lab['normalization_counts'], lab['verdict_comparisons']
        total = sum(vc.values())
        suffix = '; incompatibilité XML' if lab['consumer_path_incompatibilities'] else ''
        unresolved = f"; {pc.get('UNRESOLVED', 0)} R, {pc.get('NOT_COMPARABLE', 0)} NC"
        n_unresolved = f"; {nc.get('UNRESOLVED', 0)} R, {nc.get('NOT_COMPARABLE', 0)} NC"
        other = f"{vc.get('INDETERMINATE', 0)} revues inattendues" if vc.get('INDETERMINATE') else '0'
        if lab['lab'] == 'LAB-06':
            other += '; 1 concordance avec comptage erroné; exposition de secret'
        table.append(f"| {lab['lab']} | {pc.get('CORRECT', 0)}/{lab['expected_facts']}{unresolved} | {nc.get('CORRECT', 0)}/{lab['expected_facts']}{n_unresolved}{suffix} | {vc.get('MATCH', 0)}/{total} | 0 | {vc.get('FALSE_FAIL', 0)} | {other} |")
        t = lab['timings_seconds']
        timing.append(f"| {lab['lab']} | {t['parse']*1000:.2f} | {t['normalization_net']*1000:.2f} | {t['audit']*1000:.2f} | {t['total_measured_stage_calls']*1000:.2f} |")
    text = r"""# J13.1 — Validation indépendante des six configurations

**J13_VALIDATION_COMPLETE.** La campagne et le diagnostic sont terminés; ce statut ne signifie pas que le moteur est exempt de défauts. Aucun fichier applicatif, test existant, catalogue ni fichier du corpus n'a été corrigé. Tous les livrables de cette mission sont dans ce dossier.

| LAB | Parsing sémantique | Normalisation sémantique | Verdicts concordants | Faux PASS | Faux FAIL | Autres écarts |
| --- | --- | --- | ---: | ---: | ---: | --- |
""" + '\n'.join(table) + r"""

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
""" + '\n'.join(timing) + r"""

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
"""
    (OUT / 'VALIDATION_REPORT.md').write_text(text, encoding='utf-8')
    root_cause = """# J13.1 — Analyse des causes racines

Diagnostic uniquement. Les originaux sont protégés par empreinte; toutes les corrections ci-dessous sont proposées pour une mission distincte J13.2.

## J13-001 — P0 — Une valeur secrète répétée survit dans une autre catégorie

- LAB-06; aucun identifiant CIS supplémentaire n'est compté comme faux PASS.
- Configuration : ligne 5 (identité), ligne 101 (communauté), dont les valeurs sont identiques. La valeur n'est jamais reproduite ici.
- Attendu : le littéral d'une communauté n'apparaît nulle part dans un export public.
- Observé : la communauté SNMP est pseudonymisée sur son propre chemin, tandis que le nom d'hôte et des observed_value dérivés contiennent encore la même chaîne. secret_masking_diagnosis.json donne les pointeurs et le nombre d'occurrences obtenus en mémoire.
- Cause : _redact, routeur/juniper/normalize.py, traite le rôle du segment courant, sans corrélation des valeurs sensibles répétées ailleurs. analyze_request exporte ensuite l'identité et les preuves dérivées.
- Catégories : EVIDENCE_ERROR, NORMALIZATION_ERROR. Impact : confidentialité des sorties, y compris quand les verdicts CIS concordent.
- Proposition : une politique d'export transversale utilisant les secrets identifiés en mémoire; appliquer des alias cohérents au DTO après résolution interne, conserver les classifications non sensibles, maintenir les preuves associées. Éviter de modifier l'identité interne avant la qualification des observations.
- Régression : réutiliser un secret fictif dans hostname/description/bannière; vérifier son absence dans la réponse entière, la cohérence des alias et l'invariance des verdicts. Ne pas ajouter l'oracle aux entrées du moteur.
- Reproduction : secret_masking_probe.py utilise uniquement le LAB original et la transaction publique. Le harnais masque désormais ses propres copies, sans corriger l'application. Le défaut est démontré avec une donnée synthétique, sans fuite de véritable credential.

## J13-002 — P1 — XML natif correct, chemin sémantique non consommable

- LAB-06, contrôles annotés 6.12.1 et 6.12.2. Impact supplémentaire reproduit sur 5.4, hors oracle/score.
- Configuration : lignes 25–45 (sélecteurs Syslog), 105–114 (liste SNMP). Chemins et lignes complets dans xml_diagnosis.json.
- Attendu : un hôte any/info, un hôte any/warning. 6.12.1 PASS, 6.12.2 FAIL pour seulement un hôte qualifiant.
- Observé : system/syslog/host/<hôte>/contents/any/info est conservé; _syslog_hosts interroge system/syslog/host/<hôte>/any/info. Le résultat effectif du comptage consommé est zéro, d'où un faux FAIL et une concordance de verdict sur une mauvaise base. Les faits de client-list conservent de même client-address-list.
- Chaîne : parser._xml.visit (ligne 168) préserve fidèlement les enveloppes; normalize (ligne 129) ne les projette pas; issues reste vide; View.covered autorise une conclusion d'absence; rules._syslog_hosts (ligne 1158) conclut sur un chemin incompatible. La syntaxe et la valeur ne sont pas perdues : c'est un défaut de contrat sémantique entre producteurs/consommateurs.
- Catégories : NORMALIZATION_ERROR et EVIDENCE_ERROR, pas CORPUS_ERROR. La représentation est corroborée par les exemples Juniper; la qualification exacte du schéma historique reste non vérifiée.
- Proposition : projection XML explicitement supportée en normalisation avec provenance/littéralité et déclarations conservées. Pour une forme inconnue, issue de portée puis NEEDS_REVIEW plutôt que faux inventaire vide.
- Régressions : XML/set équivalents, compte exact d'un hôte qualifiant, niveaux info/warning, namespaces, services/familles/instances, inactifs, membres restrict/allowed; invariance des lignes physiques et de la séparation définition/attachement. Ne pas généraliser un nom de conteneur sans sa portée.
- Reproduction en mémoire XML/set déjà exécutée par le spécialiste; détails dans xml_diagnosis.json. Le comparateur ne réécrit aucun chemin du document pour satisfaire ces tests.

## J13-003 — P2 — Audit statique couplé à une exigence d'état effectif

- LAB-01/03/04/05/06, 6.10.6 et 6.10.8 : dix écarts PASS → NEEDS_REVIEW, zéro faux FAIL binaire sur ces contrôles.
- Configuration : blocs services lignes 16–21 dans LAB-01/03/05, 19–24 en XML; groupes et deactivate aux lignes 2–16 du LAB-04. FTP reste seulement dans un groupe non appliqué; les mots de bannière ne sont pas des services.
- Attendu statique : zéro déclaration active après résolution, dans un snapshot committed complet, satisfait les procédures CIS pp.427/431 imprimées.
- Observé : _listener_state (rules.py:124) reçoit default=None, renvoie None pour absence prouvée; _listener_prohibited (:134) produit la revue. Les dispatchs :1378/:1380 ne distinguent pas l'objectif statique de l'arrêt d'un listener.
- Catégorie principale SCOPE_ERROR; secondaires AUDIT_RULE_ERROR/DEFAULT_VALUE_ERROR. Pas d'erreur de mapping d'entrée observée.
- Nuance : la page CIS 432 et les défauts généraux Juniper divergent pour FTP. La configuration usine DHCP est aussi une réserve d'état effectif. Les cinq FTP PASS sont donc conservés pour l'audit statique et isolés dans l'analyse de sensibilité, sans réécrire l'oracle.
- Proposition : expliciter la portée du verdict, traiter l'absence active qualifiée dans la portée statique, conserver les exigences opérationnelles distinctes; ne jamais injecter un défaut historique non vérifié.
- Régressions : committed complet versus candidate/partial, service actif, deactivate, priorité locale, groupe appliqué/non appliqué et bannière; les affirmations d'écoute réelle restent inconnues sans preuve.

## Limites légitimes et cas sans défaut démontré

6.7.3/LAB-01 et LAB-06 : LEGITIMATE_UNKNOWN. La présence du boot-server n'est pas une trace de résolution DNS/joignabilité OOB au démarrage. Les quatre absences de boot-server attendues FAIL concordent.

BGP/LAB-03 : six propriétés effectives ne sont pas matérialisées dans le contrat normalisé. L'adaptateur ne les résout pas lui-même. La trace d'audit observe le véritable code de résolution, 14 attributs concordants, deux clés effectives et un pair non protégé; le FAIL agrégé est justifié.

Trois labels de communautés sont descriptifs et non des identifiants de schéma. Les attributs sont comparés seulement quand la classe common/other identifie un objet unique, jamais par position ni par sa valeur attendue. Ces labels ne participent pas au dénominateur des faits comparables.

Aucune erreur certaine du corpus, de détection de format, de priorité des groupes, d'agrégation BGP ni de frontière IPv4/IPv6/instance n'est démontrée sur les cas ciblés. L'absence de commit check et de schéma 18.3R1.9 n'est pas transformée en preuve de validité de production. Les secrets sont volontairement fictifs; la réutilisation communauté/hostname est un piège de confidentialité utile, pas un motif pour invalider toutes les attentes CIS.
"""
    (OUT / 'ROOT_CAUSE_ANALYSIS.md').write_text(root_cause, encoding='utf-8')
    for lab in summary['labs']:
        old = OUT / lab['scenario']
        if old.is_dir():
            (old / 'STATUS.md').write_text('Instantané intermédiaire initial, exclu des métriques finales. Voir ../' + lab['lab'] + '/ et ../summary.json.\n', encoding='utf-8')
    (OUT / 'PROGRESS.md').write_text(
        '# Checkpoint J13.1\n\nJ13_VALIDATION_COMPLETE. Six pipelines exécutés, 85 attentes/18 contrôles revus; 95 faits comparés, diagnostics et rapports générés.\n\n'
        '74/85 concordances de verdict, 1 faux FAIL XML, 10 revues inattendues statiques; 1 concordance avec mauvaise base de comptage. P0 exposition transversale de secret synthétique, P1 contrat XML, P2 portée services.\n\n'
        'Originaux, code, catalogues et tests existants préservés par empreintes. Aucun commit/push ni correction applicative. J13.2 nécessite une mission distincte. Commandes et limites : VALIDATION_REPORT.md.\n', encoding='utf-8')
    print('J13_VALIDATION_COMPLETE: 85 adjudications; 3 grouped root causes; reports written')


if __name__ == '__main__':
    main()
