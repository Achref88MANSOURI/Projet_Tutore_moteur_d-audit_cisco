"""Reconcile production exports, documentary catalogue and independent expectations."""
import argparse
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path
import sys
from unittest.mock import patch
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'routeur'))

from audit_cli import main as audit_cli
from huawei import audit_v1
from huawei.audit_v1.catalogue import load_catalogue, load_static_catalogue, STATIC_BENCHMARK_ID
from huawei.audit_v1.static_rules import Assessment
from huawei.v1_facts import FactIndex


def read(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def write(path, payload):
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


def table(path, rows):
    with path.open('w', encoding='utf-8-sig', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def batch(run):
    stats = read(run / 'summary.json')
    stats['path'] = str(run.relative_to(ROOT))
    stats['unknown_statuses'] = Counter()
    stats['native_facts'] = 0
    stats['reference_states'] = Counter()
    stats['qualification_primary_reasons'] = Counter()
    stats['object_nv_reasons'] = Counter()
    compared = set()
    capture = {}
    for audit_path in sorted((run / 'results').rglob('audit.json')):
        audit = read(audit_path)
        normalized = read(audit_path.parent / 'normalized.json')
        html = (audit_path.parent / 'report.html').read_text(encoding='utf-8')
        assert len(audit['findings']) == 69
        counts = Counter(f['status'] for f in audit['findings'])
        assert audit['counts'] == {status: counts[status] for status in audit['counts']}
        config = audit_path.parent.name
        capture[config] = {s['line']: s for s in normalized['parsed']['statements']}
        stats['unknown_statuses'].update(normalized['coverage']['line_status'])
        stats['native_facts'] += normalized['coverage']['native_facts']
        stats['reference_states'].update(f['state'] for f in normalized['facts']
                                         if f['key'].endswith('_reference'))
        for i, f in enumerate(audit['findings']):
            assert f'data-check-id="{f["check_id"]}" data-status="{f["status"]}"' in html
            assert f['status'] == audit_v1.aggregate_statuses({o['status'] for o in f['objects']})
            for proof in f['evidence']:
                _, _, index, _, obj_idx = proof['json_pointer'].split('/')
                assert int(index) == i and proof['observed_value'] == f['objects'][int(obj_idx)]
            for obj in f['objects']:
                assert all(line in capture[config] for line in obj['lines'])
                if obj['comparison_executed']:
                    compared.add(f['check_id'])
                if obj['status'] == 'NOT_VERIFIABLE':
                    stats['object_nv_reasons'][obj['reason']] += 1
            if f['status'] == 'NOT_VERIFIABLE':
                primary = next(o['reason'] for o in f['objects'] if o['status'] == f['status'])
                stats['qualification_primary_reasons'][primary] += 1
    stats['distinct_controls_with_comparison'] = sorted(compared)
    assert len(capture) == stats['succeeded'] == 15
    with ZipFile(run.with_suffix('.zip')) as archive:
        assert archive.testzip() is None
    return stats, capture


def unknowns(before, after):
    path = ROOT / 'reports/huawei_validation/PARSING_GAPS.csv'
    with path.open(encoding='utf-8-sig', newline='') as stream:
        classified = {(r['configuration'], int(r['ligne_ou_bloc'])): r for r in csv.DictReader(stream)
                      if r['ligne_ou_bloc'].isdigit()}
    for config, lines in sorted(before.items()):
        for number, old in lines.items():
            if old['status'] != 'unknown':
                continue
            new = after[config][number]
            baseline = classified.get((config, number), {})
            cause = baseline.get('cause_id', '')
            scope = {'ARP_AUX': 'ARP auxiliaire, hors plafond de diffusion',
                     'OSPF_AUX': 'Redistribution distincte de la validité de la liaison ACL',
                     'REX': 'Type ND hors domaine qualifié',
                     'ADV': 'Définition de règle ou disposition de la politique de trafic',
                     'PIM_AUX': 'Inventaire multicast RP',
                     'MIB_AUX': 'Vue MIB, hors cryptographie USM',
                     'LOG_AUX': 'Sélection de journaux, distincte du transport',
                     'NTP_AUX': 'Paramètres NTP distincts de la chaîne de clé',
                     'LOG': 'Source et inventaire des destinataires Syslog',
                     'SSH': 'Association utilisateur / services SSH',
                     'RA': 'Paramètres locaux RA et DAD',
                     'DCN': 'Applicabilité DCN'}.get(cause, 'Portée à qualifier')
            yield dict(configuration=config, ligne=number, famille=old.get('impact_namespace', ''),
                       cause_historique=cause, impact=scope, statut_v11=new['status'],
                       signature_v11=new.get('command') or '', contrôles_historiques=baseline.get('controles', ''))


def independent(paths, output):
    rows = []
    for name, case in paths.items():
        fixture = output / (name + '.cfg')
        fixture.write_text(case['configuration'], encoding='utf-8')
        target = output / name
        args = (str(fixture), '--output', str(target), '--os-family', 'huawei_vrp8',
                '--benchmark', STATIC_BENCHMARK_ID)
        assert audit_cli(args) == 0
        with ZipFile(next(target.glob('Audit_*.zip'))) as archive:
            assert archive.testzip() is None and set(archive.namelist()) == {'report.html','audit.json','normalized.json'}
            findings = {f['check_id']: f for f in json.loads(archive.read('audit.json'))['findings']}
            html = archive.read('report.html').decode()
            normalized = json.loads(archive.read('normalized.json'))
            assert all('fixture-fake-secret' not in archive.read(member).decode() for member in archive.namelist())
            assert normalized['parsed']['platform'] is normalized['parsed']['release'] is None
            assert all(f'data-check-id="{f["check_id"]}" data-status="{f["status"]}"' in html for f in findings.values())
        for check, expectation in case['expected'].items():
            finding = findings[check]
            rows.append(dict(case=name, check=check, expected=expectation, actual=finding['status'],
                             matched=expectation == finding['status'],
                             compared=any(o['comparison_executed'] for o in finding['objects']),
                             reasons='; '.join(dict.fromkeys(o['reason'] for o in finding['objects']))))
    return rows


def mutants(cases):
    original = Assessment.compare
    original_find = FactIndex.find
    original_aggregate = audit_v1.aggregate_statuses

    def inverted(self, target, observed, matches, *args, **kw):
        if self.control['control_id'] == 'MP-23':
            matches = not matches
        return original(self, target, observed, matches, *args, **kw)

    def dropped_acl(self, keys, scope=None, **fields):
        if keys == 'acl' and 'id' in fields:
            return []
        return original_find(self, keys, scope, **fields)

    def ignored_failure(statuses):
        return 'PASS' if {'PASS', 'FAIL'} <= set(statuses) else original_aggregate(statuses)

    def unsafe_absence(self, target, observed, matches, reason=None, **kw):
        if reason == 'REQUIRED_ACL_BINDING_ABSENT':
            return original(self, target, observed, True, **kw)
        return original(self, target, observed, matches, reason, **kw)

    pairs = (
        ('KEX comparaison inversée', Assessment, 'compare', inverted, 'ssh_legacy', 'MP-23'),
        ('Résolution ACL ignorée', FactIndex, 'find', dropped_acl, 'acl_references_complete', 'MP-25'),
        ('PASS prioritaire sur FAIL', audit_v1, 'aggregate_statuses', ignored_failure, 'vty_mixed_outcomes', 'MP-26'),
        ('Liaison VTY absente acceptée', Assessment, 'compare', unsafe_absence, 'hardening_off', 'MP-26'),
    )
    results = []
    for mutation, module, attribute, replacement, fixture, check in pairs:
        with patch.object(module, attribute, replacement):
            audit = audit_v1.analyze_configuration(cases[fixture]['configuration']).audit
        actual = next(f.status for f in audit.findings if f.check_id == check)
        expected = cases[fixture]['expected'][check]
        results.append(dict(mutation=mutation, cas=fixture, contrôle=check, attendu=expected,
                            verdict_muté=actual, détectée=actual != expected))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('revised', type=Path)
    parser.add_argument('independent_output', type=Path)
    options = parser.parse_args()
    options.independent_output.mkdir(parents=True, exist_ok=False)
    report = Path(__file__).parent
    before, before_lines = batch(options.baseline.resolve())
    after, after_lines = batch(options.revised.resolve())
    assert {r['source']: r['sha256'] for r in before['results']} == {
        r['source']: r['sha256'] for r in after['results']}
    for stats in (before, after):
        assert stats['policy_sha256'] is None
    table(report / 'UNKNOWN_DIRECTIVES.csv', list(unknowns(before_lines, after_lines)))
    cases = read(ROOT / 'routeur/tests/huawei_fixtures/autonomous/cases.json')
    independent_rows = independent(cases, options.independent_output)
    table(report / 'EXPECTED_VS_ACTUAL.csv', independent_rows)
    mutation_rows = mutants(cases)
    table(report / 'MUTATIONS.csv', mutation_rows)
    tests = defaultdict(set)
    for r in independent_rows:
        if r['matched']:
            tests[r['check']].add(r['expected'])
    controls, _, commands = load_catalogue()
    revision = load_static_catalogue()
    syntax = {r['command_id']: r for r in commands}
    analysis, required = [], []
    for old in controls:
        check = old['control_id']
        spec = revision[check]
        facts = spec['facts'] or [old['parameters_to_extract']['observed_field']]
        context = spec['classification'] == 'contextual'
        analysis.append(dict(control_id=check, titre_V1=old['title'], objectif=old['security_objective'],
                             exigence_V1=old['requirement'], exigence_V11=spec['requirement'],
                             classe=spec['classification'], besoin_résiduel=spec['boundary'], objets=spec['scope'],
                             observé='; '.join(facts), comparateur=spec['mode'],
                             attendu=json.dumps(spec.get('expected', old['expected_values']['operand']),
                                               ensure_ascii=False) if not context else '',
                             pass_si='Objet qualifié et comparaison satisfaite' if not context else '',
                             fail_si='Objet qualifié et comparaison échouée' if not context else '',
                             non_applicable_si='Inventaire facultatif vide ou exclusion explicite propre au contrôle',
                             indéterminé_si=spec['boundary'] if context else
                             'Déclaration, contexte, portée ou dépendance non qualifiés',
                             verdicts_vérifiés='|'.join(sorted(tests[check])),
                             sources='; '.join(spec['sources'])))
        required.append(dict(control_id=check, objets=spec['scope'], faits_ou_champ=facts,
                             commandes=' | '.join(syntax[key]['syntax'] for key in spec['command_ids']),
                             vues=' | '.join(dict.fromkeys(syntax[key]['cli_context'] for key in spec['command_ids'])),
                             évaluation_static=check in after['distinct_controls_with_comparison'],
                             vérification_indépendante='|'.join(sorted(tests[check]))))
    table(report / 'CONTROL_ANALYSIS.csv', analysis)
    table(report / 'REQUIRED_DATA_MATRIX.csv', required)
    table(ROOT / 'Huawei_Audit_Control_Catalog_V1_1/CONTROL_CATALOG.csv',
          [{k: row[k] for k in ('control_id', 'titre_V1', 'exigence_V1', 'exigence_V11', 'classe', 'objets',
                                'observé', 'comparateur', 'attendu', 'besoin_résiduel', 'sources')} for row in analysis])
    write(report / 'BEFORE_AFTER_STATISTICS.json', dict(before=before, after=after,
          classifications=Counter(spec['classification'] for spec in revision.values()),
          independent_cases=len(cases), independent_expected=len(independent_rows),
          independent_matched=sum(r['matched'] for r in independent_rows),
          independent_controls_exercised=sum(bool(tests[check]) for check in revision),
          independent_controls_compared=sum(bool(tests[check] & {'PASS', 'FAIL'}) for check in revision),
          independent_controls_pass_and_fail=sum({'PASS', 'FAIL'} <= tests[check] for check in revision),
          mutations_detected=sum(r['détectée'] for r in mutation_rows), mutations=len(mutation_rows)))
    assert all(r['matched'] for r in independent_rows) and all(r['détectée'] for r in mutation_rows)


if __name__ == '__main__':
    main()
