"""Reconcile the final batch, independent oracles and JUnit identifiers."""
from collections import Counter
import csv
import json
from pathlib import Path
import xml.etree.ElementTree as ET

OUT = Path(__file__).resolve().parent
ROOT = OUT.parents[1]


def read(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def table(name):
    with (OUT / name).open(encoding='utf-8-sig', newline='') as stream:
        return list(csv.DictReader(stream))


def write(name, fields, rows):
    with (OUT / name).open('w', encoding='utf-8-sig', newline='') as stream:
        writer = csv.writer(stream)
        writer.writerow(fields)
        writer.writerows(rows)


def check_campaigns():
    cases = read(OUT / 'NEW_TEST_CASES.json')
    oracle = {(case, key): value for case, sample in cases.items()
              for key, value in sample['expected'].items()}
    for name in ('REPRODUCED_DEFECTS', 'EXPECTED_VS_ACTUAL', 'CLI_COUNTEREXAMPLES'):
        rows = table(name + '.csv')
        assert len(rows) == len(oracle)
        assert {(r['case'], r['control']): r['expected'] for r in rows} == oracle
        if name != 'REPRODUCED_DEFECTS':
            assert all(r['actual'] == r['expected'] for r in rows)
    assert all(r['detected'] == 'True' for r in table('MUTATION_RESULTS.csv'))
    assert all(r['verified'] == 'True' for r in table('EVIDENCE_VALIDATION.csv'))
    for phase in ('before', 'after'):
        rows = table('ORACLES_' + phase + '.csv')
        assert len(rows) == 227 + 265 and all(r['same_property'] == 'True' for r in rows)
        assert [(r['file'], r['control']) for r in rows if r['same_aggregate'] != 'True'] == [
            ('NE8-MCAST-05.cfg', 'CP-09')]

    stats = read(OUT / 'AFTER.json')
    controls = read(ROOT / 'Huawei_Audit_Control_Catalog_V2/CONTROL_CATALOG.json')['controls']
    external = {c['id']: c['external'] for c in controls}
    counts = Counter()
    for group, folder, run in zip(('deployment', 'legacy'),
                                  ('huawei_batch_results', 'tmp/201oldafter'), stats['runs']):
        files = list((ROOT / folder / run).rglob('audit.json'))
        assert len(files) == stats[group]['configurations']
        verdicts = Counter()
        for path in files:
            audit = read(path)
            assert audit['engine_version'] == '2.0.1' and not audit['technical_errors']
            assert len(audit['findings']) == 69
            assert {r['check_id'] for r in audit['findings']} == set(external)
            for finding in audit['findings']:
                verdicts[finding['status']] += 1
                if finding['status'] == 'UNKNOWN':
                    cid = finding['check_id']
                    reasons = {o['missing_external'] for o in finding['objects'] if o['status'] == 'UNKNOWN'}
                    assert external[cid] and reasons == {external[cid]}
                    counts[cid, group] += 1
        assert verdicts == stats[group]['verdicts']
    write('EXTERNAL_DEPENDENCIES.csv', ['control', 'external', 'deployment', 'legacy'],
          ((cid, external[cid], counts[cid, 'deployment'], counts[cid, 'legacy'])
           for cid in sorted({cid for cid, group in counts})))
    print(len(oracle), 'new oracles,', sum(counts.values()), 'external decisions')


def junit(name):
    data = ET.parse(ROOT / 'tmp' / (name + '.xml'))
    result = {}
    for test in data.iter('testcase'):
        key = test.get('classname'), test.get('name')
        assert key not in result, key
        result[key] = next((label for label in ('failure','error','skipped')
                            if test.find(label) is not None), 'passed')
    print(name, len(result), Counter(result.values()))
    return result


def regression():
    before = junit('v2_pre')
    after = junit('v201_reception')
    changed = sorted(set(before) | set(after))
    write('REGRESSION_COMPARISON.csv', ['module', 'test', 'historical', 'final'],
          ((*k, before.get(k, '-'), after.get(k, '-')) for k in changed
           if before.get(k) not in (None, 'passed') or after.get(k) != 'passed'))
    assert set(before) <= set(after)
    assert all(after[k] == ('passed' if v == 'error' else v) for k, v in before.items())
    assert all(after[k] == 'passed' for k in set(after) - set(before))
    assert sum(v == 'failure' for v in before.values()) == 10


if __name__ == '__main__':
    check_campaigns()
    regression()
