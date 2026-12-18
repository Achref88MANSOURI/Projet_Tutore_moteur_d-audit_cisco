"""Replay the new cases via CLI and check all exports against the fixed expectations."""
from campaign import v, OUT, save
from collections import Counter
import json


def run():
    v.CASES = OUT/'NEW_TEST_CASES.json'
    docs = v.targeted()
    counts = v.stats(docs,'counterexamples',True)
    cases = v.read(v.CASES)
    rows = []
    for name,(norm,audit,html) in docs.items():
        assert audit['engine_version']=='2.0.1'
        assert all(key not in json.dumps(audit) for key in ['NOT_VERIFIABLE','mock-key'])
        for cid,expected in cases[name]['expected'].items():
            errors=[e for e in audit['technical_errors'] if e['check_id']==cid]
            f=next((f for f in audit['findings'] if f['check_id']==cid),None)
            actual=f['status'] if f else 'ERROR' if errors else 'MISSING'
            assert actual==expected and (not errors or expected=='ERROR'),(name,cid)
            rows.append(dict(case=name,control=cid,expected=expected,actual=actual,
                             diagnostic_count=len(errors),archive_verified=True))
    save('CLI_COUNTEREXAMPLES.csv',rows)
    print(counts)
    print(Counter(row['actual'] for row in rows))


if __name__=='__main__':
    run()
