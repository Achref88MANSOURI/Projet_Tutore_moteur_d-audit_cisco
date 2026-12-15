"""Fixed expectations through the public operation, without supplied facts."""
from campaign import OUT, ROOT, save, v
from huawei import analyze_configuration
from collections import Counter
import sys


def run(phase):
    rows=[]
    for name,case in v.read(OUT/'NEW_TEST_CASES.json').items():
        op=analyze_configuration(case['configuration'])
        for cid,expected in case['expected'].items():
            technical=[e['cause'] for e in op.audit.technical_errors if e['check_id']==cid]
            finding=next((f for f in op.audit.findings if f['check_id']==cid),None)
            status=finding['status'] if finding else 'ERROR' if technical else 'MISSING'
            if phase=='before':
                rows.append(dict(case=name,control=cid,expected=expected,before=status,
                                discrepancy=expected!=status,diagnostics=' | '.join(technical)))
            else:
                rows.append(dict(case=name,control=cid,expected=expected,actual=status,
                                  correct=status==expected,diagnostics=' | '.join(technical)))
    save('REPRODUCED_DEFECTS.csv' if phase=='before' else 'EXPECTED_VS_ACTUAL.csv',rows)
    failed=[r['case'] for r in rows if r['expected']!=r.get('actual',r.get('before'))]
    print(len(rows),len(failed),failed)


if __name__=='__main__':
    run(sys.argv[1])
