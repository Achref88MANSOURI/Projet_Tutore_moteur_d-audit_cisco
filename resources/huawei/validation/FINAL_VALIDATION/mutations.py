"""Run source-level mutations in process, each restored before the next case."""
import csv
import inspect
import json
from pathlib import Path
import sys
from textwrap import dedent
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'routeur'))
from huawei import analyze_configuration
from huawei.audit_v2 import decision, management, control, forwarding, resolution

CASES = json.loads((ROOT/'routeur/tests/huawei_fixtures/v2/cases.json').read_text(encoding='utf8'))
MUTANTS = [
    (management,'management','set(algos)<=set(d.current[\'expected\'])','True','acces-faible','MP-21'),
    (management,'management',"cid == 'MP-01'","cid != 'MP-01'",'acces-protege','MP-02'),
    (management,'snmp','<= 5','<= 6','usm-seuil','MP-32'),
    (management,'snmp','>= 5','>= 3','usm-fenetre','MP-32'),
    (management,'time_and_logs','trusted=bool(trust)','trusted=True','temps-non-fiable','MP-18'),
    (management,'terminals','0 < (v.value or 0)','0 <= (v.value or 0)','timeout-nul','MP-07'),
    (resolution.Resolution,'acl_path',"return False, 'Liaison absente'","return True, 'Liaison absente'",'acces-faible','MP-25'),
    (resolution.Resolution,'acl_path',"return False, 'Autorisation générale'","return True, 'Autorisation générale'",'ecoute-ouverte','MP-25'),
    (control,'bgp',"args.get('mode')!='alert-only'","True",'bgp-alerte','CP-03'),
    (decision,'aggregate',"quantifier == 'exists'","False",'journaux-mixtes','MP-19'),
    (decision,'aggregate',"if decisive in statuses:",'if decisive in statuses and not errors:','mixte','MP-05'),
    (forwarding,'forwarding',"not in IPv6Network","in IPv6Network",'ipv6-faible','DP-14'),
    (forwarding,'forwarding','state.value==30','state.value>=30','ipv6-faible','DP-15'),
    (forwarding,'traffic',"behavior[0].key=='v1_traffic_deny'","True",'filtrage-permit','DP-03'),
    (management,'management',"if not state.value:","if False:",'ssh-off','MP-21'),
    (resolution.Resolution,'acl_path','not remaining and not targeted_deny','False','cpu-exemption-generale','CP-25'),
    (management,'management',"if not state.value:","if False:",'acl-sans-service','MP-25'),
    (resolution.Resolution,'acl_path','selected |= hit','selected = True','acl-permit-masque','MP-25'),
    (management,'management',"family = args.get('family', 'ipv4')","family = 'ipv4'",'netconf-v6-acl-v4','MP-38'),
]


def run():
    results = []
    for owner,name,before,after,case,cid in MUTANTS:
        method = getattr(owner,name)
        source = dedent(inspect.getsource(method))
        assert before in source
        namespace = {}
        exec(compile(source.replace(before,after),'<controlled-mutation>','exec'),method.__globals__,namespace)
        fixture = CASES[case]
        def observe():
            report = analyze_configuration(fixture['configuration']).audit
            return next((item['status'] for item in report.findings if item['check_id']==cid), 'NO_DECISION')
        expected = fixture['expected'][cid]
        assert observe()==expected,(case,cid)
        with patch.object(owner,name,namespace[name]):
            actual = observe()
        results.append(dict(case=case,control=cid,method=name,original=before,mutation=after,
                            expected=expected,mutant=actual,detected=expected!=actual))
    return results


if __name__=='__main__':
    results = run()
    with Path(__file__).with_name('MUTATION_RESULTS.csv').open('w',encoding='utf-8-sig',newline='') as output:
        writer = csv.DictWriter(output,fieldnames=results[0])
        writer.writeheader()
        writer.writerows(results)
    print(sum(row['detected'] for row in results),len(results))
    assert all(row['detected'] for row in results)
