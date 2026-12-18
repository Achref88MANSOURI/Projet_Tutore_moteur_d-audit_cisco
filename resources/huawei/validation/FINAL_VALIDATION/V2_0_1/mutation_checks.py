"""Historical and new, isolated in-memory source mutations. Run from the repository root."""
from campaign import OUT, save, v
from huawei import analyze_configuration
from huawei.audit_v2 import management, selection, forwarding, ntp, resolution, control, decision
from textwrap import dedent
from unittest.mock import patch
import inspect
from contextlib import ExitStack
import mutations


EXTRA = [
    (control,'check_filter','count < ALL_ROUTES','count <= ALL_ROUTES','route-any'),
    (control,'check_filter','0 < count','0 <= count','route-shadow'),
    (control,'check_filter','binding,routes,proof','binding,ROUTES,proof','route-global-disjoint'),
    (selection,'prefix_match',"entry.get('le',32 if 'ge' in entry else length)",'length','route-union'),
    (selection,'route_filter',"lambda f:f.value['index']","lambda f:f.lines[0]",'route-shadow'),
    (selection,'route_policy','_,space = partition(space,match)','space = space','route-masked-node'),
    (selection,'route_policy','test,match,proof','test,space,proof','route-criteria-disjoint'),
    (forwarding,'traffic','drop and reachable','drop','mqc-shadow'),
    (forwarding,'traffic','hit,remaining = split','hit,unused = split','mqc-masked'),
    (forwarding,'traffic','rejected |= drop and reachable','rejected = rejected and drop and reachable','mqc-overlap'),
    (forwarding,'traffic','key=lambda item:item[0]','key=lambda item:item[1].lines[0]','mqc-shadow'),
    (forwarding,'traffic',"if rule.value.get('action','permit')=='permit':","if True:",'mqc-acl-deny-only'),
    (management,'ssh_users','if not service.value:',"if service.origin=='conflict':",'stelnet-inactive'),
    (resolution.Resolution,'ssh_families','if state.value','if True','residual-v6'),
    (resolution.Resolution,'resolve_ssh',"('netconf',False)","('netconf',True)",'netconf-disabled'),
    (forwarding,'arp_capable','if not name.startswith','if False and not name.startswith','arp-LoopBack1'),
    (forwarding,'arp_capable','f.value is False','f.value is True','arp-shutdown'),
    (forwarding,'forwarding',"limits['min'] <= limits['max']","limits['min'] < limits['max']",'mss-eq'),
    (ntp,'access','address & mask == value','True','ntp-outside'),
    (ntp,'access',"('server','synchronization')","('server',)",'server-synchronization'),
    (ntp,'access','all(valid.values())','True','ntp-broad-peer'),
    (ntp,'access','binding = entries[0]','binding, = entries','ntp-repeat-name'),
    (ntp,'access','if not d.unique(entries,level):','if False:','ntp-conflicting-bindings'),
    (forwarding,'ipv6',"if not prefixes and r.find('v1_ra_prefix_default',view):",'if False:','ra-withdrawn'),
    (control,'control','if not local and not auth and target','if False and not local and not auth and target','dcn-loop'),
    (decision.Decisions,'evidence','syntax_key=statement.command','syntax_key=fact.key','alias'),
]


def run():
    results=mutations.run()
    for row in results:
        row['suite']='2.0'
    cases=v.read(OUT/'NEW_TEST_CASES.json')
    for owner,name,before,after,case in EXTRA:
        sample=cases[case]
        cid,expected=next(iter(sample['expected'].items()))
        method=getattr(owner,name)
        src=dedent(inspect.getsource(method))
        assert before in src,(case,before)
        ns={}
        exec(compile(src.replace(before,after),'<v201-mutant>','exec'),method.__globals__,ns)

        def observe():
            op=analyze_configuration(sample['configuration'])
            finding=next((f for f in op.audit.findings if f['check_id']==cid),None)
            if not finding:
                return 'ERROR' if any(e['check_id']==cid for e in op.audit.technical_errors) else 'MISSING'
            for e in finding['evidence']:
                statement=op.normalized['parsed']['statements'][int(e['json_pointer'].split('/')[-1])]
                if e['observed_value']['syntax_key']!=statement['command']:
                    return 'BROKEN_EVIDENCE'
            return finding['status']

        assert observe()==expected,case
        with ExitStack() as stack:
            # Patch imported references too. A mutation must reach the live caller.
            for namespace in dict.fromkeys((owner,control,selection,forwarding,management,ntp)):
                if getattr(namespace,name,None) is method:
                    stack.enter_context(patch.object(namespace,name,ns[name]))
            actual=observe()
        results.append(dict(case=case,control=cid,method=name,original=before,mutation=after,
                            expected=expected,mutant=actual,detected=actual!=expected,suite='2.0.1'))
    save('MUTATION_RESULTS.csv',results)
    print(len(results),[r['case'] for r in results if not r['detected']])
    assert all(row['detected'] for row in results)


if __name__=='__main__':
    run()
