"""Seven J13.2 in-memory mutations; only assertion failures count as killed."""
import json
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0,str((Path(__file__).resolve().parents[3] / 'routeur')))
import test_juniper_consolidation as tests
from juniper import projection, privacy, semantics, rules
from juniper.models import JunosConfiguration
from juniper.evaluation import View


def main():
    selector=rules._syslog_selector
    resolve=semantics.bgp_peers
    has=View.has
    mutations=[
        ('transverse masking disabled',patch.object(privacy.ExportPolicy,'text',lambda self,v:v),
         tests.assert_export_safe),
        ('canonical XML projection disabled',patch.object(projection,'canonicalize',lambda parsed:parsed),
         tests.test_syslog_snmp_triplet_canonical_paths_all_verdicts_and_evidence),
        ('syslog facility exclusions ignored',patch.object(rules,'_syslog_selector',
            lambda view,path,facility,levels,**kw:selector(view,path,facility,levels,all_facilities=False)),
         lambda:tests.test_syslog_selector_restrictions('authorization none','FAIL')),
        ('BGP key borrowed across groups',patch.object(semantics,'bgp_peers',
            lambda view:tuple({**p,'authentication_key_present':True} for p in resolve(view))),
         tests.test_bgp_override_and_unknown_inheritance_cannot_borrow_another_groups_key),
        ('unknown converted to false',patch.object(View,'has',lambda self,*p:False if (v:=has(self,*p)) is None else v),
         lambda:tests.test_static_unknown_is_not_false('candidate','complete')),
        ('unjustified completeness',patch.object(JunosConfiguration,'covered',lambda self,*p:True),
         lambda:tests.test_static_unknown_is_not_false('committed','partial')),
        ('observation qualification bypassed',patch.object(View,'qualified_platform',lambda self:('vmx','18.3R1.9')),
         tests.test_qualified_platform_rejects_conflicting_identity),
    ]
    results=[]
    for name,mutation,assertion in mutations:
        assertion()  # Establish that the same independent check passes unmutated.
        with mutation:
            try:assertion()
            except AssertionError:killed=True
            else:killed=False
        results.append({'mutation':name,'killed':killed})
        print(('KILLED: ' if killed else 'SURVIVED: ')+name)
    out=Path(__file__).resolve().parents[2]/'juniper/results/Junos_6_tests_results_J13_2/mutations.json'
    out.write_text(json.dumps(results,indent=2)+'\n',encoding='utf-8')
    assert all(row['killed'] for row in results)


if __name__=='__main__':main()
