"""Real repository integration; no mock of TTP/normalizer in these tests."""
import pytest
from audit.catalog.xe17_loader import BENCHMARK_ID, LEGACY_ID, CISIOSXE17Catalog
from audit.cis import audit_cis_normalized
from cis_operation import analyze
from cli import normalize

BASE = '''version 17.12
hostname XE-AUDIT-LAB
ip http server
no ip http secure-server
ip http max-connections 2
ip http timeout-policy idle 600 life 900 requests 100
ip http authentication local
username auditlocal privilege 1 secret TestOnly-Secret-91
ip ssh time-out 60
login on-success log
login on-failure log
archive
 log config
  logging enable
!
end
'''

def run(text=BASE, **kwargs):
    return analyze(text, os_family='iosxe', benchmark=BENCHMARK_ID,
                   input_completeness=kwargs.pop('input_completeness','complete'), **kwargs)


def findings(report):return {f.check_id.removeprefix('CIS-'):f for f in report.findings}


def test_catalog_and_versioned_ids():
    cat=CISIOSXE17Catalog()
    assert len(cat.controls_for_profile(2))==84
    assert len(cat.controls_for_profile(1))==75
    assert len(cat.controls_for_profile(2,include_lower=False))==9
    assert cat.control('1.1.4')['legacy_id']=='1.1.6'
    assert cat.control('1.2.8')['legacy_id']=='1.2.9'
    assert cat.control('2.1.5')['legacy_id']=='2.1.6'
    assert cat.control('2.1.6')['legacy_id']=='2.1.7'
    assert cat.control('3.3.3.1')['legacy_id']=='3.3.4.1'
    assert cat.control('1.1.5')['legacy_id'] is None


def test_full_transaction():
    r=run(); f=findings(r.audit)
    assert len(f)==84 and r.audit.scope.scope_id=='CIS_IOS_XE_17_V2_2_2_RUNNING_CONFIG'
    assert r.audit.profile['benchmark_id']==BENCHMARK_ID
    assert r.audit.scope.manual_controls==33
    assert len([x for x in f.values() if x.execution_status=='MANUAL'])==33
    assert all(x.status.value=='NEEDS_REVIEW' for x in f.values() if x.execution_status=='MANUAL')
    assert f['1.2.9'].status.value=='PASS'
    assert f['1.2.10'].status.value=='PASS'
    assert f['2.1.1.1.4'].status.value=='PASS'
    assert f['2.2.8'].status.value=='PASS'
    assert f['1.1.5'].status.value=='PASS'
    assert f['2.2.1'].status.value=='NEEDS_REVIEW'
    assert 'TestOnly-Secret-91' not in r.model_dump_json()
    assert sum(r.audit.counts.values())==84
    assert {x['check_id'] for x in r.provenance['findings']}=={x.check_id for x in f.values()}


def test_negative_witnesses_and_collision():
    text=BASE.replace('max-connections 2','max-connections 5').replace('time-out 60','time-out 90').replace('login on-failure log','no login on-failure log').replace('authentication local','authentication enable')
    f=findings(run(text).audit)
    assert f['1.2.9'].status.value=='FAIL'
    assert f['2.1.1.1.4'].status.value=='FAIL'
    assert f['2.2.8'].status.value=='FAIL'
    assert f['1.1.5'].status.value=='FAIL'
    assert 'VTY' in f['1.1.4'].title.upper()
    assert 'HTTP' in f['1.2.10'].title.upper()


def test_both_servers_off_and_partial():
    text=BASE.replace('ip http server','no ip http server')
    full=findings(run(text).audit)
    for cid in ('1.1.5','1.2.9','1.2.10','1.3.4'):
        assert full[cid].status.value=='PASS'
    f=findings(run(text,input_completeness='partial').audit)
    assert f['1.2.9'].status.value=='NEEDS_REVIEW'


def test_unknown_rewrite_blocks_old_value():
    text=BASE.replace('ip http max-connections 2','ip http max-connections 2\nip http max-connections 999 invalid')
    assert findings(run(text).audit)['1.2.9'].status.value=='NEEDS_REVIEW'


def test_imported_json_does_not_authorize_pass():
    raw=normalize(BASE,os_family='iosxe')
    report=audit_cis_normalized(raw,benchmark=BENCHMARK_ID,platform_family='iosxe',input_completeness='complete',profile_level=2)
    assert report.counts['PASS']==0 and report.counts['FAIL']==0 and report.counts['NEEDS_REVIEW']==84


def test_profile_2_manual_only():
    report=run(profile_level=2,include_lower=False).audit
    assert len(report.findings)==9 and report.execution_counts['MANUAL']==9


def test_no_silent_platform_switch_or_enriched():
    with pytest.raises(ValueError):run(BASE.replace('version 17.12','version 16.9'))
    with pytest.raises(ValueError):analyze(BASE,os_family='ios',benchmark=BENCHMARK_ID)
    with pytest.raises(ValueError):run(audit_mode='enriched')
    with pytest.raises(ValueError):audit_cis_normalized({},benchmark='TYPO')


def test_old_dispatch_unchanged():
    raw=normalize('version 15.4\nhostname R1\nend\n',os_family='ios')
    default=audit_cis_normalized(raw,profile_level=2,platform_family='ios')
    explicit=audit_cis_normalized(raw,profile_level=2,platform_family='ios',benchmark=LEGACY_ID)
    assert default.model_dump()==explicit.model_dump()
    assert default.scope.scope_id=='CIS_IOS15_V4_1_1_RUNNING_CONFIG'
