"""Additional local blockers and preserved alternative requests. Explicit O5 suite."""
from ios15_characterize import HOST, cap
from test_ios15_orchestration import CFG, STALE, active, fs, needs, run
from test_operational_ios_services import TIMEOUT, detail, inventory, show, LOG


def test_or10_tty_local_contradiction_does_not_hide_another_detail():
    cfg = CFG.replace('line vty', 'line 1\n exec-timeout 5 0\nline vty')
    result = run(inventory('TTY', 'TTY'), detail(1, TIMEOUT), cfg=cfg)
    f = fs(result)['1.2.8']
    assert f.review_reason == 'SOURCE_CONFLICT'
    assert f.operational_sources == ('capture-1', 'capture-2')
    assert needs(result, '1.2.8') == {'SOURCE_CONFLICT', 'CAPTURE_REQUIRED'}
    assert [n.target.arguments for n in result.operational_evidence.needs
            if n.target and '1.2.8' in n.controls] == [('2',)]


def test_or10_aux_and_syslog_independent():
    cfg = CFG.replace('line vty', 'logging trap 4\nline aux 0\n transport input ssh\nline vty')
    result = run(inventory('AUX'), detail(1, 'Allowed input transports are none.'),
                 show('show logging', LOG), cfg=cfg)
    assert needs(result, '1.2.11') == needs(result, '2.2.5') == {'SOURCE_CONFLICT'}
    assert fs(result)['1.2.11'].operational_sources == ('capture-1','capture-2')
    assert fs(result)['2.2.5'].operational_sources == ('capture-3',)
    assert fs(result)['2.2.1'].status.value == 'PASS'


def test_or11_complete_nonremote_notification_is_not_recollected():
    local = cap(' host', HOST.replace('192.0.2.8', '192.0.2.1'))
    result = run(local, context={'snmp_notifications_required': True})
    assert result.operational_evidence.captures[0].qualified_completeness == 'complete'
    assert needs(result, '1.5.7') == {'EVIDENCE_INSUFFICIENT'}
    assert 'show snmp host' not in active(result)


def test_or07_platform_block_without_eligible_inventory():
    result = run(STALE, cfg='version 15.4\nhostname R1\nend\n')
    assert needs(result, '3.1.4') == {'SOURCE_CONFLICT'}
    assert fs(result)['3.1.4'].applicability == 'APPLICABILITY_UNKNOWN'


def test_or22_mixed_agent_and_platform_scope():
    result = run(STALE, context={'snmp_required': True, 'snmp_notifications_required': False})
    for cid in ('1.5.1','1.5.7'):
        assert fs(result)[cid].status.value == 'NOT_APPLICABLE'
        assert not fs(result)[cid].operational_sources and not needs(result, cid)
