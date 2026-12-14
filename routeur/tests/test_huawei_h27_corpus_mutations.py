"""Mutations tied to the H27 cases outside the routing regression fixtures."""
from pathlib import Path

from huawei import normalize_configuration


CORPUS = Path(__file__).parent / 'huawei_fixtures/h27/configs'


def analyze(number, filename, model, before, after):
    original = (CORPUS / f'{number}_{filename}.cfg').read_text(encoding='utf-8')
    assert before in original
    return normalize_configuration(original.replace(before, after, 1), platform=model,
                                   release='V800R023C00SPC500', export_kind='include-default')


def test_minimal_default_shaped_count_does_not_bypass_validation():
    document = analyze('01','minimal','NetEngine 8000 M4',
                       'user-interface maximum-vty 15','user-interface maximum-vty 22')
    assert not any(f.key == 'vty_max' for f in document.facts)
    assert document.common is None
    assert not document.effective_facts


def test_secure_management_synthetic_secret_reuse_is_omitted():
    token = 'LAB_H27_CREDENTIAL_PROBE_A7'
    document = analyze('02','secure_management','NetEngine 8000 M8',
                       'sysname H27-02-M8',f'sysname prefix-{token}\nopaque secret cipher "{token}"')
    assert token not in document.model_dump_json()
    assert any(s.status == 'protected' and s.command == 'hostname' for s in document.parsed.statements)
    assert document.common is None


def test_legacy_management_contradiction_preserves_both_positions():
    document = analyze('03','legacy_management','NetEngine 8000 M4',
                       'telnet server enable','telnet server enable\nundo telnet server enable')
    service = next(f for f in document.facts if f.key == 'telnet_disable')
    assert (service.state,service.lines,service.value) == ('conflict',(6,7),None)
    assert 'telnet' not in document.common['system'].get('management',{})


def test_multiservice_trunk_reference_invalidated_by_one_missing_target():
    document = analyze('06','multiservice','NetEngine 8000 M14',
                       'port trunk allow-pass vlan 100 200','port trunk allow-pass vlan 100 201')
    link = next(f for f in document.facts if f.key == 'trunk_vlan_list_reference')
    assert link.lines[0] == 24 and link.state == 'unresolved' and link.value is None
