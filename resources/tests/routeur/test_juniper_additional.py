"""Regression cases discovered from public input and literal-value boundaries."""
from pathlib import Path
import pytest
from juniper.normalize import normalize
from juniper.parser import parse,JunosParseError
from juniper.evaluation import View


@pytest.mark.parametrize('text',[
    'system { login { message "apply-groups"; } }',
    'set system login message "apply-groups"\n',
    '<configuration><system><login><message>apply-groups</message></login></system></configuration>',
])
def test_literal_directive_text_is_a_value_not_an_inheritance_instruction(text):
    document=normalize(text,input_completeness='complete',source_kind='committed')
    assert not document.issues
    assert View(document).has('system','login','message','[present]') is True


def test_quoted_ssh_keyword_is_not_proof_of_disabled_service():
    document=normalize('system { services { ssh { "disable"; } } }',input_completeness='complete',source_kind='committed')
    assert View(document).has('system','services','ssh','disable') is None


def test_public_redacted_example_is_not_accepted_as_a_complete_valid_snapshot():
    # Upstream anonymisation removed a semicolon after encrypted-password ******.
    # Keep that source defect visible instead of repairing it to make parsing pass.
    text=(Path(__file__).parent/'juniper_fixtures/public_mx480.conf').read_text(encoding='utf-8')
    with pytest.raises(JunosParseError):parse(text)


def test_auto_detection_rejects_unknown_input_without_selecting_a_catalogue():
    from cli import normalize as normalize_input
    from platforms import identify

    text = 'unidentified file content with no configuration signature'
    assert identify(text) is None
    with pytest.raises(ValueError, match='Unknown configuration platform'):
        normalize_input(text, os_family='auto')


def test_junos_transaction_rejects_client_supplied_precomputed_observations():
    from juniper.operation import analyze_request
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        analyze_request({
            'configuration': 'system { host-name edge; }',
            'audit_mode': 'enriched',
            'show_outputs': [{
                'command': 'show version', 'output': '',
                'fields': {'model': 'vmx', 'software_version': '18.3R1.9'},
                'identity': 'MATCHED', 'exhaustive': True,
            }],
        })


@pytest.mark.parametrize('text', [
    'unknown_vendor { some_setting enabled; }',
    'set unknown_vendor some_setting enabled',
    '<configuration><unknown-vendor><setting>enabled</setting></unknown-vendor></configuration>',
])
def test_explicit_junos_family_does_not_turn_unknown_hierarchy_into_an_audit(text):
    from juniper.operation import analyze_request

    with pytest.raises(JunosParseError, match='No recognized Junos'):
        analyze_request({
            'configuration': text, 'configuration_source': 'committed',
            'input_completeness': 'complete',
        })
