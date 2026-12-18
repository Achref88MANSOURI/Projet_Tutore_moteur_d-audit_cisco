"""Run five focused Junos QA mutation probes without changing production files.

From ``routeur/`` run ``..\\.venv\\Scripts\\python.exe ../resources/tests/routeur/juniper_mutations.py``.
Each probe applies one in-memory mutant and requires the corresponding
independent regression assertion to fail (the mutant is then reported killed).
"""

import importlib.util
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str((Path(__file__).resolve().parents[3] / 'routeur')))

from juniper import evaluation, parser
from juniper.models import JunosConfiguration


TEST_FILE = Path(__file__).with_name('test_juniper_parser.py')
SPEC = importlib.util.spec_from_file_location('juniper_parser_tests', TEST_FILE)
TESTS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(TESTS)


def _inactive_ignored(tokens, source_file):
    facts = _ORIGINAL_HIERARCHICAL(tokens, source_file)
    return [fact.model_copy(update={'active': True}) for fact in facts]


def _deactivate_ignored(tokens, source_file):
    facts = _ORIGINAL_SET(tokens, source_file)
    return [fact.model_copy(update={'active': True}) for fact in facts]


def _universal_uses_all(decisions, **kwargs):
    decisions = list(decisions)
    status = 'FAIL' if all(decision.status == 'FAIL' for decision in decisions) else 'PASS'
    return evaluation.Decision(status, 'mutated universal predicate')


_ORIGINAL_HIERARCHICAL = parser._hierarchical
_ORIGINAL_SET = parser._set

MUTANTS = (
    ('inactive marker ignored', patch.object(parser, '_hierarchical', _inactive_ignored),
     TESTS.test_inactive_parent_and_later_set_deactivate_are_inactive),
    ('deactivate ignored', patch.object(parser, '_set', _deactivate_ignored),
     TESTS.test_inactive_parent_and_later_set_deactivate_are_inactive),
    ('unresolved condition considered covered', patch.object(JunosConfiguration, 'covered', lambda self, *prefix: True),
     TESTS.test_condition_wildcard_and_apply_groups_except_are_reported_conservatively),
    ('producer seal bypassed', patch.object(evaluation, 'trusted', lambda document: True),
     TESTS.test_a_copied_and_tampered_normalized_document_is_not_trusted),
    ('universal FAIL uses all instead of any', patch.object(evaluation, 'universal', _universal_uses_all),
     TESTS.test_universal_predicate_fails_when_any_applicable_object_fails),
)


def main():
    for label, mutant, assertion in MUTANTS:
        with mutant:
            try:
                assertion()
            except AssertionError:
                print(f'KILLED: {label}')
            else:
                raise SystemExit(f'SURVIVED: {label}')
    print(f'{len(MUTANTS)} targeted mutations killed')


if __name__ == '__main__':
    main()
