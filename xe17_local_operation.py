"""XE producer shared by the isolated Web worker and the local Python entry points."""
from audit.catalog.xe17_loader import BENCHMARK_ID


def evaluate(document, configured, evidence, supplement):
    from audit.resolvers.xe17_local import resolve
    from show_parsers.registry import XE17_REGISTRY
    from show_parsers.transaction import OperationalTransaction
    from show_parsers.xe17_inputs import XE17Supplement

    if not isinstance(supplement, XE17Supplement):
        raise ValueError('XE17 evaluation requires raw XE17 input')
    transaction = (OperationalTransaction.from_raw(document, evidence, supplement, registry=XE17_REGISTRY)
                   if supplement.audit_mode == 'enriched' else None)
    return resolve(document, configured, evidence, transaction)


def analyze_run_all(text, *, input_completeness='complete'):
    from cis_operation import analyze

    return analyze(text, os_family='iosxe', benchmark=BENCHMARK_ID, audit_mode='configuration_only',
                   input_completeness=input_completeness, configuration_source='running_config_all')


def inspect_with_optional_show(text, show_outputs):
    from cis_operation import analyze

    result = analyze(text, os_family='iosxe', benchmark=BENCHMARK_ID, audit_mode='enriched',
                     input_completeness='complete', configuration_source='running_config_all',
                     show_outputs=show_outputs)
    return {'normalized': result.normalized, 'audit': result.audit.model_dump(mode='json'),
            'configured_audit': result.configured_audit.model_dump(mode='json'),
            'provenance': result.provenance,
            'operational_evidence': result.operational_evidence.model_dump(mode='json')}
