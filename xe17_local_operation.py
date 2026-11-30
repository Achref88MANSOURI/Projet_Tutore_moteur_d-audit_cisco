"""Local Python entry points. The normal UI remains configuration-only.

The optional function is intentionally outside webapp.py and its API. The
producer builds both sealed evidence objects from raw data in one invocation.
"""
from audit.catalog.xe17_loader import BENCHMARK_ID

def analyze_run_all(text, *, input_completeness='complete'):
    from cis_operation import analyze
    return analyze(text,os_family='iosxe',benchmark=BENCHMARK_ID,audit_mode='configuration_only',
                   input_completeness=input_completeness,configuration_source='running_config_all')

def inspect_with_optional_show(text,show_outputs):
    from show_parsers.xe17_inputs import XE17Supplement
    from show_parsers.registry import XE17_REGISTRY
    from show_parsers.transaction import OperationalTransaction
    from audit.resolvers.xe17_local import reconcile
    request=XE17Supplement.model_validate({'show_outputs':show_outputs});request.check_size()
    analysis=analyze_run_all(text)
    transaction=OperationalTransaction.from_raw(analysis.normalized,analysis.configuration_evidence,request,registry=XE17_REGISTRY)
    report,bundle=reconcile(analysis.normalized,analysis.audit,analysis.configuration_evidence,transaction)
    # Proof projection is still for the configured document. Only stable
    # finding IDs/evidence are retained by conflict handling; no new pointer.
    return {'normalized':analysis.normalized,'audit':report.model_dump(mode='json'),
            'configured_audit':analysis.audit.model_dump(mode='json'),
            'provenance':analysis.provenance,'operational_evidence':bundle.model_dump(mode='json')}
