"""The combined profile and its original DISA requirements."""
import json
from functools import lru_cache
from pathlib import Path

BENCHMARK_ID = 'DISA_NOKIA_SR_OS_25X_V1R1'

# Explicit requirements in the bundled STIG check text. The remaining
# unimplemented checks keep an unqualified dependency rather than a guess.
EVIDENCE_DEPENDENCIES = {
    'V-283776': ('organization_policy', 'operational_state'),
    'V-283786': ('external_backup_records',),
    'V-283789': ('observed_release', 'vendor_support_status'),
    'V-283793': ('approved_trust_anchors', 'operational_state'),
    'V-283795': ('approved_time_policy', 'operational_state'),
    'V-283843': ('network_design', 'operational_state'),
    'V-283862': ('approved_multicast_groups', 'operational_state'),
    'V-283915': ('management_design', 'operational_state'),
}

@lru_cache(maxsize=1)
def source_documents():
    return tuple(json.loads(path.read_text(encoding='utf-8'))
                 for path in sorted(Path(__file__).with_name('catalog').glob('*.json')))


def catalogue():
    from .audit import RULES
    from .audit_v14 import LOCAL_REMEDIATION, LOCAL_RULES

    rules = {f'V-283{key}': (key, *rule) for key, rule in RULES.items() if key not in LOCAL_RULES}
    controls = []
    sources = []
    for document in source_documents():
        source_id = document['benchmarkId']
        sources.append(dict(benchmark_id=source_id, title=document['title'],
                            version=document['version'], requirements=len(document['groups'])))
        for source in document['groups']:
            stig_id = source['groupId']
            rule = rules.get(stig_id)
            execution = 'IMPLEMENTED_CONFIG_SUBSET' if rule else 'NOT_IMPLEMENTED'
            control = dict(stig_id=stig_id, rule_id=source['ruleId'],
                           source_benchmark_id=source_id, title=source['ruleTitle'], control_source='DISA_STIG',
                           severity=source['ruleSeverity'], execution_status=execution,
                           stig_status='NOT_EVALUATED', check=source['ruleCheckContent'],
                           remediation=source['ruleFixText'],
                           evidence_dependencies=list(EVIDENCE_DEPENDENCIES.get(stig_id, ())) or None)
            if rule:
                key, plane, title, criterion, module = rule
                control.update(id=f'CFG-{key}', plane=plane, predicate_title=title,
                               criterion=criterion, yang_module=module)
            controls.append(control)
    local_controls = [
        dict(id=key, control_source='LOCAL_HARDENING', plane=plane, title=title,
             criterion=criterion, yang_module=module, severity='local',
             execution_status='IMPLEMENTED_CONFIG_SUBSET', remediation=LOCAL_REMEDIATION[key])
        for key, (plane, title, criterion, module) in LOCAL_RULES.items()
    ]
    metadata = dict(benchmark_id=BENCHMARK_ID, name='Nokia SR OS 25.7 — DISA STIG V1R1',
                    internal_profile=True, sources=sources, total_controls=len(controls),
                    predicate_count=len(rules) + len(local_controls), stig_predicate_count=len(rules),
                    local_predicate_count=len(local_controls), without_predicate=len(controls)-len(rules))
    return dict(metadata=metadata, controls=controls, local_controls=local_controls)


def manifest():
    profile = catalogue()
    return dict(metadata=profile['metadata'], rules=[
        row for row in profile['controls'] if 'id' in row
    ] + profile['local_controls'])
