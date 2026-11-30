"""Single-device policy, separate from CIS normative classification.

A contextual downgrade is not a CIS exception approval. Preserve evidence and
report execution status; never promote an indeterminate finding.
"""
from functools import lru_cache
from pathlib import Path
import json
from .catalog.xe17_loader import BENCHMARK_ID
from .models import AuditStatus


@lru_cache(maxsize=1)
def _matrix():
    payload = json.loads((Path(__file__).parent / 'catalog' / 'xe17_local_scope.json').read_text(encoding='utf-8'))
    rows = payload['controls']
    result = {row['id']: row for row in rows}
    if payload['benchmark'] != BENCHMARK_ID or len(result) != 84 or len(rows) != 84:
        raise ValueError('Invalid local scope matrix')
    if {row['id'] for row in rows if row['topology_required']} != {'3.1.4', '3.2.1', '3.2.2'}:
        raise ValueError('Invalid topology scope')
    if any(type(row[field]) is not bool for row in rows for field in
           ('topology_required', 'context_exception', 'observation_needed_for_full_claim')):
        raise ValueError('Invalid scope flag')
    return result


def validate_scope(controls):
    matrix = _matrix()
    if {control['id'] for control in controls} != set(matrix):
        raise ValueError('Local scope and XE17 catalogue differ')
    fields = ('title', 'assessment', 'profile_level', 'page', 'strategy', 'legacy_id', 'predicate', 'family')
    if any(control[field] != matrix[control['id']][field] for control in controls for field in fields):
        raise ValueError('Local scope changes normative metadata or evaluator mapping')


def qualify(finding, facts=None):
    cid = finding.check_id.removeprefix('CIS-')
    row = _matrix()[cid]
    if row['topology_required']:
        return finding.model_copy(update={'status':AuditStatus.NEEDS_REVIEW,
            'applicability':'APPLICABILITY_UNKNOWN','reason':row['reason']+' '+finding.reason})
    if row['context_exception'] and finding.status == AuditStatus.FAIL:
        # The loopback refinement handles multiple-interface exceptions itself.
        # An absent interface or missing address has a different cause.
        if facts is not None and cid == '2.4.1':
            return finding
        return finding.model_copy(update={'status':AuditStatus.NEEDS_REVIEW,
            'reason':'Observed CIS deviation; legitimate purpose or approved exception cannot be decided locally. '+row['reason']+' '+finding.reason})
    return finding
