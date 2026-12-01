"""Single-device policy, separate from CIS normative classification.

A contextual downgrade is not a CIS exception approval. Preserve evidence and
report execution status; never promote an indeterminate finding.
"""
from functools import lru_cache
from pathlib import Path
import json
from .models import AuditStatus

@lru_cache(maxsize=1)
def _matrix():
    rows=json.loads((Path(__file__).parent/'catalog'/'xe17_local_scope.json').read_text(encoding='utf-8'))['controls']
    result={r['id']:r for r in rows}
    if len(result)!=84 or len(rows)!=84: raise ValueError('Invalid local scope matrix')
    return result

def validate_scope(controls):
    if {c['id'] for c in controls} != set(_matrix()):
        raise ValueError('Local scope and XE17 catalogue differ')

def qualify(finding):
    row=_matrix()[finding.check_id.removeprefix('CIS-')]
    status=finding.status
    if row['topology_required']:
        return finding.model_copy(update={'status':AuditStatus.NEEDS_REVIEW,
            'applicability':'APPLICABILITY_UNKNOWN','reason':row['reason']+' '+finding.reason})
    if row['context_exception'] and status==AuditStatus.FAIL:
        return finding.model_copy(update={'status':AuditStatus.NEEDS_REVIEW,
            'reason':'Observed CIS deviation; legitimate purpose or approved exception cannot be decided locally. '+row['reason']+' '+finding.reason})
    return finding
