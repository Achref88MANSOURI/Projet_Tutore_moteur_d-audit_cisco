"""Execution policy overlay; the historical CIS catalogue is not rewritten."""
import json
from pathlib import Path

POLICY_PATH = Path(__file__).with_name('configuration_only_scope.json')


def policy():
    return json.loads(POLICY_PATH.read_text(encoding='utf-8'))


def exclusions(controls, *, enriched=False):
    indexed = {c['id']: c for c in controls}
    return [dict(control_id=item['control_id'], title=indexed[item['control_id']]['title'],
                 status=item['status'], reason=item['reason'])
            for item in policy()['excluded_controls'] if item['control_id'] in indexed
            and not (enriched and item['control_id'] in ('1.5.1', '2.1.1.1.3'))]


def automatic_controls(controls, *, enriched=False):
    excluded_ids = {c['control_id'] for c in exclusions(controls, enriched=enriched)}
    return [c for c in controls if c['id'] not in excluded_ids]
