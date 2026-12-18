"""Read-only corpus qualification; no native execution or configuration exports."""
import argparse
from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
import sys
import importlib.metadata

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE.parents[1] / 'proxy'))
from nginx_proxy import normalize
from nginx_proxy.audit import audit_normalized
from nginx_proxy.models import ProxyContractV1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage', required=True, choices=['baseline', '4A', '4B', '4C'])
    args = parser.parse_args()
    corpus = BASE / 'corpus/validation-810'
    rows = []
    unknowns = Counter()
    totals = Counter()
    control_totals = {status: Counter() for status in ('status', 'static_status')}
    for entry in csv.DictReader((corpus / 'manifest.csv').open(encoding='utf-8')):
        data = (corpus / 'configs' / entry['file']).read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        # Git may check out LF fixtures as CRLF on Windows; never rewrite inputs.
        canonical_digest = hashlib.sha256(data.replace(b'\r\n', b'\n')).hexdigest()
        if entry['sha256'] not in {digest, canonical_digest}:
            raise ValueError('Corpus digest mismatch: ' + entry['file'])
        row = dict(file=entry['file'], family=entry['family'], sha256=digest,
                   manifest_sha256=entry['sha256'], newline_only_difference=digest != entry['sha256'])
        try:
            contract = normalize({'/etc/nginx/nginx.conf': data.decode('utf-8')},
                                 '/etc/nginx/nginx.conf', backend='ttp',
                                 target_version='1.28.0', completeness='complete')
            ProxyContractV1.model_validate_json(contract.model_dump_json())
            reference = normalize({'/etc/nginx/nginx.conf': data.decode('utf-8')},
                                  '/etc/nginx/nginx.conf', backend='python-reference',
                                  target_version='1.28.0', completeness='complete')
            a, b = contract.model_dump(), reference.model_dump()
            a.pop('backend'); b.pop('backend')
            row.update(status='OK_WITH_LIMITATIONS' if contract.unknown or contract.diagnostics else 'OK',
                       facts=len(contract.facts), unknown=len(contract.unknown),
                       diagnostics=len(contract.diagnostics), parity=str(a == b))
            unknowns.update({x.name for x in contract.unknown})
            report = audit_normalized(contract)
            row.update(report['summary'])
            totals.update({k: v for k, v in report['summary'].items() if k != 'total'})
            for control in report['controls']:
                for key in control_totals:
                    control_totals[key][control['id'] + ':' + control[key]] += 1
        except Exception as exc:
            # Only exception class and authored ConfigError messages, never raw values.
            row.update(status='ERROR', error_type=type(exc).__name__)
            if type(exc).__name__ == 'ConfigError':
                row['error'] = str(exc)
            row['cause_type'] = type(exc.__cause__).__name__ if exc.__cause__ else ''
        rows.append(row)
    out = BASE / 'docs/phase4'
    out.mkdir(exist_ok=True)
    fields = list(dict.fromkeys(k for row in rows for k in row))
    with (out / f'{args.stage}_RESULTS.csv').open('w', encoding='utf-8', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader(); writer.writerows(rows)
    summary = dict(files=len(rows), stage=args.stage,
                   environment={'python':sys.version.split()[0], **{name:importlib.metadata.version(name) for name in ('ttp','pydantic','pytest')}},
                   contract_validated=sum('facts' in r for r in rows),
                   audit_produced=sum('total' in r for r in rows),
                   status_counts=dict(Counter(r['status'] for r in rows)),
                   parity_counts=dict(Counter(r.get('parity', 'NOT_RUN') for r in rows)),
                   unknown_directives_by_file_count=dict(unknowns), audit_verdict_totals=dict(totals),
                   control_verdict_totals={key:dict(value) for key,value in control_totals.items()},
                   native_validation='NOT_RUN', semantic_oracle='separate unit tests; parity is not semantic proof')
    (out / f'{args.stage}_SUMMARY.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
