"""Compare local LAB captures with the validated dashboard exports, without printing CLI."""
import argparse
from collections import Counter
import csv
import hashlib
from html import unescape
import json
from pathlib import Path
import re

from web_analysis import analyze_request

TOTALS = [(71, 0, 8, 9), (2, 64, 10, 12), (54, 23, 8, 3),
          (61, 3, 7, 17), (70, 10, 7, 1), (44, 18, 8, 18)]
STATUSES = ('PASS', 'FAIL', 'NEEDS_REVIEW', 'NOT_APPLICABLE')
CARD = re.compile(r'<span class="control-id">([\d.]+)</span>.*?<span class="status status-[A-Z_]+">([A-Z_]+)</span></div><p class="meta">[^<]*?([A-Z_]+)</p>', re.S)

def compare(directory, detail=None):
    failed = False
    writer = csv.writer(detail) if detail else None
    if writer:
        writer.writerow(('LAB', 'control_id', 'reference_status', 'reference_applicability',
                         'observed_status', 'observed_applicability'))
    for letter, totals in zip('ABCDEF', TOTALS):
        prefix = f'LAB-{letter}-'
        reports = sorted(directory.glob(prefix + '*.html'), key=lambda p: p.stat().st_mtime, reverse=True)
        for report in reports:
            html = report.read_text(encoding='utf-8-sig')
            rows = CARD.findall(html)
            counts = Counter(row[1] for row in rows)
            if len(rows) == len({row[0] for row in rows}) == 88 and tuple(counts[s] for s in STATUSES) == totals:
                break
        else:
            raise ValueError(f'Missing validated reference for {letter}')
        configs = list(directory.glob(prefix + '*.cfg')) or list((directory / 'IOS15_validation_avancee').glob(prefix + '*.cfg'))
        if len(configs) != 1:
            raise ValueError(f'Missing or ambiguous configuration for {letter}')
        cfg = configs[0]
        result = analyze_request(dict(configuration=cfg.read_text(encoding='utf-8-sig'), input_completeness='complete'))
        actual = {f.check_id.removeprefix('CIS-'): (f.status.value, f.applicability) for f in result.audit.findings}
        expected = {cid: (status, app) for cid, status, app in rows}
        changed = [cid for cid in sorted(actual.keys() | expected.keys()) if actual.get(cid) != expected.get(cid)]
        if writer:
            for cid in dict.fromkeys((*expected, *actual)):
                writer.writerow((letter, cid, *expected.get(cid, ('', '')), *actual.get(cid, ('', ''))))
        diagnostic = re.findall(r'<article class="diagnostic"><strong>([^<]+)</strong><span>([A-Z_]+)</span><p>([^<]*)</p>', html)
        diag_equal = [tuple(map(unescape, row)) for row in diagnostic] == [
            (item.title, item.status, item.summary) for item in result.diagnostics]
        norm = max(directory.glob(prefix + '*-norm*.json'), key=lambda p:p.stat().st_mtime)
        norm_equal = fingerprint(result.normalized) == fingerprint(json.loads(norm.read_text(encoding='utf-8-sig')))
        digest = hashlib.sha256(report.read_bytes()).hexdigest()
        print(letter, cfg.name, report.name, digest, norm.name, 'differences', changed, 'NTP', diag_equal, 'normalized', norm_equal, flush=True)
        print('audit_sha256', fingerprint(result.audit.model_dump(mode='json')),
              'diagnostics_sha256', fingerprint([item.model_dump(mode='json') for item in result.diagnostics]), flush=True)
        failed |= bool(changed or not diag_equal or not norm_equal)
    return int(failed)


def fingerprint(value):
    data = json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
    return hashlib.sha256(data.encode()).hexdigest()

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path, nargs='?', default=Path.home() / 'Downloads')
    parser.add_argument('--csv', type=Path, help='Write the compared status and applicability for each control')
    args = parser.parse_args()
    if args.csv:
        with args.csv.open('x', newline='', encoding='utf-8') as output:
            raise SystemExit(compare(args.directory, output))
    raise SystemExit(compare(args.directory))
