"""Compare completed offline batch directories by configuration and CFG ID."""
import argparse
import csv
import json
from collections import Counter
from pathlib import Path


def read_results(directory):
    summary = json.loads((directory / 'summary.json').read_text(encoding='utf-8'))
    results = {}
    for config in summary:
        if config['execution'] != 'SUCCESS':
            raise ValueError('Unsuccessful campaign input: ' + config['configuration'])
        filename = config['configuration']
        report = json.loads((directory / Path(filename).stem / 'audit.json').read_text(encoding='utf-8'))
        for row in report['results']:
            key = filename, row['id']
            if key in results:
                raise ValueError('Duplicate control identity')
            results[key] = row, report['source']['sha256']
    return results


def reasons(row):
    return list(dict.fromkeys(check.get('reason') or check.get('expected') or row['criterion']
                              for check in row['checks']))


def compare(before, after):
    if before.keys() != after.keys():
        raise ValueError('Campaign identities differ')
    for filename, rule in sorted(before):
        old, old_hash = before[filename, rule]
        new, new_hash = after[filename, rule]
        if old_hash != new_hash:
            raise ValueError('Configuration digests differ: ' + filename)
        old_status, new_status = old['status'], new['status']
        cause = 'Verdict stable'
        qualification = 'UNCHANGED'
        if old_status != new_status:
            cause = new.get('review_reason') or new['criterion']
            qualification = 'REQUIRES_REVIEW'
            if (rule, old_status, new_status) == ('CFG-830', 'FAIL', 'PASS'):
                cause = 'Effective iBGP source resolves to observed IPv6 loopback in the same routing instance'
                qualification = 'CORRECTED_FALSE_FAIL'
            elif (rule, old_status, new_status) == ('CFG-832', 'PASS', 'NEEDS_REVIEW'):
                cause = 'System IPv4 address alone cannot establish the LDP source selector'
                qualification = 'REMOVED_UNSUPPORTED_PASS'
        yield {'configuration': filename, 'control': rule, 'before': old_status, 'after': new_status,
               'before_reason': json.dumps(reasons(old), ensure_ascii=False),
               'after_reason': json.dumps(reasons(new), ensure_ascii=False),
               'cause': cause, 'qualification': qualification,
               'evidence': json.dumps(list(dict.fromkeys(path for check in new['checks']
                                                          for path in check['evidence'])), ensure_ascii=False)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('before', type=Path)
    parser.add_argument('after', type=Path)
    parser.add_argument('output', type=Path)
    options = parser.parse_args()
    rows = list(compare(read_results(options.before), read_results(options.after)))
    with options.output.open('x', newline='', encoding='utf-8') as stream:
        writer = csv.DictWriter(stream, fieldnames=rows[0])
        writer.writeheader()
        writer.writerows(rows)
    print(Counter((row['before'], row['after']) for row in rows))


if __name__ == '__main__':
    main()
