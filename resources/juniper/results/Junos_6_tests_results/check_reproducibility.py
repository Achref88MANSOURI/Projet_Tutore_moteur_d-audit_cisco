"""Repeat the dedicated corpus campaign, comparing only deterministic CSV output."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

OUT = Path(__file__).resolve().parent
names = ['parsing_comparison.csv', 'normalization_comparison.csv', 'audit_comparison.csv']
before = {name: hashlib.sha256((OUT / name).read_bytes()).hexdigest() for name in names}
subprocess.run([sys.executable, str(OUT / 'validation_runner.py'), '--run'], check=True)
after = {name: hashlib.sha256((OUT / name).read_bytes()).hexdigest() for name in names}
assert before == after, 'Comparison data changed across runs; inspect before adjudication'
(OUT / 'determinism_check.json').write_text(json.dumps({
    'identical_comparison_csvs_across_two_runs': True, 'sha256': after,
    'excluded_from_byte_comparison': ['timings', 'public operation UUIDs'],
    'source_file_note': 'Public API uses input; direct stages use the basename. This declared label difference does not change data.'},
    indent=2) + '\n', encoding='utf-8')
print('Three comparison CSVs are byte-identical across consecutive runs')
