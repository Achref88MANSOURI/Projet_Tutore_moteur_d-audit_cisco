#!/usr/bin/env python3
"""Batch-run the repository's Huawei production audit CLI (stdlib only)."""
import argparse
import csv
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED

V2 = 'huawei-netengine-v2.0'
FILES = ('normalized.json', 'audit.json', 'report.html', 'report.json')

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[2])
    p.add_argument('--input', type=Path, default=Path('resources/huawei/corpora/test-huwei'))
    p.add_argument('--output', type=Path, default=Path('resources/private/runs/huawei_batch_results'))
    p.add_argument('--python', type=Path, default=Path(sys.executable))
    p.add_argument('--benchmark', choices=('huawei-netengine-v1.0', 'huawei-netengine-v1.1', V2))
    p.add_argument('--policy', type=Path, help='Optional approved profile for historical V1.0')
    p.add_argument('--timeout', type=int, default=300, help='Seconds per configuration')
    a = p.parse_args()
    benchmark = a.benchmark or ('huawei-netengine-v1.0' if a.policy else V2)
    verdicts = ('PASS', 'FAIL', 'NOT_APPLICABLE', 'UNKNOWN' if benchmark == V2 else 'NOT_VERIFIABLE')
    if a.policy and benchmark != 'huawei-netengine-v1.0':
        p.error('--policy applies only to historical V1.0')
    root = a.root.resolve()
    def resolve(path):
        return (root / path).resolve()
    inp, out, exe = map(resolve, (a.input, a.output, a.python))
    cli = root / 'routeur' / 'audit_cli.py'
    policy = resolve(a.policy) if a.policy else None
    if benchmark == V2:
        profile = json.loads((root/'routeur/huawei/data/audit_v2'/'CONTROL_CATALOG.json').read_text(encoding='utf8'))
        expected_ids = {control['id'] for control in profile['controls']}
    if not cli.is_file() or not exe.is_file() or not inp.is_dir():
        p.error('Missing audit_cli.py, Python executable or input directory. Check --root.')
    if a.timeout <= 0: p.error('--timeout must be positive')
    if out == inp or inp in out.parents or out in inp.parents:
        p.error('Output and corpus must be separate directories')
    if policy and not policy.is_file():
        p.error('Policy file not found')
    sources = sorted(x for x in inp.rglob('*.cfg') if x.is_file())
    if not sources: p.error('No .cfg files found inside input directory')
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ')
    run = out / ('Huawei_Batch_' + stamp)
    run.mkdir()
    try:
        revision = subprocess.run(['git','rev-parse','HEAD'], cwd=root, capture_output=True, text=True, timeout=10, check=True).stdout.strip()
        dirty = bool(subprocess.run(['git','status','--porcelain'],cwd=root,capture_output=True,text=True,timeout=10,check=True).stdout.strip())
    except (OSError, subprocess.SubprocessError):
        revision, dirty = None, None
    rows = []
    for i, source in enumerate(sources, 1):
        rel = source.relative_to(inp)
        dest = run / 'results' / rel.parent / source.stem
        dest.mkdir(parents=True)
        row = dict(source=rel.as_posix(), sha256=None, status='ERROR', return_code=None, error='', findings=None,
                   controls_examined=None, controls_with_comparison=None, comparisons_executed=None,
                   declared_facts=None, unresolved_references=None, technical_errors=0, **{v:None for v in verdicts})
        start = time.monotonic()
        print(f'[{i}/{len(sources)}] {rel}', flush=True)
        try:
            row['sha256'] = sha(source)
            with tempfile.TemporaryDirectory(prefix='huawei-cli-', dir=dest) as tmp:
                target = Path(tmp) / 'new_output'
                cmd = [str(exe), str(cli), str(source), '--output', str(target), '--os-family','huawei_vrp8','--benchmark',benchmark]
                if policy: cmd += ['--huawei-policy', str(policy)]
                proc = subprocess.run(cmd, cwd=root, capture_output=True, timeout=a.timeout)
                row['return_code'] = proc.returncode
                if proc.returncode: raise ValueError('CLI returned nonzero; run individually to diagnose')
                archives = list(target.glob('Audit_*.zip'))
                if len(archives) != 1: raise ValueError('Expected exactly one production ZIP')
                with ZipFile(archives[0]) as z:
                    if z.testzip() is not None: raise ValueError('Corrupt production ZIP')
                    if any(z.namelist().count(n) != 1 for n in FILES): raise ValueError('Missing or duplicate export member')
                    data = {n:z.read(n) for n in FILES}
                normalized = json.loads(data['normalized.json'])
                audit = json.loads(data['audit.json'])
                if not isinstance(normalized, dict) or not normalized: raise ValueError('Invalid normalized document')
                findings = audit['findings']; counts = audit['counts']
                ids = [f['check_id'] for f in findings]
                observed = Counter(f['status'] for f in findings)
                if audit['profile']['benchmark'] != benchmark: raise ValueError('Wrong benchmark')
                errors = audit.get('technical_errors', [])
                row['technical_errors'] = len(errors)
                inventory = set(ids) | {e['check_id'] for e in errors}
                invalid_inventory = inventory != expected_ids if benchmark == V2 else len(inventory)!=69
                if invalid_inventory or len(ids)!=len(set(ids)) or set(counts)!=set(verdicts) or any(type(counts[v]) is not int or counts[v]!=observed[v] for v in verdicts) or set(observed)-set(verdicts):
                    raise ValueError('Unexpected control inventory or inconsistent counts')
                html = data['report.html'].decode('utf-8')
                if any(f'data-check-id="{f["check_id"]}" data-status="{f["status"]}"' not in html
                       for f in findings):
                    raise ValueError('HTML verdicts differ from JSON')
                for name, value in data.items(): (dest/name).write_bytes(value)
                shutil.copyfile(archives[0], dest/'production_audit.zip')
                row.update(status='OK', findings=len(ids), **counts, **audit['execution'],
                           declared_facts=normalized['coverage']['declared_facts'],
                           unresolved_references=normalized['coverage']['unresolved_references'])
        except subprocess.TimeoutExpired:
            row['error'] = 'CLI timeout'
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError) as e:
            # Avoid persisting raw exception messages or CLI stdout/stderr, which may contain input data.
            row['error'] = str(e) if type(e) is ValueError and str(e) in {
                'CLI returned nonzero; run individually to diagnose','Expected exactly one production ZIP','Corrupt production ZIP','Missing or duplicate export member','Invalid normalized document','Wrong benchmark','Unexpected control inventory or inconsistent counts','HTML verdicts differ from JSON'} else type(e).__name__
        except Exception as e:
            row['error'] = type(e).__name__
        row['seconds'] = round(time.monotonic()-start,3)
        (dest/'execution.json').write_text(json.dumps(row,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
        rows.append(row)
        print('  '+row['status']+' '+(str({v:row[v] for v in verdicts}) if row['status']=='OK' else row['error']),flush=True)
    ok = [r for r in rows if r['status']=='OK']
    summary = dict(run_id=run.name, benchmark=benchmark, git_commit=revision, git_worktree_dirty=dirty, source_completeness=None, model=None, release=None, policy_sha256=sha(policy) if policy else None, configurations=len(rows), succeeded=len(ok), failed=len(rows)-len(ok), total_findings=sum(r['findings'] for r in ok), verdicts={v:sum(r[v] for r in ok) for v in verdicts},
                   execution={key:sum(r[key] for r in ok) for key in ('controls_examined','controls_with_comparison','comparisons_executed','declared_facts','unresolved_references')},
                   technical_errors=sum(r['technical_errors'] for r in ok),
                   results=rows, limitation='Execution/export checks only; not a validation of compliance accuracy.')
    (run/'summary.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    with (run/'summary.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
    archive = run.with_suffix('.zip')
    with ZipFile(archive,'x',ZIP_DEFLATED) as z:
        for path in sorted(run.rglob('*')):
            if path.is_file(): z.write(path,path.relative_to(run).as_posix())
    with ZipFile(archive) as z:
        if z.testzip() is not None: raise RuntimeError('Final ZIP integrity failure')
    print(f'\nSucceeded: {len(ok)}/{len(rows)}\nZIP: {archive}')
    return 0 if len(ok)==len(rows) else 1

if __name__ == '__main__':
    raise SystemExit(main())
