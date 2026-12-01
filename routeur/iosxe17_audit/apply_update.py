"""Guarded overlay installer for the inspected repository revision.

Dry-run by default. Never overwrites untracked or locally changed source files.
No commit, push, network, dependency installation, or fixture replacement.
"""
from pathlib import Path
import argparse, hashlib, subprocess, sys

BASE = '4bea9a1cbfc81a84a4dbe40bfafd3e8567645de1'
ROOT = Path(__file__).resolve().parent
BENCHMARK = 'CIS_IOS_XE_17_V2_2_2'
LEGACY = 'CIS_IOS15_V4_1_1'
BLOBS = {
 'audit/models.py':'50d3a576c6a69277ea063d8f7f34423312eff3f4',
 'audit/cis.py':'94542d8e752c5f529cf9cae8f8b972f22c72e053',
 'cis_operation.py':'8efd34eb325862e5e828878c14b6427eb94dd8da',
 'cli.py':'752d908f905d070dbb82283f0ba2e526bdd870ad',
 'normalizer/common/coverage.py':'ae45cd1d4941419bda693c06b9561749c1646b44',
}

COVERAGE = '''        if engine.os_family == 'iosxe':
            # Coverage only: do not decode CLI or create normalized facts here.
            # Qualify both HTTP flags separately; an ignored rewrite cannot
            # be masked by a previously observed value.
            if words[:3] == ['ip','http','server']:
                families.append('xe17_http_server')
            elif words[:3] == ['ip','http','secure-server']:
                families.append('xe17_http_secure_server')
            elif words[:1] == ['version'] and node.parent is None:
                families.append('xe17_version')
            elif words[:1] == ['hostname'] and node.parent is None:
                families.append('xe17_hostname')
            elif words[:1] == ['interface'] and node.parent is None:
                families.append('xe17_interface_inventory')
            elif words[:1] == ['banner'] and header[:3] == ['parameter-map','type','webauth']:
                families.append('xe17_webauth')
            elif action and (words[:1] == ['archive'] or words[:2] == ['log','config'] and header[:1] == ['archive']):
                families.append('xe17_archive_logging')
            families=list(dict.fromkeys(families))
'''
COVERAGE_QUALIFICATION = '''        if engine.os_family == 'iosxe' and any(f.startswith('xe17_') for f in families):
            known = bool(known and (engine.is_complete(line) or line in engine.completed_history))
            expected = {'xe17_version': {'services_version'}, 'xe17_hostname': {'services_hostname'},
                        'xe17_http_server': {'services_http_on','services_http_off'},
                        'xe17_http_secure_server': {'services_https_on','services_https_off'}}
            for f in families:
                if known and f in expected:
                    known = node.parent is None and record['rule'] in expected[f]
                if known and f == 'xe17_interface_inventory':
                    known = node.parent is None and (record['rule']=='if_header' or record['rule'].startswith('lifecycle_'))
'''

PATCHES = {
 'audit/models.py': [
  ("scope_id: Literal['CIS_IOS15_V4_1_1_RUNNING_CONFIG', 'CIS_IOS15_V4_1_1_ENRICHED']", "scope_id: Literal['CIS_IOS15_V4_1_1_RUNNING_CONFIG', 'CIS_IOS15_V4_1_1_ENRICHED', 'CIS_IOS_XE_17_V2_2_2_RUNNING_CONFIG']")],
 'audit/cis.py': [
  ("    _tty_detail_requests=None,\n) -> AuditReport:", f"    _tty_detail_requests=None,\n    benchmark='{LEGACY}',\n) -> AuditReport:"),
  ("    if input_completeness not in ('complete', 'partial', 'unknown'):", f'''    # Explicit benchmark dispatch; legacy default remains unchanged.
    if benchmark == '{BENCHMARK}':
        if _operational_transaction is not None:
            raise ValueError('XE17 enriched assessment is not yet qualified')
        from .cis_xe17 import audit_cis_xe17_normalized
        return audit_cis_xe17_normalized(normalized_document, profile_level=profile_level,
            include_lower=include_lower, evidence=evidence, evidence_operation_id=evidence_operation_id,
            input_completeness=input_completeness, platform_family=platform_family)
    if benchmark != '{LEGACY}':
        raise ValueError('Unsupported CIS benchmark')
    if input_completeness not in ('complete', 'partial', 'unknown'):''')],
 'cis_operation.py': [
  ('def analyze_transaction(result, facts, *, os_family, input_completeness, supplement):',f"def analyze_transaction(result, facts, *, os_family, input_completeness, supplement, benchmark='{LEGACY}', profile_level=2, include_lower=True):"),
  ('    report = audit_cis_normalized(\n        result.normalized, profile_level=CUMULATIVE_PROFILE_LEVEL,\n        include_lower=CUMULATIVE_INCLUDE_LOWER,',f'''    if benchmark == '{BENCHMARK}' and supplement.audit_mode != 'configuration_only':
        raise ValueError('XE17 enriched assessment is not yet qualified')
    report = audit_cis_normalized(
        result.normalized, profile_level=profile_level if benchmark == '{BENCHMARK}' else CUMULATIVE_PROFILE_LEVEL,
        include_lower=include_lower if benchmark == '{BENCHMARK}' else CUMULATIVE_INCLUDE_LOWER,'''),
  ('_operational_transaction=transaction, _tty_detail_requests=detail_requests)', '_operational_transaction=transaction, _tty_detail_requests=detail_requests, benchmark=benchmark)'),
  ("input_completeness='unknown', audit_mode='configuration_only', show_outputs=(), security_context=None):",f"input_completeness='unknown', audit_mode='configuration_only', show_outputs=(), security_context=None, benchmark='{LEGACY}'):"),
  ('    from cli import normalize_with_provenance',f'''    if benchmark not in ('{LEGACY}', '{BENCHMARK}'):
        raise ValueError('Unsupported CIS benchmark')
    if benchmark == '{BENCHMARK}' and (os_family != 'iosxe' or audit_mode != 'configuration_only' or show_outputs or security_context is not None):
        raise ValueError('XE17 currently supports IOS XE configuration-only assessment without supplementary inputs')
    from cli import normalize_with_provenance'''),
  ('result, facts, os_family=os_family, input_completeness=input_completeness, supplement=supplement)', 'result, facts, os_family=os_family, input_completeness=input_completeness, supplement=supplement,\n                benchmark=benchmark, profile_level=profile_level, include_lower=include_lower)')],
 'cli.py': [
  ("def analyze_with_evidence(text, *, os_family='ios', official=True, profile_level=2, include_lower=True):",f"def analyze_with_evidence(text, *, os_family='ios', official=True, profile_level=2, include_lower=True, benchmark='{LEGACY}'):"),
  ('                   profile_level=profile_level, include_lower=include_lower)', '                   profile_level=profile_level, include_lower=include_lower, benchmark=benchmark)')],
 'normalizer/common/coverage.py': [
  ('        if not families:continue\n', COVERAGE+'        if not families:continue\n'),
  ("        if families[0] == 'logging_enabled' and words[1] == 'enable':", COVERAGE_QUALIFICATION+"        if families[0] == 'logging_enabled' and words[1] == 'enable':")],
}


def git(repo,*args):
    p=subprocess.run(['git','-C',str(repo),*args],capture_output=True,text=True,check=True)
    return p.stdout.strip()


def build(repo):
    repo=repo.resolve()
    if Path(git(repo,'rev-parse','--show-toplevel')).resolve()!=repo:
        raise ValueError('Use the repository root')
    changes={}
    for rel,expected in BLOBS.items():
        target=repo/rel
        if target.is_symlink() or not target.is_file(): raise ValueError(f'Missing or unsafe path: {rel}')
        if git(repo,'rev-parse',f'HEAD:{rel}')!=expected or git(repo,'status','--porcelain','--',rel):
            raise ValueError(f'Source has diverged or contains local edits: {rel}; reconcile manually against {BASE}')
        old=target.read_bytes(); text=old.decode('utf-8').replace('\r\n','\n')
        clean=text.encode('utf-8')
        blob=hashlib.sha1(f'blob {len(clean)}\0'.encode('ascii')+clean).hexdigest()
        if blob!=expected:raise ValueError(f'Working tree content differs from inspected blob: {rel}')
        for before,after in PATCHES[rel]:
            if text.count(before)!=1:raise ValueError(f'Expected exactly one patch anchor: {rel}')
            text=text.replace(before,after,1)
        if b'\r\n' in old: text=text.replace('\n','\r\n')
        changes[target]=text.encode('utf-8')
    for source in sorted((ROOT/'overlay').rglob('*')):
        if not source.is_file() or '__pycache__' in source.parts or source.suffix=='.pyc':continue
        rel=source.relative_to(ROOT/'overlay'); target=repo/rel
        if target.exists() or target.is_symlink():raise ValueError(f'Refusing to replace existing overlay target: {rel}')
        if any(p.is_symlink() for p in target.parents if p!=repo and repo in p.parents):raise ValueError(f'Unsafe overlay parent: {rel}')
        changes[target]=source.read_bytes()
    for path,data in changes.items():
        if path.suffix=='.py':compile(data,str(path),'exec')
    return changes


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo',type=Path,default=Path.cwd());parser.add_argument('--apply',action='store_true')
    args=parser.parse_args(); repo=args.repo.resolve()
    try:
        changes=build(repo)
    except (ValueError,OSError,subprocess.CalledProcessError,SyntaxError) as e:
        print(f'Preflight refused: {e}',file=sys.stderr);return 2
    print(f'Validated {len(changes)} planned source files:')
    for p in changes:print(' ',p.relative_to(repo))
    if not args.apply:
        print('Dry run only; repository untouched.');return 0
    backups={p:p.read_bytes() if p.exists() else None for p in changes}
    written=[]
    try:
        for p,data in changes.items():
            p.parent.mkdir(parents=True,exist_ok=True);written.append(p);p.write_bytes(data)
        result=subprocess.run([sys.executable,'-m','pytest','-q','--tb=short','tests/test_cis_xe17_audit.py','tests/test_iosxe17_normalization.py','tests/test_ios_evidence.py::test_contract_schema_matches_public_file'],cwd=repo)
        if result.returncode:raise RuntimeError('Targeted integration tests did not pass')
    except (Exception,KeyboardInterrupt) as e:
        for p in reversed(written):
            if backups[p] is None:p.unlink(missing_ok=True)
            else:p.write_bytes(backups[p])
        print(f'Integration aborted; source files restored: {type(e).__name__}',file=sys.stderr);return 1
    print('Targeted tests passed. Review git diff and perform independent non-regression before commit.');return 0

if __name__=='__main__':raise SystemExit(main())
