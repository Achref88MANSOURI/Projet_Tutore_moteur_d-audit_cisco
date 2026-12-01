"""Fingerprint the local XE analysis implementation without publishing its contents."""
from functools import lru_cache
from hashlib import sha256
from importlib.metadata import version
from pathlib import Path
import sys


@lru_cache(maxsize=1)
def xe17_analysis_revision():
    root = Path(__file__).resolve().parents[1]
    projects = ('audit', 'normalizer', 'parser', 'schemas', 'show_parsers', 'templates')
    files = {p for name in projects for p in (root / name).rglob('*')
             if p.is_file() and not p.is_symlink() and p.suffix in ('.py', '.json', '.ttp')}
    files.update(root / name for name in ('cli.py', 'cis_operation.py', 'xe17_local_operation.py',
                                          'web_analysis.py', 'web_analysis_limits.py', 'requirements.lock'))
    digest = sha256(b'xe17-analysis-v1\0')
    # Canonical newlines keep the digest independent of checkout conventions.
    for path in sorted(files, key=lambda p: p.relative_to(root).as_posix()):
        digest.update(path.relative_to(root).as_posix().encode('utf-8') + b'\0')
        digest.update(sha256(path.read_bytes().replace(b'\r\n', b'\n')).digest())
    digest.update(f'{sys.implementation.name}:{sys.version.split()[0]}'.encode('ascii'))
    for package in ('pydantic', 'pydantic-core', 'ttp', 'ttp-templates', 'cryptography'):
        digest.update(f'\0{package}:{version(package)}'.encode('ascii'))
    return 'sha256:' + digest.hexdigest()
