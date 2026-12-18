"""Run each product in an independent interpreter with its own working directory."""
from pathlib import Path
import argparse
import os
import subprocess
import sys
import tempfile
import shutil

ROOT = Path(__file__).resolve().parents[2]
RESOURCES = ROOT / 'resources'
VENDORS = ('cisco', 'juniper', 'huawei', 'nokia')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('suite', choices=('routeur', 'proxy', 'all', 'ios15-api',
                                    'ios15-browser', 'figures', 'interfaces', *VENDORS))
    args = p.parse_args()
    env = dict(os.environ, PYTHONUTF8='1', PYTHONDONTWRITEBYTECODE='1')
    if args.suite == 'figures':
        archive = RESOURCES / 'private/tmp/ios15-final-consolidation'
        directory = Path(tempfile.mkdtemp(prefix='replay-', dir=archive.parent))
        print(directory, flush=True)
        for script in ('fig.py', 'exports.py'):
            shutil.copyfile(archive / script, directory / script)
        shutil.copytree(archive / 'ref_ui/browser', directory / 'ref_ui/browser')
        env['PYTHONPATH'] = str(ROOT / 'routeur')
        for script, out in [('fig.py', 'figures'), ('exports.py', 'exports')]:
            subprocess.run([sys.executable, directory / script, out], check=True,
                           cwd=ROOT / 'routeur', env=env)
        return 0
    if args.suite in ('ios15-api', 'ios15-browser', 'interfaces'):
        directory = RESOURCES / 'private' / 'runs'
        directory.mkdir(parents=True, exist_ok=True)
        out = Path(tempfile.mkdtemp(dir=directory, prefix=args.suite + '-'))
        print(out, flush=True)
        if args.suite == 'interfaces':
            command = [sys.executable, Path(__file__).with_name('check_services.py'), out]
            env.pop('PYTHONPATH', None)
            return subprocess.call(command, env=env, cwd=ROOT)
        env['PYTHONPATH'] = str(ROOT / 'routeur')
        command = [sys.executable, RESOURCES / 'tests/routeur/ios15_policy_acceptance.py',
                   '--out', out / 'evidence', '--mode', args.suite.split('-')[1]]
        return subprocess.call(command, env=env, cwd=ROOT / 'routeur')
    products = ['routeur', 'proxy'] if args.suite == 'all' else [
        'routeur' if args.suite in VENDORS else args.suite]
    result = 0
    for product in products:
        tests = RESOURCES / 'tests' / product
        cases = [tests]
        if args.suite in VENDORS:
            def matches(file):
                vendor = next((v for v in VENDORS[1:] if v in file.stem), 'cisco')
                return vendor == args.suite
            cases = sorted(f for f in tests.glob('test_*.py') if matches(f))
            if not cases:
                p.error('Aucun module de test correspondant')
        env['PYTHONPATH'] = os.pathsep.join((str(ROOT / product), str(tests)))
        command = [sys.executable, '-m', 'pytest', '-q', '--tb=short', '-rs',
                   '-p', 'no:cacheprovider', *cases]
        status = subprocess.call(command, cwd=ROOT / product, env=env)
        result = result or status
    return result


if __name__ == '__main__':
    raise SystemExit(main())
