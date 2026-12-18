"""Isolate historical pilots that derive input AND output paths from __file__."""
from pathlib import Path
import argparse
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
RES = ROOT / 'resources'
CONFIG = {
    'juniper-j131': (
        {'Junos_6_tests': 'juniper/corpora/Junos_6_tests',
         'Junos_6_tests_results': 'juniper/results/Junos_6_tests_results'},
        [('Junos_6_tests_results/corpus_preflight.py',),
         ('Junos_6_tests_results/validation_runner.py', '--run')]),
    'juniper': (
        {'Junos_6_tests': 'juniper/corpora/Junos_6_tests',
         'Junos_6_tests_results': 'juniper/results/Junos_6_tests_results',
         'Junos_6_tests_results_J13_2': 'juniper/results/Junos_6_tests_results_J13_2'},
        [('Junos_6_tests_results_J13_2/run_validation.py',)]),
    'huawei': (
        {'FINAL_VALIDATION': 'huawei/validation/FINAL_VALIDATION',
         'Huawei_Audit_Control_Catalog_V2': '../routeur/huawei/data/audit_v2',
         'huawei_batch_results': 'huawei/results/huawei_batch_results',
         'tmp/201oldafter': 'private/tmp/201oldafter',
         'tmp/v2_pre.xml': 'private/tmp/v2_pre.xml',
         'tmp/v201_reception.xml': 'private/tmp/v201_reception.xml'},
        [('FINAL_VALIDATION/V2_0_1/counterexamples.py', 'after'),
         ('FINAL_VALIDATION/V2_0_1/reception.py',)]),
    'cisco': (
        {'Cisco_Contextual_Audit_results': 'cisco/ios15/results/Cisco_Contextual_Audit_results'},
        [('Cisco_Contextual_Audit_results/build_control_matrix.py',)]),
    'huawei-v2': (
        {'FINAL_VALIDATION': 'huawei/validation/FINAL_VALIDATION',
         'test-huwei': 'huawei/corpora/test-huwei',
         'huawei_batch_results': 'huawei/results/huawei_batch_results',
         'routeur/tests/huawei_fixtures/v2': 'tests/routeur/huawei_fixtures/v2',
         **{'tmp/' + name: 'private/tmp/' + name
            for name in ['v2_old', 'v2_pre0', 'v2_pre1', 'v2_legacy_final']}},
        [('FINAL_VALIDATION/validate.py',)]),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('campaign', choices=CONFIG)
    args = parser.parse_args()
    inputs, jobs = CONFIG[args.campaign]
    base = RES / 'private/runs'
    base.mkdir(exist_ok=True, parents=True)
    work = Path(tempfile.mkdtemp(prefix=args.campaign + '-', dir=base))
    print(work, flush=True)
    ignore = shutil.ignore_patterns('.venv', '.codex', '.pytest_cache', '__pycache__', 'wheelhouse')
    shutil.copytree(ROOT / 'routeur', work / 'routeur', ignore=ignore)
    for legacy, current in inputs.items():
        if (RES / current).is_file():
            (work / legacy).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(RES / current, work / legacy)
        else:
            shutil.copytree(RES / current, work / legacy, ignore=ignore)
    env = dict(os.environ, PYTHONPATH=str(work / 'routeur'), PYTHONDONTWRITEBYTECODE='1',
               PYTHONUTF8='1')
    # The historical J13.2 script runs Git relative to its workspace.
    # Keep Git anchored to the actual checkout, not the disposable copy.
    if args.campaign == 'juniper':
        env['GIT_DIR'] = subprocess.check_output(
            ['git', 'rev-parse', '--absolute-git-dir'], cwd=ROOT, text=True, encoding='utf8').strip()
        env['GIT_WORK_TREE'] = str(work)
    for job in jobs:
        subprocess.run([sys.executable, *job], cwd=work, env=env, check=True)


if __name__ == '__main__':
    main()
