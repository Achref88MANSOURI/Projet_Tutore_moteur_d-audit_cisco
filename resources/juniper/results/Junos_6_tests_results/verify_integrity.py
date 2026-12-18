"""Verify original files and scan newly generated reports without printing secrets."""
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
OUT = Path(__file__).resolve().parent


def main():
    protected = json.loads((OUT / 'preflight_integrity.json').read_text(encoding='utf-8'))['protected_files']
    changed = [name for name, digest in protected.items() if not (ROOT / name).is_file()
               or hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != digest]
    now = subprocess.check_output(['git', 'ls-files', '-co', '--exclude-standard', '-z'], cwd=ROOT).decode('utf-8').split('\0')
    unexpected = [name for name in now if name and name not in protected and not name.startswith('Junos_6_tests_results/')]
    secrets = set()
    for path in (ROOT / 'Junos_6_tests').rglob('configuration.*'):
        text = path.read_text(encoding='utf-8')
        for match in re.finditer(r'(?:encrypted-password|authentication-key)\s+(?:"([^"]+)"|([^\s;]+))', text):
            secrets.add(match[1] or match[2])
        secrets.update(re.findall(r'<encrypted-password>([^<]+)</encrypted-password>', text))
        secrets.update(re.findall(r'\bcommunity\s+([^\s;{]+)', text))
        secrets.update(re.findall(r'<community>\s*<name>([^<]+)</name>', text))
    # Fixed public/private/etc strings are normative words as well as prohibited
    # names. Scan nontrivial synthetic credential literals, never print them.
    secrets = {value for value in secrets if len(value) >= 8}
    leaks = []
    for path in OUT.rglob('*'):
        if path.is_file() and path.suffix.lower() in {'.json', '.csv', '.md'}:
            text = path.read_text(encoding='utf-8-sig')
            if any(value in text for value in secrets):
                leaks.append(str(path.relative_to(ROOT)))
    report = {'protected_original_files': len(protected),
              'protected_corpus_files': sum(name.startswith('Junos_6_tests/') for name in protected),
              'protected_routeur_files': sum(name.startswith('routeur/') for name in protected),
              'changed_or_missing_original_files': changed, 'unexpected_new_files_outside_results': unexpected,
              'artifact_files_with_unmasked_nontrivial_corpus_credentials': leaks,
              'scope': 'Byte hashes, including preexisting modified/untracked source, tests, catalogs and corpus; no git reset used.',
              'credential_scan_limitation': 'Checks the actual synthetic literals identified in this corpus; not a universal secret detector.'}
    (OUT / 'integrity_report.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    assert not changed and not unexpected and not leaks, report
    print('Original files unchanged:', len(protected), '; corpus:', report['protected_corpus_files'], '; credential scan passed')


if __name__ == '__main__':
    main()
