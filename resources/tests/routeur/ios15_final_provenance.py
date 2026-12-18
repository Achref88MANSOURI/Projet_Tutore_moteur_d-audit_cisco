"""Compare test evidence without granting historical checkout identity to a candidate."""
from hashlib import sha256
from pathlib import Path
import json
import subprocess


def read(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def compare(reference, candidate, corpus, expected_manifest):
    def snapshot(directory):
        state = read(directory / 'manifests/start-sha256.json')
        results = read(directory / 'test_results/pro/summary.json')
        return dict(head=state['head'], changes=state['status'], sources=state['hashes'],
                    historical_commit=results['repo_after']['reference'],
                    historical_accepted=results['accepted_reference'],
                    runtime_unchanged=results['runtime_unchanged'], functional=results['functional_passed'])
    left, right = map(snapshot, (reference, candidate))
    files = {Path(k).as_posix():v for k,v in expected_manifest.items() if Path(k).parts[0] == 'inputs'}
    actual = {'inputs/' + f.parent.parent.name[:5] + '_' + f.parent.name + '/' + f.name: digest(f)
              for f in corpus.glob('*/*/*') if f.is_file()}
    for f in corpus.glob('*/*/show/*'):
        if f.is_file():
            actual['inputs/' + f.parents[2].name[:5] + '_' + f.parents[1].name + '/show/' + f.name] = digest(f)
    corpus_ok = bool(files and files == actual)
    source_ok = bool(right['sources']) and all(digest(Path(k)) == v for k,v in right['sources'].items())
    git_ok = right['head'] == subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()
    return dict(reference=left,candidate=right,corpus_verified=corpus_ok,source_verified=source_ok,
                candidate_checkout_verified=git_ok,
                integrity=corpus_ok and source_ok and git_ok and left['runtime_unchanged'] and right['runtime_unchanged'],
                functional=bool(left['functional'] and right['functional']),
                changes=sorted(k for k in left['sources'].keys() | right['sources'].keys()
                               if left['sources'].get(k) != right['sources'].get(k)))
