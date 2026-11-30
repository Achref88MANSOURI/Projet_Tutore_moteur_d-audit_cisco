"""Explicit benchmark selection for local raw-configuration assessment.

No device access, no supplementary SHOW and no serialization of private facts.
"""
import argparse
import json
from pathlib import Path
from cis_operation import analyze
from audit.catalog.xe17_loader import BENCHMARK_ID, LEGACY_ID, BenchmarkMismatch


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--benchmark', choices=(BENCHMARK_ID, LEGACY_ID), required=True)
    parser.add_argument('--os-family', choices=('ios', 'iosxe'), required=True)
    parser.add_argument('--input-completeness', choices=('complete', 'partial', 'unknown'), default='unknown')
    parser.add_argument('--profile-level', choices=(1, 2), type=int, default=2)
    parser.add_argument('--only-level', action='store_true')
    args = parser.parse_args(argv)
    if args.benchmark == LEGACY_ID and (args.profile_level != 2 or args.only_level):
        parser.error('IOS 15 uses the cumulative Level 1 + Level 2 profile')
    source, output = args.input.resolve(), args.output.resolve()
    if output.exists() or output == source or output in source.parents:
        parser.error('Output must be a new directory separate from input')
    try:
        result = analyze(source.read_text(encoding='utf-8-sig'), os_family=args.os_family,
                         input_completeness=args.input_completeness, profile_level=args.profile_level,
                         include_lower=not args.only_level, benchmark=args.benchmark)
        outputs = {
            'normalized.json': result.normalized,
            'report.json': result.audit.model_dump(mode='json'),
            'provenance.json': result.provenance,
        }
        encoded = {name: json.dumps(value, ensure_ascii=False, indent=2) + '\n' for name, value in outputs.items()}
        output.mkdir(parents=True, exist_ok=False)
        for name, value in encoded.items():
            (output / name).write_text(value, encoding='utf-8')
    except BenchmarkMismatch as exc:
        parser.error(str(exc))
    except Exception:
        print('Analysis or export failed. No raw exception or configuration is displayed.')
        return 2
    print(json.dumps(result.audit.counts, sort_keys=True))
    print(output)
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
