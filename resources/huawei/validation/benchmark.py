"""Time real TTP and contract validation on reproducible synthetic configurations."""
import argparse
import json
from pathlib import Path
import platform
from statistics import median
import sys
from time import perf_counter
import tracemalloc
from unittest.mock import patch


def _configuration(count):
    lines = ['sysname BENCHMARK']
    for i in range((count - 2) // 3):
        lines.extend((f'interface LoopBack{i}', f' ip address 10.{i // 256}.{i % 256}.1 32', '#'))
    lines.extend(['#'] * (count - len(lines) - 1))
    lines.append('return')
    return '\n'.join(lines)


def _sample(text, parse, normalize, ttp_module, schema, *, expected_count):
    construction = []

    def measured_ttp(*args, **kwargs):
        start = perf_counter()
        engine = constructor(*args, **kwargs)
        construction.append(perf_counter() - start)
        return engine

    constructor = ttp_module.ttp
    start = perf_counter()
    with patch.object(ttp_module, 'ttp', measured_ttp):
        parsed = parse(text, platform='NetEngine 8000 M8', release='V800R023C00SPC500',
                       export_kind='include-default')
    parsed_at = perf_counter()
    doc = normalize(parsed)
    normalized_at = perf_counter()
    if doc.common is None or len(doc.common['interfaces']) != expected_count:
        raise RuntimeError('Unexpected projected inventory')
    if sum(f.key == 'ipv4' for f in doc.facts) != expected_count:
        raise RuntimeError('Unexpected native inventory')
    payload = doc.model_dump_json()
    serialized_at = perf_counter()
    # Both versions are also checked against the same checked-in schema.
    schema.validate(json.loads(payload)['common'])
    validated_at = perf_counter()
    return {
        'parse_s': parsed_at - start,
        'ttp_construction_s': sum(construction),
        'ttp_instances': len(construction),
        'normalize_with_projection_s': normalized_at - parsed_at,
        'serialization_s': serialized_at - normalized_at,
        'independent_schema_check_s': validated_at - serialized_at,
        'total_pipeline_s': serialized_at - start,
        'output_bytes': len(payload.encode('utf-8')),
    }


def main(argv=None):
    here = Path(__file__).resolve().parents[3] / 'routeur'
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--engine', type=Path, default=here)
    parser.add_argument('--contract-root', type=Path, default=here)
    parser.add_argument('--repeats', type=int, default=3)
    parser.add_argument('--sizes', type=int, nargs='+', default=[1000, 10000, 50000])
    args = parser.parse_args(argv)
    sys.path[:0] = [str(args.engine.resolve()), str(args.contract_root.resolve())]
    from huawei import parse_huawei, normalize_huawei
    from jsonschema import Draft202012Validator
    import ttp

    schema = Draft202012Validator(json.loads(
        (args.contract_root/'schemas/router_contract_v1.schema.json').read_text(encoding='utf-8')
    ))
    cases = []
    for count in args.sizes:
        text = _configuration(count)
        expected_count = (count - 2) // 3

        def run():
            return _sample(text, parse_huawei, normalize_huawei, ttp, schema, expected_count=expected_count)

        run()
        measured = [run() for _ in range(args.repeats)]
        tracemalloc.start()
        try:
            run()
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        cases.append({
            'lines': count, 'interfaces': expected_count,
            'samples': measured,
            'medians': {key: median(sample[key] for sample in measured) for key in measured[0]},
            'peak_python_mib': peak / 2**20,
        })
    print(json.dumps({'python': platform.python_version(), 'system': platform.system(),
                      'repeats': args.repeats, 'synthetic': cases}, indent=2))


if __name__ == '__main__':
    main()
