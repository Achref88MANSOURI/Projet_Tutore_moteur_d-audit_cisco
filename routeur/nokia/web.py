"""Bounded producer for the local HTTP adapter."""
import json
import subprocess
import sys
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, StrictStr
from web_analysis_limits import MAX_CONFIG_BYTES, MAX_RESPONSE_BYTES, TIMEOUT_SECONDS

from .operation import AUDIT_MODE, BENCHMARK_ID, ConfigError, analyze_configuration, normalize
from reporting import exports


class Request(BaseModel):
    model_config = ConfigDict(extra='forbid', hide_input_in_errors=True)
    configuration: StrictStr
    os_family: Literal['nokia_sros']
    benchmark: Literal['DISA_NOKIA_SR_OS_25X_V1R1'] = BENCHMARK_ID
    audit_mode: Literal['configuration_only'] = AUDIT_MODE


def produce(configuration, *, analysis=True):
    from web_analysis import AnalysisInputError, AnalysisInputTooLarge, AnalysisOutputTooLarge

    try:
        raw = configuration.encode('utf-8')
    except (AttributeError, UnicodeError):
        raise AnalysisInputError('Configuration Nokia UTF-8 requise.') from None
    if len(raw) > MAX_CONFIG_BYTES:
        raise AnalysisInputTooLarge('La configuration dépasse 2 Mio.')
    worker = subprocess.run(
        [sys.executable, '-m', 'nokia.web', 'analyze' if analysis else 'normalize'],
        cwd=Path(__file__).resolve().parents[1], input=raw, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, timeout=TIMEOUT_SECONDS,
    )
    if worker.returncode == 2:
        raise AnalysisInputError('Configuration JSON native Nokia invalide.')
    if worker.returncode == 3 or len(worker.stdout) > MAX_RESPONSE_BYTES:
        raise AnalysisOutputTooLarge('Résultat Nokia trop volumineux.')
    if worker.returncode:
        raise RuntimeError('Nokia worker failed')
    return json.loads(worker.stdout)


def main():
    raw = sys.stdin.buffer.read(MAX_CONFIG_BYTES + 1)
    if len(raw) > MAX_CONFIG_BYTES:
        return 2
    try:
        if sys.argv[1:] == ['normalize']:
            payload = normalize(raw)
        else:
            result = analyze_configuration(raw)
            payload = result.as_dict()
            payload.update(exports(result.audit, result.normalized, catalog=result.catalogue))
        encoded = json.dumps(payload, ensure_ascii=True, allow_nan=False).encode('ascii')
    except ConfigError:
        return 2
    if len(encoded) > MAX_RESPONSE_BYTES:
        return 3
    sys.stdout.buffer.write(encoded)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
