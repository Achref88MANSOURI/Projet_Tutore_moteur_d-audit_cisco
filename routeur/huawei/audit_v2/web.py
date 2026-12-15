"""Bounded local producer for /api/analyze. No client-supplied fact input."""
import json
import subprocess
import sys
from pathlib import Path
from typing import Literal

from pydantic import ConfigDict, BaseModel, StrictStr

from .catalogue import ID


class Request(BaseModel):
    model_config = ConfigDict(extra='forbid', hide_input_in_errors=True)
    os_family: Literal['huawei_vrp8']
    configuration: StrictStr
    benchmark: Literal['huawei-netengine-v2.0'] = ID


def produce(configuration):
    from web_analysis import AnalysisInputError, AnalysisOutputTooLarge
    from web_analysis_limits import MAX_CONFIG_BYTES, MAX_REQUEST_BYTES, TIMEOUT_SECONDS
    if not isinstance(configuration,str) or len(configuration.encode('utf8')) > MAX_CONFIG_BYTES:
        raise AnalysisInputError('Taille Huawei invalide')
    result = subprocess.run([sys.executable,'-m','huawei.audit_v2.web'],cwd=Path(__file__).resolve().parents[2],
                            input=configuration.encode('utf8'),capture_output=True,timeout=TIMEOUT_SECONDS)
    if result.returncode == 2:
        raise AnalysisInputError('Configuration Huawei invalide ou inexploitable')
    if result.returncode == 3 or len(result.stdout)>MAX_REQUEST_BYTES:
        raise AnalysisOutputTooLarge()
    if result.returncode:
        raise RuntimeError('HUAWEI_REPORT_UNAVAILABLE')
    return json.loads(result.stdout)


if __name__ == '__main__':
    from audit_cli import _report_html
    from web_analysis_limits import MAX_REQUEST_BYTES
    from . import analyze_configuration, InputError
    try:
        op = analyze_configuration(sys.stdin.buffer.read().decode('utf8'))
    except InputError:
        sys.exit(2)
    audit = op.audit.model_dump(mode='json')
    doc = dict(normalized=op.normalized,audit=audit,html=_report_html('équipement',op.normalized,audit))
    encoded = json.dumps(doc,ensure_ascii=False).encode('utf8')
    if len(encoded)>MAX_REQUEST_BYTES:
        sys.exit(3)
    sys.stdout.buffer.write(encoded)
