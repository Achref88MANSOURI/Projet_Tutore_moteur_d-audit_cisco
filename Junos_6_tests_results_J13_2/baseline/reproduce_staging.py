import sys
from pathlib import Path
BASELINE = Path(__file__).resolve().parent
SNAPSHOT = Path(__file__).resolve().parents[2] / 'tmp' / 'j132-baseline' / 'source'
sys.path.insert(0, str(SNAPSHOT / 'Junos_6_tests_results'))
import validation_runner
validation_runner.OUT = BASELINE
result = validation_runner.run()
print(result['status'], len(result.get('labs', [])), result.get('aggregate', {}))
