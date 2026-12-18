"""Keep imports local to the selected product and its test helpers."""
from pathlib import Path
import sys

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parents[2]
sys.path[:0] = [str(ROOT / TESTS.name), str(TESTS), str(ROOT)]
