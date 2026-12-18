import json, pathlib, unittest
from nokia import normalize_file,normalize_bytes
try:
    import jsonschema
except ImportError:
    jsonschema=None
ROOT=(pathlib.Path(__file__).resolve().parents[3] / 'routeur')
@unittest.skipIf(jsonschema is None,'optional jsonschema not installed')
class ContractTests(unittest.TestCase):
    def test_contract(self):
        s=json.loads((ROOT/'../resources/nokia/documentation/normalized.schema.json').read_text());jsonschema.Draft202012Validator.check_schema(s)
        v=jsonschema.Draft202012Validator(s)
        for r in [normalize_file(ROOT/'../resources/tests/routeur/nokia_fixtures/router_all_planes.json'),normalize_bytes(b'{"nokia-conf:configure":{}}'),normalize_bytes(b'{"nokia-conf:configure":{"future":[null,{},[]]}}')]:v.validate(r)
