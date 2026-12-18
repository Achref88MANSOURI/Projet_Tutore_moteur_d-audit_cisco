"""Self-checks of the new comparison tool, not additional CIS coverage claims."""
from types import SimpleNamespace as NS
import unittest
from semantic_adapter import compare_oracle, consumer_compatibility
from validation_runner import register_secrets, safe


class Source:
    source_kind = 'configuration'
    inherited_from = None
    source_lines = (1,)
    def model_dump(self, **kwargs):
        return {'source_kind': self.source_kind, 'source_lines': list(self.source_lines)}


def fact(*path):
    return NS(path=path, active=True, source=Source(), annotations={})


def model(facts, complete=True):
    return NS(facts=facts, declarations=facts, source_kind='committed',
              input_completeness='complete' if complete else 'unknown', covered=lambda *prefix: complete)


class ComparatorTests(unittest.TestCase):
    def test_wrong_scalar_is_not_a_match(self):
        m = model([fact('system', 'services', 'ssh', 'root-login', 'allow')])
        row = compare_oracle({'ssh': {'root_login': 'deny'}}, m, m, 'normalize')[0]
        self.assertEqual(row['status'], 'INCORRECT')

    def test_extra_collection_member_is_detected(self):
        m = model([fact('system', 'ntp', 'server', '192.0.2.1'), fact('system', 'ntp', 'server', '192.0.2.2')])
        row = compare_oracle({'ntp_servers': ['192.0.2.1']}, m, m, 'normalize')[0]
        self.assertEqual(row['status'], 'EXTRACTION_FALSE_POSITIVE')

    def test_conflicting_scalar_is_not_selected_by_expected_value(self):
        m = model([fact('system', 'time-zone', 'UTC'), fact('system', 'time-zone', 'Europe/Paris')])
        row = compare_oracle({'timezone': 'UTC'}, m, m, 'normalize')[0]
        self.assertEqual(row['status'], 'UNRESOLVED')

    def test_unknown_absence_is_not_known_null(self):
        m = model([], complete=False)
        row = compare_oracle({'ntp_boot_server': None}, m, m, 'normalize')[0]
        self.assertEqual(row['status'], 'UNRESOLVED')

    def test_xml_comparison_does_not_repair_consumer_paths(self):
        native = fact('system', 'syslog', 'host', '192.0.2.1', 'contents', 'any', 'info')
        m = model([native])
        row = compare_oracle({'syslog_any_info_hosts': ['192.0.2.1']}, m, m, 'normalize')[0]
        self.assertEqual(row['status'], 'CORRECT')
        self.assertEqual(len(consumer_compatibility(m)), 1)
        self.assertIn('contents', native.path)

    def test_mask_preserves_boolean_credential_presence(self):
        register_secrets('set protocols bgp group X authentication-key artificial-secret-for-mask-check')
        masked = safe({'authentication_key_present': True, 'path': ['authentication-key', 'artificial-secret-for-mask-check']})
        self.assertIs(masked['authentication_key_present'], True)
        self.assertNotIn('artificial-secret-for-mask-check', str(masked))


if __name__ == '__main__':
    unittest.main()
