"""Local Nokia transaction. Only raw configuration produces audit evidence."""
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from .audit import audit_normalized
from .catalogue import BENCHMARK_ID, catalogue
from .core import ConfigError, MAX_BYTES, normalize_bytes

OS_FAMILY = 'nokia_sros'
AUDIT_MODE = 'configuration_only'


@dataclass(frozen=True)
class OperationResult:
    normalized: dict
    audit: dict

    @property
    def catalogue(self):
        return catalogue()

    def as_dict(self):
        return dict(os_family=OS_FAMILY, target_release=self.normalized['source']['target_release'],
                    audit_mode=AUDIT_MODE, normalized=self.normalized, audit=self.audit)


def normalize(configuration: str | bytes):
    try:
        raw = configuration.encode('utf-8') if isinstance(configuration, str) else configuration
    except UnicodeError:
        raise ConfigError('Expected UTF-8 JSON') from None
    if not isinstance(raw, bytes):
        raise ConfigError('Expected native Nokia configuration as UTF-8 JSON')
    return normalize_bytes(raw)


def analyze_configuration(configuration: str | bytes, *, benchmark=BENCHMARK_ID,
                          audit_mode=AUDIT_MODE):
    if benchmark != BENCHMARK_ID or audit_mode != AUDIT_MODE:
        raise ConfigError('Nokia requires its DISA STIG profile and configuration_only')
    normalized = normalize(configuration)
    audit = audit_normalized(normalized)
    planes = ('management', 'control', 'data')
    audit.update(benchmark_id=BENCHMARK_ID, diagnostics=normalized['diagnostics'],
                 limitations=normalized['limitations'], summary_by_plane={
                     plane: dict(Counter(row['status'] for row in audit['results'] if row['plane'] == plane))
                     for plane in planes
                 })
    audit['summary_by_source'] = {
        source: dict(Counter(row['status'] for row in audit['results'] if row['control_source'] == source))
        for source in ('DISA_STIG', 'LOCAL_HARDENING')
    }
    return OperationResult(normalized, audit)


def analyze_file(path, **options):
    with Path(path).open('rb') as source:
        return analyze_configuration(source.read(MAX_BYTES + 1), **options)
