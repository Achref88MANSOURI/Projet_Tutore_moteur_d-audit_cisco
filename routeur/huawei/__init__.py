from .parser import parse_huawei
from .normalize import normalize_huawei


def normalize_configuration(text, *, platform=None, release=None, export_kind='unknown',
                            declared_complete=False, static_input=False):
    """Parse and normalize a Huawei export in one local operation."""
    return normalize_huawei(parse_huawei(text, platform=platform, release=release,
                                         export_kind=export_kind, declared_complete=declared_complete,
                                         audit_v1=static_input), audit_v1=static_input)


def analyze_configuration(text, *, benchmark=None, policy=None, **metadata):
    """Versioned audit. The public default is the configuration-only V2 profile."""
    from .audit_v2 import ID, analyze_configuration as autonomous
    if benchmark in (ID, None):
        if policy is not None:
            raise ValueError('V2_DOES_NOT_ACCEPT_EXTERNAL_POLICY')
        return autonomous(text)
    from .audit_v1 import analyze_configuration as historical
    return historical(text, benchmark=benchmark, policy=policy, **metadata)


__all__ = ['analyze_configuration', 'parse_huawei', 'normalize_huawei', 'normalize_configuration']
