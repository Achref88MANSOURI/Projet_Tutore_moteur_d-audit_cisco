from .parser import parse_huawei
from .normalize import normalize_huawei


def normalize_configuration(text, *, platform=None, release=None, export_kind='unknown',
                            declared_complete=False, static_input=False):
    """Parse and normalize a Huawei export in one local operation."""
    return normalize_huawei(parse_huawei(text, platform=platform, release=release,
                                         export_kind=export_kind, declared_complete=declared_complete,
                                         audit_v1=static_input), audit_v1=static_input)


__all__ = ['parse_huawei', 'normalize_huawei', 'normalize_configuration']
