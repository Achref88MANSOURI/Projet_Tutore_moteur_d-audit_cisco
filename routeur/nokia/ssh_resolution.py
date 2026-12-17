"""SSH MAC configuration witnesses and unresolved initialization states."""
from dataclasses import replace

from .resolution import check, read, read_collection

GUIDE = 'https://documentation.nokia.com/sr/25-7/7x50-shared/system-management/security-system-management.html'
PREFIX = ('system', 'security', 'ssh')
STRONG = ('hmac-sha2-512', 'hmac-sha2-256')
KNOWN = STRONG + ('hmac-sha1', 'hmac-sha1-96', 'hmac-md5', 'hmac-md5-96',
                  'hmac-ripemd160', 'hmac-ripemd160-openssh-com')


def mac_checks(root, path):
    for direction in ('server', 'client'):
        expected = f'{direction} SSH MAC configuration only uses HMAC-SHA2-256/512'
        collection = read_collection(root, path, PREFIX + (direction + '-mac-list-v2', 'mac'), keys=('index',))
        if collection.status in ('ABSENT', 'EMPTY'):
            yield check(replace(collection.observation, status='UNKNOWN', reference=GUIDE,
                                reason=f'{direction} SSH MAC entries are unobserved or empty. The native JSON '
                                       'does not establish initialization, deletions or the effective FIPS mode.'), expected)
            continue
        if collection.status != 'OBSERVED':
            yield check(collection.observation, expected)
        for item, target in collection.entries:
            index = read(item, target, ('index',), valid=lambda value: type(value) is int and 1 <= value <= 255)
            if index.status != 'RESOLVED':
                yield check(index, expected)
                continue
            algorithm = read(item, target, ('name',), valid=lambda value: value in KNOWN)
            paths = tuple(dict.fromkeys(index.paths + algorithm.paths))
            yield check(replace(algorithm, paths=paths, reference=GUIDE), expected,
                        lambda value: value in STRONG, observed=True)
