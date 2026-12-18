"""Locate optional originals independently of the pytest working directory."""
from hashlib import sha256
import os
from pathlib import Path

ORIGINALS = {
    'LAB-A-CIS-HARDENED.cfg': '3ade56c20c3aa22e8d2c151a0f7f222f4c0d7cd09675d462dbea3f74f7fe9665',
    'LAB-C-CIS-MIXED.cfg': 'd831462776300af98c2c75335d8233eda528627b791f0dcc06a816e322703362',
    'LAB-E-TRANSIT-HUB.cfg': '58bd6f97719443114399e12330e7565b68a4ebd1f5c497bde863d6d7c7ce0c25',
    'LAB-F-BRANCH-VPN.cfg': 'b4fdb0bfcba4e1b3bfd132192f5b85dc25ca7b06ed9d3b233b30899381c73566',
}


def original_fixture(name):
    base = (Path(__file__).resolve().parents[3] / 'routeur')
    roots = [base.parent / 'resources/private/test', Path(__file__).resolve().parent / 'fixtures', Path.home() / 'Downloads']
    if os.environ.get('CISCO_FIXTURES'):
        roots.insert(0, Path(os.environ['CISCO_FIXTURES']))
    for root in roots:
        path = root / name
        if path.is_file():
            if name in ORIGINALS and sha256(path.read_bytes()).hexdigest() != ORIGINALS[name]:
                raise ValueError(f'Unexpected original fixture digest for {name}')
            return path
    return roots[0] / name
