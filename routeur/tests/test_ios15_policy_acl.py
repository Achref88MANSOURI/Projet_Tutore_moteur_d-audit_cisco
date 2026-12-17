from ipaddress import IPv4Address
from random import Random
from types import SimpleNamespace

import pytest

from audit.resolvers.acl_policy import compare, interval
from audit.resolvers.policy_scope import Reference
from schemas.ios15_policy import ScopeList


def ace(n, size, action):
    return dict(action=action, source=dict(kind='wildcard',address=f'10.1.1.{n}',
                                           wildcard_mask=f'0.0.0.{size-1}'))


def ref(rows):
    return Reference('12', 'standard', rows, '/security/acls/0')


def test_exhaustive_first_match():
    rng = Random(321)
    for _ in range(600):
        patterns = [(rng.randrange(32), 2**rng.randrange(6), rng.choice(['permit','deny']))
                    for _ in range(rng.randrange(1,10))]
        approved = set(rng.sample(range(32), rng.randrange(33)))
        effective, hits = set(), set()
        for ip in range(32):
            for i, (addr, block, action) in enumerate(patterns):
                if ip // block == addr // block:
                    hits.add(i)
                    if action == 'permit':
                        effective.add(ip)
                    break
        policy = ScopeList(values=[f'10.1.1.{i}' for i in approved],complete=True)
        got = compare(ref([ace(*p) for p in patterns]), policy)
        assert got.reason == ('EXCESS' if effective - approved else 'INCLUDED')
        assert len(got.shadowed) == len(patterns) - len(hits)
        if got.witness:
            assert int(IPv4Address(got.witness['source'])) % 256 in effective - approved


def test_boundaries():
    p = ScopeList(values=[], complete=True)
    row = ace(1,1,'permit')
    for k in ('destination','protocol','source_port','destination_port','time_range','fragments',
              'tcp_established','unparsed_clauses'):
        assert compare(ref([{**row,k:True}]),p).reason == 'UNSUPPORTED'
    assert compare(ref([ace(1,6,'deny')]),p).reason == 'UNSUPPORTED'
    assert compare(None,p).reason == compare(ref([]),p).reason == 'UNRESOLVED'
    assert compare(ref([row]*257),p).reason == 'LIMIT'
    assert compare(ref([row]),SimpleNamespace(values=['0.0.0.0']*129)).reason == 'LIMIT'
    for a,b in ((3,1),(1,None),(1,1)):
        assert compare(ref([dict(row,sequence=a),dict(row,sequence=b)]),p).reason == 'ORDER'
    assert interval(dict(kind='host', address='0.0.0.0')) == (0,1)
    assert interval(dict(kind='prefix',prefix='0.0.0.0/0')) == interval(dict(kind='any'))
    assert compare(ref([dict(action='remark'),ace(0,2,'deny'),ace(2,2,'deny'),ace(0,4,'permit')]),p).reason == 'INCLUDED'
    assert compare(ref([ace(0,4,'permit'),ace(0,2,'deny')]),p).reason == 'EXCESS'
    for key in ('protocol','destination'):
        bad=dict(row,protocol='ip',destination=dict(kind='any'))
        bad[key]='tcp' if key=='protocol' else dict(kind='host')
        assert compare(Reference('X','extended',[bad],'/x'),p,protect=True).reason == 'UNSUPPORTED'

