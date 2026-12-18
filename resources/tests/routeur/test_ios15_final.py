"""Independent, synthetic checks for the opt-in extended policy."""
import json
from pathlib import Path

import pytest

from web_analysis import analyze_request


CASES = json.loads(Path(__file__).with_name('ios15_final_cases.json').read_text())


@pytest.mark.parametrize('case', list(CASES))
def test_chain(case):
    payload, control, expected = CASES[case]
    response = analyze_request(payload)
    row = next(r for r in response.contextual_policy.results if r.control_id == control)
    assert row.reason == expected, (row.reason, response.contextual_policy.coverage_gaps)
    assert len(response.audit.findings) == 90
    if case in {'opaque','duplicate','dynamic'}:
        assert response.normalized['security']['withheld_ingress_acls'] == ['EDGE']
        assert response.contextual_policy.results[0].reason == 'UNRESOLVED'
        assert response.contextual_policy.results[2].status == 'PASS'
        assert response.contextual_policy.results[4].status == 'PASS'
        assert all(a['name'] != 'EDGE' for a in response.normalized['security']['acls'])
    if case in {'named', 'excess', 'wrong', 'unconfirmed'}:
        assert response.contextual_policy.results[2].reason == expected
        if expected != 'NAMED':
            assert len(row.operational_sources) == 2
    if expected in {'EXCESS', 'SPOOF'}:
        assert row.counterexample and row.counterexample['source']

def test_independent_packet_enumeration():
    from ipaddress import IPv4Address
    from random import Random
    from audit.resolvers.packet_space import compare_packets
    from audit.resolvers.policy_scope import Reference
    from schemas.ios15_policy import ScopeList

    rng = Random(481)
    policy = ScopeList(values=['198.51.100.0/30'], complete=True)
    for _ in range(120):
        entries = []
        for seq in range(1, rng.randrange(2, 7)):
            entries.append(dict(sequence=seq, action=rng.choice(['permit','deny']),
                protocol=rng.choice(['tcp','udp']), source=dict(kind='wildcard',
                address=f'198.51.100.{rng.randrange(8)}', wildcard_mask=f'0.0.0.{rng.randrange(8)}'),
                destination=dict(kind='host',address=f'203.0.113.{rng.randrange(2)}'),
                destination_port=dict(operator='eq',start=rng.randrange(4))))
        # Explicitly remove noninitial fragments before the port rules.
        entries.insert(0,dict(sequence=0,action='deny',protocol='ip',source={'kind':'any'},
                              destination={'kind':'any'}, fragments=True))
        def first(ip, dst, proto, port):
            for i,r in enumerate(entries[1:],1):
                src = r['source']
                if (ip ^ int(src['address'].split('.')[-1])) & ~int(src['wildcard_mask'].split('.')[-1]):
                    continue
                if (int(r['destination']['address'][-1]),r['protocol'],r['destination_port']['start']) == (dst,proto,port):
                    return i
        hits, bad = {0}, set()
        for ip in range(8):
            for dst in range(2):
                for proto in ('tcp','udp'):
                    for port in range(4):
                        index = first(ip,dst,proto,port)
                        if index is not None:
                            hits.add(index)
                            if entries[index]['action']=='permit' and ip<4:
                                bad.add((ip,dst,proto,port,index))
        result = compare_packets(Reference('X','extended',entries,'/x'),policy,protect=True)
        assert result.reason == ('SPOOF' if bad else 'BLOCKED')
        assert result.shadowed == tuple('/x/entries/'+str(i) for i in range(len(entries)) if i not in hits)
        if bad:
            w = result.witness
            assert w['fragment']=='initial'
            assert (int(IPv4Address(w['source']))-int(IPv4Address('198.51.100.0')),
                    int(IPv4Address(w['destination']))-int(IPv4Address('203.0.113.0')),
                    {'6':'tcp','17':'udp'}[w['protocol']],int(w['destination_port']),
                    int(w['match'].split('/')[-1])) in bad


def test_bounded_set_algebra(monkeypatch):
    from audit.resolvers import packet_space as ps
    from audit.resolvers.policy_scope import Reference
    from schemas.ios15_policy import ScopeList
    from parser.policy_coverage import qualify
    for op,n,end in [('range',3,9),('eq',3,None),('neq',3,None),('gt',4,None),('lt',5,None)]:
        cubes = ps.ports(dict(operator=op,start=n,end=end),0)
        assert all(any(x & m == v for m,v in cubes) == dict(
            range=3 <= x <= 9,eq=x==3,neq=x!=3,gt=x>4,lt=x<5)[op] for x in range(65536))
    group = qualify('object-group network N\n host 10.0.0.1\n!\nend\n',{}).networks
    ref = Reference('X','standard',[dict(action='permit',source={'kind':'object_group','name':'N'})],'/x')
    p = ScopeList(values=['10.0.0.1'],complete=True)
    assert ps.compare_packets(ref,p,groups=group).reason == 'INCLUDED'
    assert ps.compare_packets(ref,p).reason == 'UNSUPPORTED'
    assert ps.compare_packets(ref,ScopeList(values=[],complete=False),groups=group).reason == 'PARTIAL'
    for key in ('MAX_CUBES','MAX_WORK','MAX_RULES'):
        with monkeypatch.context() as patch:
            patch.setattr(ps,key,0)
            assert ps.compare_packets(ref,p,groups=group).reason == 'LIMIT'
    ticks = iter([0,2])
    monkeypatch.setattr(ps,'monotonic',lambda: next(ticks))
    assert ps.compare_packets(ref,p,groups=group).reason == 'LIMIT'

@pytest.mark.parametrize('bad', [
    ['nms.example|-|0|traps'], ['nms.example|BLUE|65536|informs'],
    ['nms.example|BLUE|1162|tcp'], ['2001:db8::1%iface|-|162|traps'],
    ['NMS.example|-|162|traps','nms.example|-|162|traps'],
    ['192.0.2.1','192.0.2.1|-|162|traps'], ['192.0.2.500|-|162|traps'],
])
def test_endpoint_rejections(bad):
    from schemas.ios15_policy import SecurityPolicy
    with pytest.raises(ValueError):
        SecurityPolicy(version='1.1.0', approved_snmp_destinations=dict(values=bad,complete=True))


@pytest.mark.parametrize('variant,expected', [
    ('split','INCLUDED'),('missing','UNRESOLVED'),('partial','NAMED'),
    ('foreign','NAMED'),('partial_policy','PARTIAL'),('absent','NAMED')])
def test_line_inventory(variant,expected):
    from copy import deepcopy
    from hashlib import sha256
    q = deepcopy(CASES['named'][0])
    if variant in ('split','missing'):
        q['configuration'] = q['configuration'].replace('line vty 0 1',
            'line vty 0\n access-class MGMT in\n!\nline vty 1')
        if variant=='missing':
            q['configuration'] = q['configuration'].replace('line vty 1\n access-class MGMT in','line vty 1\n transport input ssh')
    if variant=='absent':
        q['configuration'] = q['configuration'].replace('standard MGMT','standard OTHER')
    if variant=='partial':
        q['show_outputs'][1]['declared_completeness']='partial'
    if variant=='foreign':
        q['show_outputs'][1]['output']=q['show_outputs'][1]['output'].replace('DEMO#','OTHER#')
    if variant=='partial_policy':
        q['security_policy']['authorized_vty_sources']=dict(values=[],complete=False)
    q['security_context']['snapshot_id']=sha256(q['configuration'].encode()).hexdigest()
    row=analyze_request(q).contextual_policy.results[3]
    assert row.reason==expected


@pytest.mark.parametrize('variant,expected', [
    ('incomplete','PRINCIPALS'),('other_engine','PRINCIPALS'),('missing_group','PRINCIPALS'),
    ('partial','PARTIAL'),('disabled','PRINCIPALS'),('mixed_level','PRINCIPALS')])
def test_principal_boundaries(variant,expected):
    from copy import deepcopy
    from hashlib import sha256
    q = deepcopy(CASES['v3_group'][0])
    if variant=='incomplete':
        q['show_outputs'][1]['declared_completeness']='partial'
    if variant=='other_engine':
        q['show_outputs'][2]['output']=q['show_outputs'][2]['output'].replace('F801','F802')
    if variant=='missing_group':
        q['show_outputs'][1]['output']=q['show_outputs'][1]['output'].replace('OPS','OTHER')
    if variant=='partial':
        q['security_policy']['authorized_snmp_sources']=dict(values=[],complete=False)
    if variant=='disabled':
        q['configuration']=q['configuration'].replace('snmp-server community','no snmp-server\nsnmp-server community')
    if variant=='mixed_level':
        q['show_outputs'][1]['output']=q['show_outputs'][1]['output'].replace('AES128','None')
    q['security_context']['snapshot_id']=sha256(q['configuration'].encode()).hexdigest()
    assert analyze_request(q).contextual_policy.results[5].reason==expected


def test_legacy_incomplete_reference_guard():
    from cli import normalize
    from normalizer.common.validation import IncompleteReferenceError
    for key in ('duplicate','opaque','dynamic'):
        with pytest.raises(IncompleteReferenceError):
            normalize(CASES[key][0]['configuration'])
