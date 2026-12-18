"""Independent small-domain checks of the symbolic partition algebra."""
from campaign import OUT, save
from huawei.audit_v2.selection import split, partition, prefix_match, route_count, ROUTES
from random import Random
from ipaddress import IPv4Address


def expanded(parts):
    values=[]
    for mask,bits in parts:
        values.extend(n for n in range(256) if n & mask == bits)
    assert len(values)==len(set(values))
    return set(values)


def run():
    generator = Random(201)
    output=[]
    for i in range(256):
        choices = [(mask,generator.randrange(256)&mask) for mask in generator.sample(range(256),8)]
        keep = set(range(256))
        space = [(0,0)]
        for mask,value in choices:
            matches = {n for n in keep if n&mask == value}
            yes,space = split(space,mask,value)
            keep -= matches
            assert expanded(yes)==matches and expanded(space)==keep
        selected,rest = partition([(0,0)],choices)
        assert expanded(selected)==set(range(256))-keep and expanded(rest)==keep
    output.append(dict(property='ACL first-match / 8 bits',cases=256,checks_per_case=9,result='OK'))
    for size in range(33):
        number = generator.getrandbits(size) << (32-size)
        for low in range(size,33):
            for high in range(low,33):
                entry=dict(address=str(IPv4Address(number)),length=size,ge=low,le=high)
                yes,no = prefix_match(ROUTES,entry)
                expected = sum(2**(n-size) for n in range(low,high+1))
                assert route_count(yes)==expected
                assert route_count(no)==8589934591-expected
    output.append(dict(property='IPv4 prefix / ge / le',cases=sum(
        33-l for s in range(33) for l in range(s,33)),checks_per_case=2,result='OK'))
    save('SYMBOLIC_CHECKS.csv',output)
    print(output)


if __name__=='__main__':
    run()
