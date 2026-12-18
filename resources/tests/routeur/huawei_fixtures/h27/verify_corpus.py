from pathlib import Path
import json, hashlib
root=Path(__file__).resolve().parent
m=json.loads((root/'manifest.json').read_text(encoding='utf-8'))
assert len(m['cases'])==6
for c in m['cases']:
    data=(root/c['config']).read_bytes(); lines=data.decode().splitlines()
    o=json.loads((root/c['oracle']).read_text(encoding='utf-8'))
    assert hashlib.sha256(data).hexdigest()==c['sha256']
    assert len(lines)==c['lines'] and lines[-2]=='return'
    assert len(o['expected_facts'])==c['assertions']
    assert sum(f['origin'].startswith('documented_default') for f in o['expected_facts'])==c['default_lines']
    assert o['declared_complete'] is False
    facts={f['line']:f for f in o['expected_facts']}
    assert len(facts)==c['assertions']
    for n,f in facts.items():
        assert 1<=n<=len(lines) and lines[n-1].strip() not in ('#','return')
        depth=len(lines[n-1])-len(lines[n-1].lstrip())
        for q in f['parent_lines']:
            assert q<n and q in facts and len(lines[q-1])-len(lines[q-1].lstrip())<depth
    assert hashlib.sha256((root/c['oracle']).read_bytes()).hexdigest()==c['oracle_sha256']
    stack=[]
    for n,line in enumerate(lines,1):
        cmd=line.strip(); depth=len(line)-len(line.lstrip())
        if not cmd or cmd.startswith(('<','!')) or cmd=='return': continue
        while stack and stack[-1][0]>=depth: stack.pop()
        if cmd=='#': continue
        assert n in facts and facts[n]['parent_lines']==[x[1] for x in stack], (c['id'],n)
        stack.append((depth,n))
    print(c['id'], 'OK', c['assertions'], 'assertions')
print('6/6 integrity checks passed (not parser validation)')
