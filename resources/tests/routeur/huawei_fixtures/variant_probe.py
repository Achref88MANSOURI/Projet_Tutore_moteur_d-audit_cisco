"""Probe TTP reachability from the static migration grammar under CPython 3.12.

These fragments test extraction, not independent VRP semantics.
"""
from pathlib import Path
from re import _parser as regex
import json,re,sys
ROOT = Path(__file__).resolve().parents[4] / 'routeur'
sys.path.insert(0, str(ROOT))
from huawei.ttp_engine import extract_candidates

def example(pattern):
    def expand(nodes):
        out=[]
        for op, arg in nodes:
            kind=str(op)
            if kind=='LITERAL': out.append(chr(arg))
            elif kind=='NOT_LITERAL': out.append('x' if arg!=ord('x') else 'z')
            elif kind=='ANY': out.append('x')
            elif kind=='SUBPATTERN': out.append(expand(arg[-1]))
            elif kind=='BRANCH': out.append(expand(arg[1][0]))
            elif kind in ('MAX_REPEAT','MIN_REPEAT'): out.append(expand(arg[2])*arg[0])
            elif kind=='IN':
                if str(arg[0][0])=='NEGATE':
                    excluded={chr(value) for token,value in arg[1:] if str(token)=='LITERAL'}
                    out.append(next(char for char in 'xyz01' if char not in excluded))
                else:
                    key,val=arg[0]; out.append(chr(val[0] if str(key)=='RANGE' else val))
            else: raise RuntimeError(kind)
        return ''.join(out)
    sample=expand(regex.parse(pattern,0))
    assert sample and re.fullmatch(pattern,sample)
    return sample

spec=json.loads((ROOT/'../resources/huawei/documentation/TTP_MIGRATION_MANIFEST.json').read_text(encoding='utf-8'))
rows=[]; expected={}; neg=[]
for signature,entry in spec.items():
    for parts in entry['variants']:
        line=len(rows)+1
        args={field:example(p) for field,p in parts if field!='literal'}
        raw=''.join(p if field=='literal' else args[field] for field,p in parts)
        rows.append((line,raw)); expected[line]=(entry['context'],signature,{k:v for k,v in args.items() if k!='discard_secret'})
        # A trailing suffix is a true negative only when the last argument is bounded by token grammar.
        optional_password = signature == 'user_password' and parts[-1][0] == 'literal'
        bounded_tail = parts[-1][0] == 'literal' or re.fullmatch(parts[-1][1],args[parts[-1][0]]+' GARBAGE') is None
        if bounded_tail and not optional_password:
            neg.append((entry['context'],signature,raw+' GARBAGE'))
actual=extract_candidates(rows)
changed=[]
for line,(context,key,wanted) in expected.items():
    found=[(r.id,args) for r,args in actual.get((line,context),())]
    if found != [(key,wanted)]: changed.append((line,key,[r for r,a in found]))
negative=extract_candidates([(i,s) for i,(_,_,s) in enumerate(neg,1)])
accepted=[]
for i,(context,key,_) in enumerate(neg,1):
    if key in (rule.id for rule,fields in negative.get((i,context),())):accepted.append((i,key))
print(json.dumps(dict(variants=len(rows),positive_diffs=changed,negative=len(neg),negative_accepted=accepted),indent=2))
raise SystemExit(bool(changed or accepted))
