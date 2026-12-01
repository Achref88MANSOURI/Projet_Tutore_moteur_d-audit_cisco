"""TTP extracts directive records by domain from a canonical lexical stream.
Arguments are transported as a base64 JSON token to preserve quotes and whitespace.
The reference backend is independent of TTP and explicitly labelled.
"""
import base64
import json
from pathlib import Path
from .registry import DIRECTIVES, DOMAINS
from .syntax import ConfigError


def capture(rows, backend):
    if backend not in ('ttp','python-reference'): raise ConfigError('Unknown backend')
    known={str(i):(n.name,n.args) for i,n in rows if n.name in DIRECTIVES}
    if backend=='python-reference': return known
    try:
        from ttp import ttp
    except ImportError as e:
        raise ConfigError('TTP unavailable; install requirements.txt or explicitly use python-reference') from e
    result={}
    for domain in DOMAINS:
        subset={i:(n,a) for i,(n,a) in known.items() if DIRECTIVES[n]==domain}
        if not subset: continue
        data='\n'.join(f'{i} {n} '+base64.urlsafe_b64encode(json.dumps(a,ensure_ascii=False).encode()).decode() for i,(n,a) in subset.items())+'\n'
        template=(Path(__file__).parent/'templates'/f'{domain}.ttp').read_text(encoding='utf-8')
        try:
            p=ttp(data=data,template=template); p.parse(one=True)
            raw=p.result(structure='flat_list')
            for group in raw:
                for name,items in group.items():
                    for item in items if isinstance(items,list) else [items]:
                        i=str(item['row_id']); args=json.loads(base64.urlsafe_b64decode(item['payload']))
                        if i in result: raise ValueError('Duplicate capture')
                        result[i]=(name,args)
        except Exception as e:
            raise ConfigError(f'TTP extraction failed in domain {domain}') from e
    if result!=known: raise ConfigError('TTP capture mismatch: normalization refused')
    return result
