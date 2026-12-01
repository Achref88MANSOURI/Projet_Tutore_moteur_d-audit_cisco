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
    known={str(i):(('data_entry',[n.name]+n.args) if n.data_entry else (n.name,n.args))
           for i,n in rows if n.data_entry or n.name in DIRECTIVES}
    domains={str(i):('data' if n.data_entry else DIRECTIVES.get(n.name)) for i,n in rows}
    if backend=='python-reference': return known
    try:
        from ttp import ttp
    except ImportError as e:
        raise ConfigError('TTP unavailable; install requirements.txt or explicitly use python-reference') from e
    result={}
    for domain in (*DOMAINS, 'data'):
        subset={i:(n,a) for i,(n,a) in known.items() if domains[i]==domain}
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
                        if i in result:
                            raise ConfigError(f'TTP duplicate capture: domain={domain}, row={i}')
                        if i not in subset or (name,args)!=subset[i]:
                            raise ConfigError(f'TTP invalid capture: domain={domain}, row={i if i.isdecimal() else "invalid"}')
                        result[i]=(name,args)
        except ConfigError:
            raise
        except Exception as e:
            raise ConfigError(f'TTP extraction failed: domain={domain}, category={type(e).__name__}') from e
    if result!=known:
        raise ConfigError(f'TTP capture mismatch: missing={len(known.keys()-result.keys())}, unexpected={len(result.keys()-known.keys())}; normalization refused')
    return result
