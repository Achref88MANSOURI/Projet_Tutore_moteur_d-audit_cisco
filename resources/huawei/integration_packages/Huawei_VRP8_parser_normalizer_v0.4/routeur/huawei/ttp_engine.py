"""TTP is the sole runtime command recognizer. Python supplies physical row IDs
and candidate context labels, then validates typed captures and actual ancestry.
No regex recognition fallback; failure of TTP is an analysis failure.
"""
from collections import defaultdict
from functools import lru_cache
from pathlib import Path
import json
from .catalog import BY_ID

TEMPLATE_DIR = Path(__file__).resolve().parent.parent / 'templates' / 'huawei_vrp8'

class TTPError(RuntimeError):
    pass

@lru_cache(maxsize=1)
def load_templates():
    try:
        manifest=json.loads((TEMPLATE_DIR/'manifest.json').read_text(encoding='utf-8'))
        if set(manifest)!=set(BY_ID): raise ValueError()
        dispatch=defaultdict(set); templates={}
        for command,meta in manifest.items():
            file=meta['template']; context=meta['context']
            if context!=BY_ID[command].context or Path(file).name!=file or not file.endswith('.ttp'):
                raise ValueError()
            if file not in templates:
                templates[file]=(TEMPLATE_DIR/file).read_text(encoding='utf-8')
            for prefix in meta['prefixes']: dispatch[prefix].add((file,context))
        return manifest,dispatch,templates
    except Exception:
        raise TTPError('TTP_TEMPLATE_LOAD_FAILED') from None

def extract_candidates(rows):
    """Rows are (physical line, command text). Output keyed by (line, context).
    Candidate context is not authority: parser.py checks actual parent context.
    TTP receives locally prepared data, never an input pathname or user template.
    """
    try:
        from ttp import ttp
    except ImportError:
        raise TTPError('TTP_DEPENDENCY_MISSING') from None
    manifest,dispatch,templates=load_templates()
    batches=defaultdict(list)
    for line,command in rows:
        if not command or '\n' in command or '\r' in command: continue
        prefix=command.split(None,1)[0]
        for file,context in sorted(dispatch.get(prefix,set())|dispatch.get('*',set())):
            batches[file].append((line,context,f'VRPROW {context} {line} {command} VRPEND'))
    result=defaultdict(list)
    for file,batch in sorted(batches.items()):
        # Bounded batches prevent the TTP result from multiplying memory without limit.
        for start in range(0,len(batch),4096):
            chunk=batch[start:start+4096]
            allowed={(line,context) for line,context,_ in chunk}
            data='\n'+'\n'.join(row for _,_,row in chunk)+'\n'
            try:
                engine=ttp(data=data,template=templates[file],log_level='CRITICAL')
                engine.parse(one=True)
                raw=engine.result(structure='list')
                # One template, one input; do not accept arbitrary nested result shapes.
                if not isinstance(raw,list) or len(raw)!=1 or not isinstance(raw[0],list) or len(raw[0])!=1 or not isinstance(raw[0][0],dict):
                    raise ValueError()
                for command,records in raw[0][0].items():
                    meta=manifest.get(command)
                    if not meta or meta['template']!=file or not isinstance(records,list): raise ValueError()
                    context=meta['context']
                    for record in records:
                        if not isinstance(record,dict): raise ValueError()
                        a=dict(record);line=int(a.pop('row_id'))
                        if (line,context) not in allowed: raise ValueError()
                        a.pop('discard_secret',None)
                        if any(not isinstance(v,str) for v in a.values()): raise ValueError()
                        result[(line,context)].append((BY_ID[command],a))
            except Exception:
                raise TTPError('TTP_EXECUTION_OR_RESULT_FAILED') from None
    return result
