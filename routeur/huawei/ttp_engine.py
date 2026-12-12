"""TTP is the sole runtime command recognizer. Python supplies physical row IDs
and candidate context labels, then validates typed captures and actual ancestry.
No regex recognition fallback; failure of TTP is an analysis failure.
"""
from collections import defaultdict
from functools import lru_cache
from pathlib import Path
from xml.etree import ElementTree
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
        for file, source in templates.items():
            document = ElementTree.fromstring('<template>' + source + '</template>')
            groups = [node for node in document if node.tag == 'group']
            expected = {name + '*' for name, meta in manifest.items() if meta['template'] == file}
            if (not groups or len(groups) != len(expected)
                    or {node.get('name') for node in groups} != expected
                    or any(set(node.attrib) != {'name', 'method'} or node.get('method') != 'table'
                           or len(node) or not (node.text or '').strip() for node in groups)
                    or any(node.tag not in {'vars', 'group'} for node in document)):
                raise ValueError()
        return manifest, dispatch, templates
    except Exception:
        raise TTPError('TTP_TEMPLATE_LOAD_FAILED') from None

def extract_candidates(rows, *, root_lines=None, credentials=None):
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
            if root_lines is not None and (line in root_lines) != (context == 'root'):
                continue
            batches[file].append((line,context,f'VRPROW {context} {line} {command} VRPEND'))
    result=defaultdict(list)
    for file,batch in sorted(batches.items()):
        # Each input has its own results. Compile the template once per transaction.
        try:
            engine = ttp(template=templates[file], log_level='CRITICAL')
            bounds = []
            for start in range(0, len(batch), 4096):
                chunk = batch[start:start + 4096]
                bounds.append({(line, context) for line, context, _ in chunk})
                engine.add_input('\n' + '\n'.join(row for _, _, row in chunk) + '\n')
            engine.parse(one=True)
            raw = engine.result(structure='list')
            if not isinstance(raw, list) or len(raw) != 1 or len(raw[0]) != len(bounds):
                raise ValueError()
            for groups, allowed in zip(raw[0], bounds, strict=True):
                if not isinstance(groups, dict):
                    raise ValueError()
                for command,records in groups.items():
                    meta=manifest.get(command)
                    if not meta or meta['template']!=file or not isinstance(records,list): raise ValueError()
                    context=meta['context']
                    for record in records:
                        if not isinstance(record,dict): raise ValueError()
                        a=dict(record);line=int(a.pop('row_id'))
                        if (line,context) not in allowed: raise ValueError()
                        secret = a.pop('discard_secret', None)
                        if secret and credentials is not None:
                            credentials.add(secret)
                        if any(not isinstance(v,str) for v in a.values()): raise ValueError()
                        result[(line,context)].append((BY_ID[command],a))
        except (Exception, SystemExit):
            raise TTPError('TTP_EXECUTION_OR_RESULT_FAILED') from None
    return result
