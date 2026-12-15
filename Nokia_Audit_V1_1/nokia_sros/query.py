"""Public query interface for future native Nokia audit predicates."""
from .core import lookup

def find_facts(result, schema_path=None, *, domain=None, within=None, include_templates=False):
    """Return observed facts. No match means unknown, never proof of absence.
    schema_path uses YANG member names without numeric JSON list offsets.
    within is an exact RFC6901 object pointer; scope matching is segment-safe.
    """
    return [f for f in result['facts'] if (schema_path is None or f['schema_path']==schema_path)
        and (domain is None or domain in f['domains'])
        and (within is None or f['path']==within or f['path'].startswith(within+'/'))
        and (include_templates or f['scope']!='group_template')]

def find_entities(result,schema_path,*,identity=None,within=None):
    return [e for e in result['inventory']['entities'] if e['schema_path']==schema_path
       and (identity is None or e['identity'] is not None and all(k in e['identity'] and type(e['identity'][k]) is type(v) and e['identity'][k]==v for k,v in identity.items()))
       and (within is None or e['source']==within or e['source'].startswith(within+'/'))]

def observed_value(result,schema_path,*,within=None):
    records=find_facts(result,schema_path,within=within)
    if not records:return {'status':'unknown','value':None,'evidence':[]}
    if len(records)!=1:return {'status':'ambiguous','value':None,'evidence':[r['path'] for r in records]}
    r=records[0]
    if r['type']=='redacted':return {'status':'redacted','value':None,'evidence':[r['path']],'nonempty_in_export':r.get('nonempty_in_export')}
    return {'status':'present','value':r['value'],'evidence':[r['path']],'origin':r['origin'],'effective_status':r['effective_status'],'semantic_validation':r['semantic_validation']}
