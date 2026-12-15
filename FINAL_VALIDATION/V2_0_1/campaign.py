"""Compare production transactions and their proofs. Run before, then after."""
import json
import sys
import csv
from collections import Counter
from pathlib import Path

OUT = Path(__file__).resolve().parent
ROOT = OUT.parents[1]
sys.path.insert(0, str(OUT.parent))
import validate as v


def save(name, records):
    with (OUT/name).open('w', encoding='utf-8-sig', newline='') as stream:
        w = csv.DictWriter(stream, fieldnames=records[0])
        w.writeheader()
        w.writerows(records)


def snapshot(phase):
    pre = phase == 'before'
    groups = {
        'deployment':v.batch('tmp/201before' if pre else 'huawei_batch_results',
                             {f.name:f for f in (v.CORPUS/'configs').glob('*.cfg')}),
        'legacy':v.batch('tmp/201oldbefore' if pre else 'tmp/201oldafter',
                         {f.name:f for f in (ROOT/'tmp/v2_old').glob('*.cfg')}),
        'independent':v.targeted(),
    }
    stats, objects, proofs = {}, {}, []
    for group,docs in groups.items():
        stats[group]=v.stats(docs,group,True)
        for name,(norm,audit,html) in docs.items():
            for f in audit['findings']:
                key='|'.join((group,name,f['check_id']))
                objects[key]={'aggregate':f['status']}
                for o in f['objects']:
                    label=json.dumps(o['object'],ensure_ascii=False,sort_keys=True)
                    while label in objects[key]:
                        label+='#'
                    objects[key][label]=o['status']
                for e in f['evidence']:
                    ptr=e['json_pointer']
                    statement=norm['parsed']['statements'][int(ptr.split('/')[-1])]
                    ref=e['observed_value']
                    assert statement['line']==ref['line']
                    if not pre:
                        assert ref['syntax_key']==statement['command']
                        _,section,idx=ref['fact_pointer'].split('/')
                        fact=norm[section][int(idx)]
                        assert fact['key']==ref['key'] and ref['line'] in fact['lines']
                        assert ref['origin'] and ref['transformation'] and 'resolved_value' in ref
                        assert ref['resolved_value']==fact['value'] or ref['resolved_value']=='[masqué]'
                        assert ref['semantic_key']==ref['key']
                        assert ptr in html
                    proofs.append(dict(corpus=group,file=name,control=f['check_id'],line=ref['line'],
                                       syntax=statement['command'],semantic=ref['key'],pointer=ptr,
                                       fact=ref.get('fact_pointer'),transformation=ref.get('transformation'),
                                       origin=ref.get('origin'),verified=not pre))
    for row in v.rows(v.CORPUS/'SELECTED_EXPECTATIONS.csv'):
        v.compare(groups['deployment'],'deployment',row['file'],row['control_id'],row['expected'],row['source_lines'])
    for name,case in v.read(v.CASES).items():
        for cid,expected in case['expected'].items():
            v.compare(groups['independent'],'independent',name,cid,expected)
    for group in ('deployment','independent'):
        rs=[r for r in v.comparisons if r['corpus']==group]
        stats[group]['oracles']=[sum(r[k] for r in rs) for k in ('same_property','same_aggregate')]+[len(rs)]
    stats['aliases']=dict(Counter(str(p['syntax'])+' -> '+p['semantic'] for p in proofs
                        if p['syntax']!=p['semantic'] and p['corpus']=='deployment'))
    stats['runs'] = [v.latest(ROOT/folder).name for folder in (
        ('tmp/201before','tmp/201oldbefore') if pre else ('huawei_batch_results','tmp/201oldafter'))]
    (ROOT/'tmp'/('201_'+phase+'.json')).write_text(json.dumps(objects,ensure_ascii=False),encoding='utf8')
    (OUT/(phase.upper()+'.json')).write_text(json.dumps(stats,indent=2)+'\n',encoding='utf8')
    save('EVIDENCE_'+('BASELINE' if pre else 'VALIDATION')+'.csv',proofs)
    save('ORACLES_'+phase+'.csv',v.comparisons)
    print(stats['deployment'],stats['independent']['oracles'],stats['aliases'])
    if not pre:
        old=v.read(ROOT/'tmp/201_before.json')
        comparison=[]
        for key in sorted(set(old)|set(objects)):
            group,name,cid=key.split('|')
            for target in sorted(set(old.get(key,{})) | set(objects.get(key,{}))):
                before=old.get(key,{}).get(target,'-')
                after=objects.get(key,{}).get(target,'-')
                if before!=after:
                    cause={'MP-31':'Détail par association et VPN, au lieu du seul rôle',
                           'MP-38':'Famille IPv4 identifiée pour le chemin implicite',
                           'DP-04':'Retrait de LoopBack ou du lien hors périmètre ARP',
                           'CP-24':'Refus ciblé avant autorisation générale, exclusion de 511 routes'}.get(cid)
                    assert cause,(group,name,cid)
                    comparison.append(dict(corpus=group,file=name,control=cid,target=target,before=before,
                                           after=after,cause=cause))
        save('VERDICT_CHANGES.csv',comparison)
        print(Counter(r['control'] for r in comparison))
        print([r for r in v.comparisons if not r['same_property']])


if __name__=='__main__':
    assert sys.argv[1] in ('before','after')
    snapshot(sys.argv[1])
