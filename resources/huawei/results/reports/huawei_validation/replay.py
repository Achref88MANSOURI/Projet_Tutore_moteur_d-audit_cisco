"""Replay original files locally. Writes redacted reports; never rewrites corpus."""
import csv
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from ipaddress import ip_address
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'routeur'))
from huawei.audit_v1 import analyze_configuration, evaluate_control, IMPLEMENTED
from huawei.audit_v1.catalogue import load_catalogue
from huawei.audit_v1.policy import policies_for
from huawei.normalize import normalize_huawei
from huawei.parser import parse_huawei
from huawei.privacy import Credentials
from huawei.ttp_engine import load_templates
from huawei.v1_facts import FactIndex, Unresolved
from huawei.v1_syntax import FORMS, PATTERNS, TOKEN, audit_template
from audit_cli import _report_html
from diagnostic_rules import AFFECTED, CAUSES, EXPECT_CAPTURE, LINKS, expected_value, grammar, unknown_cause

CORPUS = ROOT / 'test-huwei'
RELEASE = 'V800R023C00SPC500'
MODEL = 'NetEngine 8000 M14'
VERDICTS = ('PASS','FAIL','NOT_APPLICABLE','NOT_VERIFIABLE')
IP = re.compile(r'(?<![\w:])(?:\d{1,3}\.){3}\d{1,3}(?![\w:])|(?<![\w:])(?:[0-9a-f]{0,4}:){2,}[0-9a-f:]{0,39}(?![\w:])',re.I)
SENSITIVE = re.compile(r'\b(?:cipher|password|secret|community|pre-shared-key|authentication-key)\b', re.I)

def read(p):
    return p.read_text(encoding='utf-8-sig')

def csv_read(p):
    with p.open(encoding='utf-8-sig',newline='') as f:
        return list(csv.DictReader(f))

def emit(p, obj):
    p.write_text(json.dumps(obj,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')

def table(name, rows):
    assert rows, name
    with (OUT/name).open('w',encoding='utf-8-sig',newline='') as f:
        writer=csv.DictWriter(f,list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

class Mask:
    slots={'name','hostname','group','classifier','behavior','policy_name','read_view','write_view','notify_view','description','directory'}
    def __init__(self, text, parsed):
        self.credentials=Credentials(audit_v1=True)
        self.names={}
        self.addresses={}
        for line in text.splitlines():
            self.credentials.scan(line.strip().lstrip('~*').strip())
        for s in parsed.statements:
            for k,v in s.args.items():
                if k in self.slots and isinstance(v,str) and not v.isdecimal():
                    self.names.setdefault(v,f'<objet-{len(self.names)+1:02d}>')
    def text(self,s):
        if self.credentials.matches(s):
            return '<masqué>'
        def address(match):
            value=match[0]
            try:
                value=str(ip_address(value))
            except ValueError:
                pass
            return self.addresses.setdefault(value,f'<adresse-{len(self.addresses)+1:02d}>')
        s=IP.sub(address,s)
        for name, tag in sorted(self.names.items(),key=lambda v:-len(v[0])):
            s=re.sub(r'(?<![\w./:-])'+re.escape(name)+r'(?![\w./:-])',lambda _:tag,s,flags=re.I)
        return s
    def command(self,s):
        if SENSITIVE.search(s) and not re.search(r'authentication-mode password$|authentication-type password$|password min-length \d+$',s):
            return '<directive protégée>'
        return self.text(s)
    def data(self,v):
        if isinstance(v,str): return self.text(v)
        if isinstance(v,(tuple,list)):return [self.data(x) for x in v]
        if isinstance(v,dict):return {k:self.data(x) for k,x in v.items()}
        if self.credentials.matches(v):return '<masqué>'
        return v

def v1_patterns():
    out=defaultdict(list)
    for row in FORMS.strip().splitlines():
        key,view,form=row.split(' ',2)
        pattern=TOKEN.sub(lambda m:'(?:'+PATTERNS.get(m[2],m[2])+')' if m[2] else r'[^ ]+',form)
        out['v1_'+key].append(re.compile(pattern.replace(' ',r' +')))
    return out

def ancestry(lines):
    """Independent physical hierarchy for this #/indentation-only corpus."""
    stack=[]
    result={}
    for i,raw in enumerate(lines,1):
        s=raw.strip()
        if not s:continue
        indent=len(raw)-len(raw.lstrip())
        while stack and stack[-1][0]>=indent:stack.pop()
        if s not in ('#','return'):
            result[i]=tuple(x[1] for x in stack)
            stack.append((indent,i))
    return result

def oracle_candidates(config, lines, parsed, supplied):
    # Local explicit declarations are selected and interpreted using raw lines.
    raw=[s.strip() for s in lines]
    for check, yes, no in (
        ('MP-01','crypto weak-algorithm disable','undo crypto weak-algorithm disable'),
        ('MP-02','undo telnet server enable','telnet server enable'),
        ('MP-03','undo telnet ipv6 server enable','telnet ipv6 server enable'),
        ('MP-08','undo ftp server','ftp server enable'),
    ):
        if (yes in raw) != (no in raw):
            token=yes if yes in raw else no
            yield check, 'PASS' if token==yes else 'FAIL', [raw.index(token)+1], 'Déclaration explicite et critère fixe de la fiche.'
    vty={i for i,x in enumerate(lines,1) if re.fullmatch(r'user-interface vty \d+ \d+',x)}
    protocols=[(i,m[1]) for i,x in enumerate(lines,1) if (m:=re.fullmatch(r' +protocol inbound (ssh|telnet|all)',x))
               and ancestry(lines)[i][-1:] and ancestry(lines)[i][-1] in vty]
    if vty and vty=={ancestry(lines)[i][-1] for i,_ in protocols}:
        yield 'MP-05','PASS' if all(v=='ssh' for _,v in protocols) else 'FAIL',[i for i,_ in protocols], 'Protocoles de tous les blocs VTY déclarés, sur le périmètre local seulement.'
    groups=[(i,m[1]) for i,x in enumerate(raw,1) if (m:=re.match(r'snmp-agent group v3 \S+ (privacy|authentication|noauthentication)(?: |$)',x))]
    if groups:
        yield 'MP-14','PASS' if all(v=='privacy' for _,v in groups) else 'FAIL',[i for i,_ in groups], 'Niveau explicite de tous les groupes v3 déclarés.'
    if config=='CFG-02':
        yield 'MP-07','FAIL',[38],'Le délai VTY explicite dépasse le plafond de laboratoire fourni. Les cibles testées sont les VTY déclarées.'
    if config in ('CFG-01','CFG-03','CFG-04','CFG-05'):
        # The fixture policy gives an interface name, even when ALL is configured.
        if supplied.get('ssh_source_interface'):
            found=[(i,x) for i,x in enumerate(raw,1) if x.startswith(('ssh server-source -i ','ssh server-source all-interface'))]
            if len(found)==1:
                i,x=found[0]
                match=x.removeprefix('ssh server-source -i ').replace(' ','').casefold()
                yield 'MP-27','PASS' if match==supplied['ssh_source_interface'].replace(' ','').casefold() else 'FAIL',[i],'Interface attendue fournie par la politique locale et liaison positive explicite.'
    if config=='CFG-09':
        for check,line,field in (('CP-25',27,'trusted_acl'),('CP-26',28,'blacklist_acl'),('CP-27',29,'flow_acl')):
            acl=int(raw[line-1].split()[-1])
            declared=any(x==f'acl number {acl}' and j+1<len(raw) and raw[j+1].startswith('rule ') for j,x in enumerate(raw))
            if declared and type(supplied.get(field)) is int:
                yield check,'PASS' if acl==supplied[field] else 'FAIL',[line],'Identité de politique, liaison ACL locale et attente explicitement fournies.'

def diagnostic_policy(config, plain, device, lines):
    """Explicit transformations of a small set of supplied lab parameters."""
    controls={}
    def put(check,target,params):
        controls.setdefault(check,[]).append({'target':{'device_id':device,**target},'scope':'applies','parameters':params})
    if config=='CFG-02':
        for line in lines:
            m=re.fullmatch(r'user-interface vty (\d+) (\d+)',line)
            if m:
                for i in range(int(m[1]),int(m[2])+1):
                    put('MP-07',{'type_ligne':'vty','index_ligne':i},{'max_idle_seconds':60*plain['vty_max_idle_minutes']})
    if plain.get('ssh_source_interface'):
        put('MP-27',{}, {'expected_interface':plain['ssh_source_interface']})
    if config=='CFG-09':
        for check,field in [('CP-25','trusted_acl'),('CP-26','blacklist_acl'),('CP-27','flow_acl')]:
            target={'id_politique_cpu':str(plain['cpu_policy_id'])}
            if check=='CP-27':target['numéro_flux']=1  # explicit flow index from CFG-09:29
            put(check,target,{'expected_binding':plain[field]})
    return {'profile_version':'1.0','controls':controls}

def main():
    catalogue,schemas,commands=load_catalogue()
    control_map={c['control_id']:c for c in catalogue}
    all_ids=set(control_map)
    assert all_ids==IMPLEMENTED
    sig_map={}
    migration=ROOT/'routeur/docs/huawei/v1/HUAWEI_CONTROL_COVERAGE.csv'
    for row in csv_read(migration):sig_map.update(json.loads(row['current_signatures']))
    source_template={k:v['template'] for k,v in load_templates()[0].items()}
    source_template.update({k:'huawei/v1_syntax.py (TTP généré)' for k in audit_template()[0]})
    patterns=v1_patterns()
    grammar_map={c['command_id']:grammar(c['syntax']) for c in commands}
    directives=defaultdict(list)
    for c in commands:
        for sig in sig_map[c['command_id']].split('/'):directives[sig].append(c)
    traces={(r['config'],int(r['line'])):r for p in CORPUS.rglob('COMMAND_TRACEABILITY.csv') for r in csv_read(p)}
    corpus_rows,pg,ng,ag,comp,local,rows=[],[],[],[],[],[],[]
    roots=defaultdict(list)
    parse_counts,normal_counts,metrics=Counter(),Counter(),Counter()
    present,extracted=defaultdict(set),defaultdict(set)
    seen_controls,proper_controls,qualified_check=defaultdict(set),defaultdict(set),defaultdict(set)
    verified_probe=defaultdict(set)
    bad_by=defaultdict(set); contexts_by=Counter(); raw_hash={}
    topology=[]

    def impacted(cause):
        spec=AFFECTED.get(cause,'')
        if spec=='ALL':return sorted(all_ids)
        if spec=='CORE-B':return sorted(schemas)
        return spec.split()

    def issue(dest,key,cfg,line,command,expected,actual,template='',controls=None,confidence='confirmé'):
        if controls is None:controls=impacted(key)
        category,priority,description,source,fix=CAUSES[key]
        item=dict(id=f'{key}-{cfg}-{line}-{len(roots[key])+1:03}',cause_id=key,categorie=category,
                  criticite=priority,configuration=cfg,ligne_ou_bloc=line,commande_ou_donnee=command,
                  attendu=expected,observe=actual,cause_racine=description,fichiers_source=source,
                  template=template,controles=' '.join(controls),correction=fix,confiance=confidence)
        roots[key].append(item)
        dest.append(item)
        for c in controls:bad_by[c].add(key)

    for path in sorted(CORPUS.rglob('*.cfg'),key=lambda x:x.name):
        cfg=path.stem
        text=read(path); lines=text.splitlines(); parents=ancestry(lines)
        raw_hash[str(path.relative_to(ROOT))]=hashlib.sha256(path.read_bytes()).hexdigest()
        oracle=next(path.parent.parent.joinpath('expected_results').glob(cfg+'.json'))
        data=json.loads(read(oracle)); supplied=data['policy_parameters']
        output=OUT/'results'/cfg;output.mkdir(parents=True,exist_ok=True)
        strict=analyze_configuration(text,declared_complete=data['snapshot_complete'],policy=None)
        # Public replay is the authoritative audit. Explicit target-only replay
        # isolates absence of the source independently from unknown hardware.
        target=analyze_configuration(text,platform=MODEL,release=RELEASE,
                                     declared_complete=False,policy=None)
        parsed=parse_huawei(text,audit_v1=True)
        normalized=normalize_huawei(parsed,audit_v1=True)
        mask=Mask(text,parsed)
        assert normalized.model_dump(mode='json')==strict.normalized, cfg
        # Hypothetical normalization to expose local candidate and join mechanics.
        conditional_parsed=parse_huawei(text,platform=MODEL,release=RELEASE,
                                        export_kind='include-default',audit_v1=True)
        conditional=normalize_huawei(conditional_parsed,audit_v1=True)
        qualified_gate=target.audit.source['qualification_issue']
        assert target.audit.counts==strict.audit.counts
        index=FactIndex(conditional)
        facts_by_line=defaultdict(list)
        for fact in normalized.facts:
            for line in fact.lines:facts_by_line[line].append(fact)
        byline={s.line:s for s in parsed.statements}
        pcount=Counter()
        parse_notes=[]
        cfg_controls=set()
        for s in parsed.statements:
            if s.status in ('metadata','structure'):continue
            raw=lines[s.line-1].strip()
            tr=traces.get((cfg,s.line))
            if not tr or tr['command'].strip()!=raw:
                metrics['trace_mismatches']+=1
            context=byline[s.parents[-1]].command if s.parents else 'root'
            context=context or 'opaque'
            contexts_by[context]+=1
            candidates=directives[s.command].copy()
            if re.match(r'info-center loghost (?:\d+\.){3}\d+(?: |$)',raw):
                candidates.extend(c for c in commands if c['syntax']=='info-center loghost <ipv4> [ <options> ]')
            hits={}
            for c in candidates:
                if not grammar_map[c['command_id']].fullmatch(' '+raw):continue
                view=c['cli_context']
                if 'ipv4-family multicast' in view and context!='v1_bgp_multicast':continue
                if 'ipv4-family unicast' in view and (context!='bgp_family' or byline[s.parents[-1]].args.get('family')!='unicast'):continue
                if c['syntax']=='ipv6 nd { na | ns | ra | rs } anti-attack rate-limit <limite>' and (view=='système')!=(context=='root'):continue
                hits[c['command_id']]=c
            ctrl=sorted({i for c in hits.values() for i in c['controls']})
            for c in hits.values():
                present[c['command_id']].add(cfg)
                for i in c['controls']:seen_controls[i].add(cfg)
            cfg_controls.update(ctrl)
            if s.parents!=parents.get(s.line,()):
                pcount['context_error']+=1
                issue(pg,'SCOPE',cfg,s.line,mask.command(raw),str(parents.get(s.line,())),
                      str(s.parents),source_template.get(s.command,''),controls=ctrl)
            if s.status!='recognized':
                pcount[s.status]+=1
                key=unknown_cause(raw,context)
                template,expected=EXPECT_CAPTURE.get(key,('','Extraire la forme et sa vue si qualifiées pour R023.'))
                issue(pg,key,cfg,s.line,mask.command(raw),expected,
                      f'{s.status.upper()} dans la vue {context}',template,controls=sorted(set(ctrl+impacted(key))))
                normal_counts['missing_directives']+=1
                continue
            if s.command in patterns and not any(p.fullmatch(raw) for p in patterns[s.command]):
                pcount['incorrect']+=1
                key='REX'
                issue(pg,key,cfg,s.line,mask.command(raw),'Rejeter cette valeur hors du domaine du groupe TTP V1',
                      f'{s.command} {mask.data(s.args)}',source_template.get(s.command,''),controls=impacted(key))
                normal_counts['incorrect_directives']+=1
                issue(ng,key,cfg,s.line,mask.command(raw),'Aucun fait qualifié sous cette clé',str(mask.data(s.args)),controls=impacted(key))
                continue
            pcount['lexical_context_ok']+=1
            for c in hits.values():
                extracted[c['command_id']].add(cfg)
            # Provenance and value retention are checked from the physical row.
            fs=[f for f in facts_by_line[s.line] if not f.key.endswith('_reference')]
            wanted=expected_value(raw,s.command)
            if wanted:
                normal_counts['measured_value_checks']+=1
                key,value=wanted
                matched=[f for f in fs if f.key==key and f.scope==s.parents
                         and ((isinstance(f.value,dict) and all(type(f.value.get(k)) is type(v) and f.value[k]==v
                               for k,v in value.items())) if isinstance(value,dict)
                               else type(f.value) is type(value) and f.value==value)]
                normal_counts['measured_values_ok' if matched else 'measured_values_incorrect']+=1
                if not matched:
                    issue(ng,'VALUE',cfg,s.line,mask.command(raw),str(mask.data(value)),
                          str(mask.data([f.value for f in fs])),source_template.get(s.command,''),controls=ctrl)
            if not fs:
                normal_counts['missing_directives']+=1
                issue(ng,'CAND',cfg,s.line,mask.command(raw),'Fait normalisé avec provenance','Aucun fait',controls=ctrl)
            elif not any(f.scope==s.parents for f in fs):
                normal_counts['incorrect_directives']+=1
                issue(ng,'CAND',cfg,s.line,mask.command(raw),'Même vue que la déclaration','Aucune portée identique',controls=ctrl)
            else:
                normal_counts['traceable_directives']+=1
            for c in hits.values():
                for i in c['controls']:
                    if fs and any(f.scope==s.parents for f in fs):proper_controls[i].add(cfg)
            parse_notes.append(dict(line=s.line, command=mask.command(raw), signature=s.command,
                                    controls=ctrl, context=context, corpus_trace=tr is not None))
        parse_counts.update(pcount)
        strict_refs=[f for f in normalized.facts if f.key.endswith('_reference')]
        normal_counts['reference_facts_workflow']+=len(strict_refs)
        normal_counts['unresolved_reference_facts_workflow']+=sum(f.state!='declared' for f in strict_refs)
        for fact in conditional.facts:
            if fact.key.endswith('_reference'):
                normal_counts['reference_facts']+=1
                if fact.state!='declared':
                    normal_counts['unresolved_reference_facts']+=1
                    key='VLAN' if any(q in fact.key for q in ('vlan','trunk')) else 'CAND'
                    issue(ng,key,cfg,fact.lines[0],fact.key,'Référence locale unique vers un objet déclaré',
                          f'{fact.state}; lignes {list(fact.lines)}',controls=impacted(key))
        for fact in conditional.facts:
            if fact.state=='unresolved' and fact.key in ('acl_bare','traffic_policy','ospf_router_id','bgp_router_id'):
                normal_counts['unresolved_candidates']+=1
                key='ACL' if fact.key=='acl_bare' else 'PATH' if fact.key=='traffic_policy' else 'CAND'
                issue(ng,key,cfg,fact.lines[0],mask.command(lines[fact.lines[0]-1].strip()),
                      'Déclaration conservée, qualification à établir',f'{fact.key} {fact.state}',controls=impacted(key),
                      confidence='confirmé pour le code; qualification R023 à arbitrer')
        issue(ag,'SRC',cfg,'capture','Snapshot partiel, synthétique','Garde source indéterminée',strict.audit.source['qualification_issue'])
        issue(ag,'GATE',cfg,'capture','Projection de la qualification source','Raison détaillée et contrôles isolables si qualifiés',
              f'Source réelle: {strict.audit.source["qualification_issue"]}; cible renseignée: {qualified_gate}; 69 comparateurs bloqués')
        if supplied:
            test_control=control_map['MP-07']
            rejected=policies_for(supplied,'non-applicable',test_control,schemas['MP-07'])
            assert rejected[0][2]=='POLICY_MISSING_OR_INVALID'
        issue(ag,'POL',cfg,'profils','Oracle local associé','Profil moteur 1.0 approuvé',
              'Paramètres locaux incompatibles' if supplied else 'Aucun paramètre local',controls=sorted(schemas))
        issue(ag,'ORA',cfg,'oracles','Prédicats locaux','Oracle V1 avec identifiant et portée',
              f'{len(data["expected_results"])} prédicats locaux; aucun oracle V1 fourni')
        result_by={r.check_id:r for r in strict.audit.findings}
        assert set(result_by)==all_ids and len(result_by)==69
        for check in sorted(all_ids):
            f=result_by[check]
            for c in f.objects: assert all(0<l<=len(lines) for l in c.lines)
            metrics['findings_with_references']+=bool(f.references)
            metrics['findings_with_remediation']+=bool(f.recommendation)
            metrics['findings_with_capture_proof']+=any(o.lines for o in f.objects)
            metrics['findings_with_policy_proof']+=any(o.policy_source for o in f.objects)
            # Catalogue has a source/quality gate in each of the 69 sheets.
            assert len(control_map[check]['not_verifiable_conditions'])>0 and data['snapshot_complete'] is False
            expected='NOT_VERIFIABLE'
            if f.status==expected:qualified_check[check].add(cfg)
            comp.append(dict(configuration=cfg,mode='WORKFLOW_SOURCE',controle=check,predicat_local='',
                             attendu=expected,obtenu=f.status,comparable='oui',accord='oui' if f.status==expected else 'non',
                             lignes='',motif='Snapshot déclaré partiel et origine non qualifiée selon le catalogue'))
        for oracle_row in data['expected_results']:
            evidence=oracle_row.get('evidence',[])
            nums=[e['line'] for e in evidence]
            verdict=oracle_row['expected']
            mapped=LINKS.get(oracle_row['local_predicate_id'],'')
            mismatch=sum(1 for e in evidence if not 0<e['line']<=len(lines) or lines[e['line']-1].strip()!=e['command'].strip())
            metrics['oracle_evidence_line_mismatches']+=mismatch
            metrics['oracle_evidence_lines']+=len(evidence)
            local.append(dict(configuration=cfg,mode='ORACLE_LOCAL',controle=mapped,
                         predicat_local=oracle_row['local_predicate_id'],attendu=verdict,
                         obtenu=' '.join(f'{i}={result_by[i].status}' for i in mapped.split()),
                         comparable='non',accord='',lignes=' '.join(map(str,nums)),
                         motif=f'Prédicat hors oracle V1; {mismatch} témoins ligne/texte discordants'))
        device=next((x.removeprefix('sysname ') for x in lines if x.startswith('sysname ')),None)
        profile=diagnostic_policy(cfg,supplied,device,lines)
        spot=[]
        for check,expected,lins,why in oracle_candidates(cfg,lines,parsed,supplied):
            checks=evaluate_control(index,control_map[check],schemas.get(check),device,profile,None)
            seen={x.status for x in checks}
            verdict=next(v for v in ('FAIL','NOT_VERIFIABLE','PASS','NOT_APPLICABLE') if v in seen)
            if expected==verdict:verified_probe[check].add((cfg,verdict))
            row=dict(configuration=cfg,mode='SONDE_LOCALE_SANS_QUALIFICATION',controle=check,predicat_local='',
                     attendu=expected,obtenu=verdict,comparable='oui',accord='oui' if expected==verdict else 'non',
                     lignes=' '.join(map(str,lins)),motif=why)
            comp.append(row);spot.append(row | {'objects':mask.data([x.model_dump(mode='json') for x in checks])})
        for fact in conditional.facts:
            if fact.key not in ('v1_ospf_export','v1_bgp_export','v1_traffic_in'):continue
            index.lines.clear()
            check={'v1_ospf_export':'CP-23','v1_bgp_export':'CP-24','v1_traffic_in':'DP-03'}[fact.key]
            key='PATH' if check=='DP-03' else 'ACL'
            try:
                result=index.traffic_path(fact.scope) if key=='PATH' else index.acl(fact.value['id'],'basic')
                actual=f'résolu; lignes {sorted(index.lines)}'
            except Unresolved as exc:
                actual=f'{exc}; lignes {sorted(index.lines)}'
                issue(ag,key,cfg,fact.lines[0], mask.command(lines[fact.lines[0]-1].strip()),
                      'Résolution si définition et sous-ensemble qualifiés',actual,controls=[check])
            topology.append(dict(configuration=cfg,controle=check,ligne=fact.lines[0],resultat=actual))
        emit(output/'parsing.json',mask.data(parsed.model_dump(mode='json')) | {'source_trace':parse_notes})
        emit(output/'normalized.json',mask.data(normalized.model_dump(mode='json')) | {
             'sonde_hypothetique':{'statut':'conditionnelle, paramètres cible et type fournis en mémoire; aucune attestation',
              'facts':mask.data(conditional.model_dump(mode='json')['facts']), 'issues':conditional.issues,
              'coverage':conditional.coverage}})
        emit(output/'audit_results.json',mask.data(strict.audit.model_dump(mode='json')) | {
             'rejeu_cible_hypothetique':target.audit.source,'sondes_locales':spot})
        html=_report_html(cfg,mask.data(strict.normalized),mask.data(strict.audit.model_dump(mode='json')))
        assert html.count('data-check-id=')==len(catalogue)
        metrics['rapports_html_rendus']+=1
        case_gaps=[r for r in pg+ng+ag if r['configuration']==cfg]
        gaps=Counter(r['cause_id'] for r in case_gaps)
        (output/'diagnostic.md').write_text(
            f'# {cfg}\n\n{data["scenario"]}\n\n{len(lines)} lignes et {sum(v for k,v in pcount.items() if k!="context_error")} directives. '
            f'Qualification réelle `{strict.audit.source["qualification_issue"]}`. Cible hypothétique `{qualified_gate}`.\n\n'
            f'**69 sorties, aucun comparateur dans le workflow qualifié.** Le JSON inclut {len(spot)} sondes locales conditionnelles.\n\n'
            f'Vues principales {", ".join(sorted({(byline[s.parents[-1]].command or "opaque") for s in parsed.statements if s.parents}))}.\n\n'
            'Occurrences par cause dans les registres, conséquences comprises.\n\n'
            +''.join(f'- `{key}` · {gaps[key]} · {CAUSES[key][2]}\n' for key in sorted(gaps))
            +'\n[Parsing](../../PARSING_GAPS.csv) · [Normalisation](../../NORMALIZATION_GAPS.csv) · [Audit](../../AUDIT_GAPS.csv)\n',
            encoding='utf-8')
        corpus_rows.append(dict(configuration=cfg,chemin=str(path.relative_to(ROOT)),lignes=len(lines),
            type_capture='synthétique reconstruite partielle',modele_declare='',release_observee=parsed.observed_release or '',
            release_cible=data['target_release'],echo_include_default=parsed.capture_echo_seen,terminateur=parsed.terminator_seen,
            scenario=data['scenario'],directives=sum(v for k,v in pcount.items() if k!='context_error'),
            reconnues_fideles=pcount['lexical_context_ok'],reconnues_incorrectes=pcount['incorrect'],
            non_reconnues=pcount['unknown'],contextes=' '.join(sorted({byline[s.parents[-1]].command or 'opaque' for s in parsed.statements if s.parents})),
            controles_potentiels=' '.join(sorted(cfg_controls)),predicats_locaux=len(data['expected_results']),
            politique='proposition locale' if supplied else 'absente',statut='termine',
            sha256=raw_hash[str(path.relative_to(ROOT))]))
    for c in catalogue:
        k=c['control_id']
        direct={x['command_id'] for x in c['cli_commands']}
        dependencies={x['command_id'] for x in c['dependencies']['relations']}
        has_direct=set().union(*(present[x] for x in direct))
        hits={cfg for cfg in has_direct if all(any(cfg in present[alt] for alt in dependencies
              if cmd_by_id(alt,commands)['family']==cmd_by_id(dep,commands)['family']) for dep in dependencies)}
        probes=verified_probe[k]
        root=' '.join(sorted(bad_by[k]))
        rows.append(dict(controle=k,plan=c['security_plane'],classe=c['core_classification'],implemente=k in IMPLEMENTED,
            workflows_emis=15,comparateurs_workflow_executés=0,cas_qualification_verifies=len(qualified_check[k]),
            configurations_directive_principale=' '.join(sorted(has_direct)),
            configurations_dependances_tracees=' '.join(sorted(hits)),
            controles_couverts_par_corpus='partiel' if has_direct else 'non',
            parsing='traces présentes' if proper_controls[k] else 'sans preuve dans ce corpus',
            normalisation='provenance vérifiée' if proper_controls[k] else 'sans preuve dans ce corpus',
            pass_valide=False,fail_valide=False,not_applicable_valide=False,not_verifiable_source_verifie=bool(qualified_check[k]),
            sondes_pass=sum(v=='PASS' for cfg,v in probes),sondes_fail=sum(v=='FAIL' for cfg,v in probes),
            scenarios_conditionnels_verifies=len(probes),anomalies=root,
            besoins='Capture qualifiée; oracle V1 par objet; '+('profil V1 par cible' if k in schemas else 'inventaire structurel complet')))
    table('CORPUS_INVENTORY.csv',corpus_rows)
    table('PARSING_GAPS.csv',pg)
    table('NORMALIZATION_GAPS.csv',ng)
    table('AUDIT_GAPS.csv',ag)
    table('EXPECTED_VS_ACTUAL.csv',comp+local)
    table('CONTROL_COVERAGE_MATRIX.csv',rows)
    table('ROOT_CAUSE_ANALYSIS.csv',[dict(cause_id=k,categorie=CAUSES[k][0],criticite=CAUSES[k][1],
         description=CAUSES[k][2],configurations=' '.join(sorted({x['configuration'] for x in g})),
         occurrences=len(g),preuves=' '.join(x['id'] for x in g),
         cause_racine=CAUSES[k][3],controles=' '.join(sorted({c for x in g for c in x['controles'].split()})),
         correction=CAUSES[k][4],confiance='confirmé dans les limites indiquées dans les écarts')
         for k,g in sorted(roots.items())])
    # All supplied files are inventoried without copying contents. Source
    # inventory records about external files remain documentary metadata.
    input_inventory=[]
    for p in sorted(CORPUS.rglob('*')):
        if p.is_file():
            input_inventory.append(dict(path=str(p.relative_to(ROOT)),size=p.stat().st_size,
                                  sha256=hashlib.sha256(p.read_bytes()).hexdigest(),
                                  records=(len(csv_read(p)) if p.suffix=='.csv' else
                                           len(read(p).splitlines()))))
    groups={mode:Counter({'comparable':sum(r['comparable']=='oui' for r in items),'accord':sum(r['accord']=='oui' for r in items),
                         'ecart':sum(r['accord']=='non' for r in items),'non_validables':sum(r['comparable']=='non' for r in items)})
            for mode in sorted({r['mode'] for r in comp+local}) for items in [[r for r in comp+local if r['mode']==mode]]}
    stats=dict(corpus=dict(disponibles=len(corpus_rows),testees=len(corpus_rows),reussies=len(corpus_rows),interrompues=0,
                           fichiers=len(input_inventory),lignes=sum(r['lignes'] for r in corpus_rows)),
        parsing=dict(parse_counts, directives=sum(r['directives'] for r in corpus_rows),trace_rows=len(traces),
                     comparaisons_contextes=sum(r['directives'] for r in corpus_rows),erreurs_contexte=parse_counts['context_error'],
                     partiellement_extraites=0,
                     couples_catalogue_presents=sum(bool(x) for x in present.values()),
                     couples_extraits=sum(bool(x) for x in extracted.values()),couples_catalogue_total=len(commands)),
        normalisation=dict(normal_counts),audit=dict(workflow_evaluations=len(catalogue)*len(corpus_rows),
            verdicts={v:sum(r['obtenu']==v for r in comp if r['mode']=='WORKFLOW_SOURCE') for v in VERDICTS},
            comparateurs_executés=0,resultats_par_mode=groups,metriques=metrics),
        couverture=dict(controles=len(rows),sorties=len(rows),couverture_directionnelle=sum(bool(r['configurations_directive_principale']) for r in rows),
            sans_directive_principale=sum(not r['configurations_directive_principale'] for r in rows),
            verdicts_substantiels_workflow_verifies=0,qualification_source_verifiee=len(qualified_check),
            controles_sondes_verifies=len([v for v in verified_probe.values() if v]),
            controles_sondes_multiscenarios=sum(len(v)>1 for v in verified_probe.values()),
            controles_sondes_plusieurs_verdicts=sum(len({v for _,v in vx})>1 for vx in verified_probe.values()),
            controles_touches=len(bad_by),
            controles_touches_techniques=sum(bool(v-{'SRC','GATE','POL','ORA'}) for v in bad_by.values())),
        anomalies=dict(causes_distinctes=len(roots),lignes_par_registre=dict(parsing=len(pg),normalisation=len(ng),audit=len(ag)),
            categories=dict.fromkeys(('INPUT','PREPROCESSING','PARSING','NORMALIZATION','REFERENCE_RESOLUTION','POLICY','AUDIT_LOGIC','APPLICABILITY','AGGREGATION','CATALOG','INTEGRATION','UNKNOWN'),0)
            | dict(Counter(CAUSES[k][0] for k in roots)),
            occurrences_par_cause={k:len(v) for k,v in sorted(roots.items())}),
        sondes_references=topology, fichiers_source=input_inventory, vues=dict(contexts_by),
        couples_catalogue=[dict(id=c['command_id'],vues=c['cli_context'],syntaxe=c['syntax'],
            configurations_presente=sorted(present[c['command_id']]),configurations_extraite=sorted(extracted[c['command_id']]))
            for c in commands])
    emit(OUT/'STATISTICS.json',stats)
    print(json.dumps({k:stats[k] for k in ('corpus','parsing','normalisation','audit','couverture','anomalies')},ensure_ascii=False))

def cmd_by_id(key, rows):
    return next(r for r in rows if r['command_id']==key)

if __name__=='__main__':
    main()
