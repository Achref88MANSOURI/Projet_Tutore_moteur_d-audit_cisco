"""Compare saved lab campaigns by unchanged fixture and CIS control."""
import csv
import hashlib
import json
from pathlib import Path
import sys

BASE = Path(__file__).resolve().parents[1]

REASONS = {
    '2.5.4':'Capture et héritage propres aux en-têtes gRPC',
    '3.1':'Format actif connu incomplet ou critère de composition entièrement vérifié',
    '3.4':'Capture des en-têtes gRPC et distinction entre transmission et confiance',
    '4.1.1':'Redirection déductible, route directe ou absence prouvée de listener clair',
    '4.1.2':'Paire attendue sur TLS actif et applicabilité explicite du rejet ou de la terminaison',
    '4.1.4':'Protocoles par liaison et absence de TLS distinguée de la non-applicabilité',
    '4.1.5':'Critère CIS des protocoles entrants, préférence serveur distincte et topologie explicite',
    '4.1.6':'TLS 1.3 sur toutes les liaisons qualifiées requis pour NA',
    '4.1.7':'Paramètres OCSP et applicabilité limitée au serveur TLS qui présente un certificat',
    '4.1.8':'HSTS effectif et applicabilité TLS explicite',
    '4.1.9':'Liaison claire ou paire client manquante établie aussi pour gRPC',
    '4.1.10':'Vérification ou CA et nom requis aussi sur gRPC',
    '4.1.11':'Critère statique des tickets et applicabilité TLS explicite',
    '5.1.2':'Sous-ensemble limit_except démontrable, preuves métier et réponse toujours distinctes',
    '5.2.1':'Déclarations explicites exigées et portée des délais de lecture avant sélection',
    '5.2.3':'Tampons qualifiés pour les virtual hosts partageant un listener',
    '5.2.4':'Dry-run qualifié uniquement si une limite est configurée',
    '5.2.5':'Dry-run qualifié uniquement si une limite est configurée',
}


def read_results(directory):
    with (directory/'results.csv').open(encoding='utf-8-sig', newline='') as stream:
        rows = list(csv.DictReader(stream))
    return {row['file']:row for row in rows}


def write(path, rows):
    if not rows:
        raise ValueError('Expected campaign data')
    with path.open('w', encoding='utf-8', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def load(path):
    return json.loads(path.read_text(encoding='utf-8'))


def check_oracle(entry, report):
    """Check independent expectations for the manifest's controlled scenarios."""
    rows = {r['id']:r for r in report}
    transport = entry['transport']
    if entry['logging'] in {'combined','detailed'}:
        assert rows['3.1']['status']==('FAIL' if entry['logging']=='combined' else 'PASS')
    else:
        assert rows['3.1']['status']=='NEEDS_REVIEW'
    if transport!='http':
        assert rows['4.1.1']['status']==('PASS' if transport=='redirect_tls' else 'NOT_APPLICABLE')
        expected = 'PASS' if entry['security']=='strict' else 'FAIL'
        assert rows['4.1.5']['status']==expected
        assert rows['4.1.8']['status']=='FAIL'  # absent, or missing includeSubDomains
        assert rows['4.1.11']['status']==('FAIL' if entry['security']=='strict' else 'PASS')
    else:
        assert all(rows[id]['status']=='NEEDS_REVIEW' for id in ('4.1.2','4.1.5','4.1.7','4.1.8','4.1.11'))
        assert rows['4.1.6']['status']=='NEEDS_REVIEW'
        if entry['family']!='upstream_tls':
            assert rows['4.1.4']['status']=='FAIL'
    if entry['family']=='grpc':
        assert all(rows[id]['status']=='FAIL' for id in ('2.5.4','3.4','4.1.9','4.1.10'))


def main(corpus, before, after):
    out = BASE/'docs/phase4e'
    old, new = read_results(before), read_results(after)
    with (corpus/'manifest.csv').open(encoding='utf-8-sig', newline='') as stream:
        manifest = {row['file']:row for row in csv.DictReader(stream)}
    assert len(old)==810 and old.keys()==new.keys()==manifest.keys()
    data, transitions = [], []
    for name in sorted(old):
        digest = manifest[name]['sha256']
        assert hashlib.sha256((corpus/'configs'/name).read_bytes()).hexdigest()==digest
        row = {'file':name,'family':old[name]['family'],'sha256':digest}
        for label, records in (('before',old), ('after',new)):
            row.update({label+'_'+key:records[name][key] for key in
                        ('status','facts','unknown','diagnostics','parity','PASS','FAIL','NEEDS_REVIEW','NOT_APPLICABLE')})
        data.append(row)
        audit_name = Path(name).with_suffix('.json')
        old_config, new_config = [load(p/'normalized'/audit_name) for p in (before,after)]
        assert old_config['facts']==new_config['facts'], name
        a, b = [load(p/'audit'/audit_name)['controls'] for p in (before,after)]
        assert [x['id'] for x in a]==[x['id'] for x in b] and len(a)==40
        check_oracle(manifest[name], b)
        for previous, current in zip(a,b):
            for layer in ('status','static_status'):
                if previous[layer]==current[layer]:
                    continue
                control = current['id']
                messages = sorted({f['message'] for f in current['findings']})
                transitions.append({
                    'file':name,'family':row['family'],'cis_id':control,'layer':layer,
                    'before':previous[layer],'after':current[layer],
                    'explanation':REASONS[control],
                    'findings':' | '.join(messages),
                })
    write(out/'BEFORE_AFTER_RESULTS.csv',data)
    write(out/'VERDICT_TRANSITIONS.csv',transitions)
    print(f'{len(data)} configurations et {len(transitions)} transitions comparées.')


if __name__=='__main__':
    main(*(Path(value) for value in sys.argv[1:]))
