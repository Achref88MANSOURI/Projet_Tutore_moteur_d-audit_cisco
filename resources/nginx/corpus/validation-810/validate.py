"""Validate generated lab configs only, with native nginx -t and optional Phase 3 mapping."""
import argparse,csv,json,subprocess,tempfile,sys,hashlib
from pathlib import Path
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
ROOT=Path(__file__).resolve().parent

def main():
    p=argparse.ArgumentParser();p.add_argument('--project',type=Path);p.add_argument('--backend',default='python-reference',choices=['python-reference','ttp']);a=p.parse_args()
    rows=list(csv.DictReader((ROOT/'manifest.csv').open(encoding='utf-8')))
    if a.project:
        sys.path.insert(0,str(a.project.resolve()));from nginx_proxy import normalize;from nginx_proxy.audit import audit_normalized
    version=subprocess.run(['nginx','-v'],capture_output=True,text=True).stderr.strip()
    with tempfile.TemporaryDirectory() as temp:
        t=Path(temp); (t/'certs').mkdir();(t/'logs').mkdir();(t/'cache').mkdir()
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(t/'certs/site.key'),'-out',str(t/'certs/site.pem'),'-days','1','-subj','/CN=lab.example.test'],capture_output=True,check=True)
        for name in ['ca.pem','client.pem']:(t/'certs'/name).write_bytes((t/'certs/site.pem').read_bytes())
        (t/'certs/client.key').write_bytes((t/'certs/site.key').read_bytes())
        def native(row):
            path=ROOT/'configs'/row['file']; assert hashlib.sha256(path.read_bytes()).hexdigest()==row['sha256']; text=path.read_text()
            # No arbitrary file validation. Only original generated fixtures, as checked by manifest.
            target=t/path.name; target.write_text('pid '+str(t/'nginx.pid')+';\n'+text.replace('user nginx;','user www-data;').replace('/etc/nginx/certs/',str(t/'certs')+'/').replace('/var/log/nginx/',str(t/'logs')+'/').replace('/var/cache/nginx/lab',str(t/'cache')))
            r=subprocess.run(['nginx','-t','-p',temp+'/', '-c',str(target)],capture_output=True,text=True,timeout=10)
            return r.returncode, r.stderr.replace(temp,'<lab>').strip()
        with ThreadPoolExecutor(max_workers=6) as pool: native_results=list(pool.map(native,rows))
    for row,(rc,err) in zip(rows,native_results):
        row['native_ok']=str(rc==0);row['native_message']=err
        if a.project:
            try:
                text=(ROOT/'configs'/row['file']).read_text();n=normalize({'/etc/nginx/nginx.conf':text},'/etc/nginx/nginx.conf',backend=a.backend,target_version='1.28.0',completeness='complete');report=audit_normalized(n,level=2);report=report.model_dump(mode='json') if hasattr(report,'model_dump') else report
                row.update(mapping='ok',facts=len(n.facts),unknown=len(n.unknown),diagnostics=len(n.diagnostics),**report['summary'])
            except Exception as e: row.update(mapping='error',mapping_error=type(e).__name__)
    fields=list(dict.fromkeys(k for r in rows for k in r));
    with (ROOT/'validation.csv').open('w',encoding='utf-8',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows(rows)
    result={'files':len(rows),'native_version':version,'native_pass':sum(r['native_ok']=='True' for r in rows),'native_fail':sum(r['native_ok']=='False' for r in rows),'mapping_backend':a.backend if a.project else None,'mapping_status':dict(Counter(r.get('mapping','not_run') for r in rows)),'files_with_unknowns':sum(int(r.get('unknown',0))>0 for r in rows),'files_with_all_review':sum(r.get('NEEDS_REVIEW')==40 for r in rows)}
    (ROOT/'validation_summary.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result,indent=2))
if __name__=='__main__':main()
