"""Collect public GitHub source configurations locally, using authenticated gh CLI.
No execution, no upload, no modification to GitHub. Raw sources require review before use.
"""
import argparse, base64, csv, hashlib, json, subprocess, time
from pathlib import Path

QUERIES=['proxy_pass filename:nginx.conf','proxy_pass extension:conf','proxy_pass filename:default.conf','proxy_pass filename:proxy.conf','proxy_pass filename:reverse-proxy.conf','grpc_pass extension:conf','proxy_ssl_verify extension:conf','proxy_cache extension:conf','proxy_set_header Upgrade extension:conf','upstream extension:conf']
PERMISSIVE={'MIT','Apache-2.0','BSD-2-Clause','BSD-3-Clause','ISC','0BSD','Unlicense'}

def api(path, **params):
    cmd=['gh','api','--method','GET',path]
    for key,val in params.items(): cmd+=['-f',f'{key}={val}']
    r=subprocess.run(cmd,check=True,capture_output=True,text=True,timeout=60)
    return json.loads(r.stdout)

def main():
    p=argparse.ArgumentParser();p.add_argument('--target',type=int,default=810);p.add_argument('--output',type=Path,default=Path('public_unreviewed'));a=p.parse_args()
    if a.target<1: p.error('target must be positive')
    a.output.mkdir(parents=True,exist_ok=False);raw=a.output/'raw';raw.mkdir();seen=set();repos={};rows=[];errors=0
    with (a.output/'manifest.csv').open('w',encoding='utf-8',newline='') as f:
        w=csv.DictWriter(f,fieldnames=['file','repository','path','url','blob_sha','sha256','license','version','classification']);w.writeheader()
        for query in QUERIES:
            if len(rows)>=a.target:break
            for page in range(1,11):
                if len(rows)>=a.target:break
                try: batch=api('search/code',q=query,per_page=100,page=page).get('items',[])
                except (subprocess.SubprocessError,ValueError):errors+=1;break
                if not batch:break
                for item in batch:
                    if len(rows)>=a.target:break
                    repo=item['repository'];name=repo['full_name'];sha=item['sha']
                    if repo.get('private') is not False or sha in seen:continue
                    seen.add(sha)
                    try:
                        if name not in repos:
                            info=api('repos/'+name);repos[name]=(info.get('license') or {}).get('spdx_id') if not info.get('private') else None
                        if repos[name] not in PERMISSIVE:continue
                        blob=api(f'repos/{name}/git/blobs/{sha}')
                        if blob.get('encoding')!='base64' or blob.get('size',0)>250000:continue
                        data=base64.b64decode(blob['content']);text=data.decode('utf-8-sig')
                        if not ('proxy_pass' in text or 'grpc_pass' in text) or '\x00' in text:continue
                        # Exclude obvious template files; remaining files may still be fragments or templates.
                        if any(x in text for x in ('{{','{%','<%','-----BEGIN PRIVATE KEY-----','-----BEGIN RSA PRIVATE KEY-----')):continue
                        digest=hashlib.sha256(data).hexdigest();filename=f'{len(rows)+1:04d}_{digest[:12]}.conf'
                        (raw/filename).write_bytes(data)
                        row=dict(file=filename,repository=name,path=item['path'],url=item['html_url'],blob_sha=sha,sha256=digest,license=repos[name],version='unknown',classification='public_source_unreviewed');w.writerow(row);f.flush();rows.append(row)
                    except (subprocess.SubprocessError,ValueError,KeyError,UnicodeError):errors+=1;continue
                time.sleep(7) # conservative search pacing; rate limits still possible
                if len(batch)<100:break
    print(json.dumps({'target':a.target,'collected':len(rows),'errors':errors,'qualified_real_deployments':0,'note':'Review provenance, license, secrets, completeness and version independently.'},indent=2))
    return 0 if len(rows)>=a.target else 2
if __name__=='__main__':raise SystemExit(main())
