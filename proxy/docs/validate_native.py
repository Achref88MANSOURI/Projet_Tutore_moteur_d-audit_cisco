"""Reproducible native syntax smoke test, only for the repository's synthetic fixtures.
Requires openssl, nginx, and an existing unprivileged account (www-data on Debian).
No service is started. Never use this script for user-supplied configurations.
"""
import json
from pathlib import Path
import subprocess
import tempfile
import sys

BASE=Path(__file__).resolve().parents[1]
def main():
    import pwd
    user=next((u for u in ('nginx','www-data','nobody') if has_user(pwd,u)),None)
    if user is None: raise RuntimeError('No suitable service account')
    out=[]
    with tempfile.TemporaryDirectory() as d:
        t=Path(d); (t/'logs').mkdir(); (t/'certs').mkdir()
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(t/'certs/site.key'),'-out',str(t/'certs/site.pem'),'-days','1','-subj','/CN=app.example.test'],check=True,capture_output=True)
        for name in ('ca.pem','client.pem'): (t/'certs'/name).write_bytes((t/'certs/site.pem').read_bytes())
        (t/'certs/client.key').write_bytes((t/'certs/site.key').read_bytes())
        for name in ('hardened','weak','override'):
            s=(BASE/'corpus/audit'/f'{name}.conf').read_text().replace('/etc/nginx/certs/',str(t/'certs')+'/').replace('/var/log/nginx/',str(t/'logs')+'/').replace('https://backend.example.test','https://127.0.0.1:9443').replace('http://backend','http://127.0.0.1:9001').replace('http://legacy','http://127.0.0.1:9002').replace('user nginx;',f'user {user};')
            f=t/f'{name}.conf'; f.write_text('pid '+str(t/'nginx.pid')+';\n'+s)
            r=subprocess.run(['nginx','-t','-p',d+'/', '-c',str(f)],capture_output=True,text=True)
            out.append({'fixture':name,'returncode':r.returncode,'stderr':r.stderr.strip().replace(d,'<temp>')})
    result={'version':subprocess.run(['nginx','-v'],capture_output=True,text=True).stderr.strip(),'method':'nginx -t on adapted synthetic fixtures; temporary certificates, paths, loopback upstreams and local service user; no service started','local_user':user,'results':out}
    print(json.dumps(result,indent=2)); return int(any(x['returncode'] for x in out))

def has_user(pwd,user):
    try: return pwd.getpwnam(user).pw_uid!=0
    except KeyError: return False

if __name__=='__main__': sys.exit(main())
