"""Loopback-only HTTP server, with bounded isolated analysis workers."""
import argparse
import importlib.util
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import subprocess
import sys
from threading import BoundedSemaphore
from web_analysis import MAX_REQUEST, MAX_RESULT

BASE=Path(__file__).resolve().parent
SLOTS=BoundedSemaphore(2)
DEMOS={'weak','hardened','override','incomplete'}

class Handler(BaseHTTPRequestHandler):
    server_version='ConfigStudioNGINX/1.0'
    sys_version=''
    def log_message(self,*args): pass
    def send_data(self,status,data,kind='application/json; charset=utf-8'):
        self.send_response(status); self.send_header('Content-Type',kind)
        self.send_header('Content-Length',str(len(data))); self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff'); self.send_header('Referrer-Policy','no-referrer')
        self.send_header('X-Frame-Options','DENY')
        self.send_header('Content-Security-Policy',"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
        self.end_headers(); self.wfile.write(data)
    def reply(self,status,obj): self.send_data(status,json.dumps(obj,ensure_ascii=True).encode())
    def allowed(self):
        host=f'127.0.0.1:{self.server.server_port}'
        return self.headers.get('Host')==host and self.headers.get('Origin') in (None,f'http://{host}') and self.headers.get('Sec-Fetch-Site') not in ('cross-site','same-site')
    def do_GET(self):
        if not self.allowed(): return self.reply(403,{'error':'Origine non autorisée.'})
        static={'/':('index.html','text/html; charset=utf-8'),'/app.js':('app.js','application/javascript; charset=utf-8'),'/style.css':('style.css','text/css; charset=utf-8')}
        if self.path in static:
            name,kind=static[self.path]; return self.send_data(200,(BASE/'web'/name).read_bytes(),kind)
        if self.path=='/api/health': return self.reply(200,{'status':'ok','ttp_available':importlib.util.find_spec('ttp') is not None,'benchmark':'3.1.0'})
        if self.path=='/api/catalog': return self.send_data(200,(BASE/'nginx_proxy/audit/catalog.json').read_bytes())
        if self.path.startswith('/api/example/') and self.path.split('/')[-1] in DEMOS:
            name=self.path.split('/')[-1]; return self.reply(200,{'configuration':(BASE.parent/'resources/nginx/corpus/audit'/f'{name}.conf').read_text(encoding='utf-8')})
        return self.reply(404,{'error':'Route inconnue.'})
    def do_POST(self):
        if not self.allowed(): return self.reply(403,{'error':'Origine non autorisée.'})
        if self.path not in ('/api/analyze','/api/normalize'): return self.reply(404,{'error':'Route inconnue.'})
        if self.headers.get_content_type()!='application/json' or self.headers.get('Transfer-Encoding'): return self.reply(415,{'error':'JSON attendu.'})
        try: n=int(self.headers.get('Content-Length','-1'))
        except ValueError: n=-1
        if not 0<n<=MAX_REQUEST: return self.reply(413,{'error':'Taille de requête invalide.'})
        if not SLOTS.acquire(blocking=False): return self.reply(429,{'error':'Serveur occupé. Réessayer après la fin de l’analyse.'})
        try:
            self.connection.settimeout(15)
            raw=self.rfile.read(n)
            if len(raw)!=n: return self.reply(400,{'error':'Requête incomplète.'})
            cmd=[sys.executable,str(BASE/'web_analysis.py')]
            if self.path=='/api/normalize': cmd.append('--normalize-only')
            p=subprocess.run(cmd,input=raw,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=45,cwd=BASE)
            if len(p.stdout)>MAX_RESULT: return self.reply(413,{'error':'Résultat trop volumineux.'})
            try: out=json.loads(p.stdout)
            except (ValueError,UnicodeError): return self.reply(500,{'error':'Erreur interne du moteur.'})
            if p.returncode: return self.reply(422,{'error':'Analyse refusée : vérifier syntaxe, format, limites, options et disponibilité de TTP.'})
            return self.reply(200,out)
        except subprocess.TimeoutExpired: return self.reply(504,{'error':'Temps maximal d’analyse dépassé.'})
        except (OSError,ValueError): return self.reply(400,{'error':'Requête interrompue ou invalide.'})
        finally: SLOTS.release()

def main():
    p=argparse.ArgumentParser(); p.add_argument('--port',type=int,default=8001); a=p.parse_args()
    with ThreadingHTTPServer(('127.0.0.1',a.port),Handler) as server:
        print(f'Config Studio NGINX : http://127.0.0.1:{server.server_port}',flush=True)
        try: server.serve_forever()
        except KeyboardInterrupt: pass
if __name__=='__main__': main()
