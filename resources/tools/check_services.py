from pathlib import Path
import sys,json,threading,subprocess,os,hashlib
import urllib.request as u,urllib.error
from http.server import ThreadingHTTPServer
R=Path(__file__).resolve().parents[2]
out=Path(sys.argv[1]).resolve()
if not out.is_relative_to((R/'resources/private').resolve()):
 raise SystemExit('Choisir un dossier privé sous resources/private.')
out.mkdir(parents=True,exist_ok=True)
if len(sys.argv)==2 and any(out.iterdir()):
 raise SystemExit('Choisir un dossier de résultats vide.')
def sha(x):return hashlib.sha256(x).hexdigest()
def save(k,x):(out/(k+'.json')).write_text(json.dumps(x,ensure_ascii=False),encoding='utf8')
def read(f):return f.read_text(encoding='utf-8-sig')
def get(path,body=None,raw=False):
 q=u.Request(url+path,data=json.dumps(body).encode() if body else None,headers={'Content-Type':'application/json'})
 try:
  with u.build_opener(u.ProxyHandler({})).open(q,timeout=180) as reply:
   data=reply.read()
 except urllib.error.HTTPError as e:
  print(e.code,path,e.read()[:110]);raise
 return data if raw else json.loads(data)
if len(sys.argv)==2:
 for service in ('proxy','routeur'):
  subprocess.run([sys.executable,__file__,out,service],check=True,cwd=R/service)
 sys.exit()
service=sys.argv[2]
sys.path.insert(0,str(R/service))
import webapp
proxy=service=='proxy'
tests=R/'resources/tests'/service
private=R/'resources/private/tmp'
with (ThreadingHTTPServer if proxy else webapp.LocalServer)(('127.0.0.1',0),webapp.Handler) as server:
 threading.Thread(target=server.serve_forever,daemon=True).start()
 url=f'http://127.0.0.1:{server.server_port}'
 try:
  pages={s:sha(get(s,raw=True)) for s in (['/','/app.js','/style.css'] if proxy else ['/'])}
  get('/api/health')
  if proxy:
   for key in sorted(webapp.DEMOS):
    conf=get('/api/example/'+key)['configuration']
    assert conf
    pages[key]=sha(conf.encode())
   q=dict(configuration=get('/api/example/weak')['configuration'],backend='ttp',version='1.28.0',completeness='complete',level=2)
   save('nginx',get('/api/analyze',q));save('nginx_catalog',get('/api/catalog'))
   requests={'nginx':q}
  else:
   j=tests/'juniper_fixtures/scenarios'
   requests={
    'iosxe':dict(configuration=read(tests/'fixtures/iosxe17/xe_17_9.cfg'),os_family='iosxe',benchmark='CIS_IOS_XE_17_V2_2_2',profile_level=2,include_lower=True,input_completeness='complete'),
    'junos':dict(configuration=read(j/'enriched.conf'),os_family='junos',benchmark='CIS_JUNIPER_OS_V2_1_0',configuration_source='committed',input_completeness='complete',source_format='hierarchical',profile_level=2,include_lower=True,audit_mode='enriched',show_outputs=json.loads(read(j/'enriched_version.json'))),
    'huawei_vrp8':dict(configuration=read(tests/'huawei_fixtures/synthetic_basic.cfg'),os_family='huawei_vrp8'),
    'nokia_sros':dict(configuration=read(tests/'nokia_fixtures/audit_input.json'),os_family='nokia_sros')}
   for f in sorted((private/'ios15-final-consolidation/pro_after').glob('*-request.json')):
    requests[f.name.split('-request')[0]]=json.loads(read(f))
   assert len(requests)==12
   for case,q in requests.items():
    res=get('/api/analyze',q)
    assert res['audit'] and res['normalized']
    save(case,res)
    if case.startswith('PRO'):
     assert len(res['audit']['findings'])==90 and len(res['contextual_policy']['results'])==8
    if not case.startswith('PRO') or case.startswith('PRO01'):
     bench=q.get('benchmark') or res['audit'].get('benchmark_id') or res['audit']['profile']['benchmark']
     for action in ['catalog','manifest']:
      save(case+'_'+action,get('/api/'+action+'?benchmark='+bench))
    print(case,len(res['audit'].get('findings',res['audit'].get('results',[]))),flush=True)
  save(service+'_assets',pages)
  save(service+'_requests',requests)
  subprocess.run(['node',Path(__file__).with_name('interface.cjs'),url,out,service],check=True)
 finally:server.shutdown()
