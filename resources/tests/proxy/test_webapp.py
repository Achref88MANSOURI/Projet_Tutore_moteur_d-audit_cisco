import importlib.util
import json
from pathlib import Path
import threading
from urllib.request import Request, urlopen
from urllib.error import HTTPError
import pytest
from http.server import ThreadingHTTPServer
from webapp import Handler
from web_analysis import analyze

BASE=(Path(__file__).resolve().parents[3] / 'proxy')
WEAK=(BASE.parent/'resources/nginx/corpus/audit/weak.conf').read_text(encoding='utf-8')
PARAMS={'configuration':WEAK,'backend':'python-reference','version':'1.28.0','completeness':'complete','level':2}

@pytest.fixture(scope='module')
def url():
    with ThreadingHTTPServer(('127.0.0.1',0),Handler) as server:
        t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
        yield f'http://127.0.0.1:{server.server_port}'
        server.shutdown();t.join()

def call(url,path,payload=None,headers=None):
    hdr=headers or {}
    if payload is not None: hdr={'Content-Type':'application/json',**hdr}
    req=Request(url+path,data=json.dumps(payload).encode() if payload is not None else None,headers=hdr)
    try: res=urlopen(req,timeout=50)
    except HTTPError as e: res=e
    with res: return res.status,res.read(),res.headers

def test_health(url):
    status,body,h=call(url,'/api/health');assert status==200
    assert json.loads(body)['ttp_available']==(importlib.util.find_spec('ttp') is not None)
    assert h['Cache-Control']=='no-store'

@pytest.mark.parametrize('path,kind',[('/','text/html'),('/app.js','application/javascript'),('/style.css','text/css')])
def test_assets(url,path,kind):
    status,body,h=call(url,path);assert status==200 and h['Content-Type'].startswith(kind) and body
    assert 'script-src \'self\'' in h['Content-Security-Policy']

def test_analyze_matches_engine(url):
    status,body,_=call(url,'/api/analyze',PARAMS);assert status==200
    r=json.loads(body);assert r==analyze(PARAMS);assert r['audit']['summary']=={'total':40,'PASS':1,'FAIL':19,'NEEDS_REVIEW':19,'NOT_APPLICABLE':1}

def test_level1(url):
    status,body,_=call(url,'/api/analyze',{**PARAMS,'level':1});assert status==200 and json.loads(body)['audit']['summary']['total']==36

def test_normalize(url):
    status,body,_=call(url,'/api/normalize',PARAMS);assert status==200 and set(json.loads(body))=={'normalized'}

def test_dump(url):
    status,body,_=call(url,'/api/analyze',{**PARAMS,'format':'dump','configuration':'# configuration file /etc/nginx/nginx.conf:\n'+WEAK});assert status==200 and json.loads(body)['normalized']['source_kind']=='nginx-T'

def test_bundle(url):
    root='/etc/nginx/nginx.conf';p=BASE.parent/'resources/nginx/corpus/synthetic/multifile';files={'/etc/nginx/'+f.relative_to(p).as_posix():f.read_text() for f in p.rglob('*') if f.is_file()}
    status,body,_=call(url,'/api/analyze',{**PARAMS,'format':'bundle','root':root,'files':files});assert status==200 and json.loads(body)['normalized']['include_resolution']=='resolved_in_supplied_files'

@pytest.mark.parametrize('patch',[{'configuration':''},{'configuration':'http {'},{'level':True},{'format':'bad'},{'backend':'bad'},{'completeness':'bad'},{'root':'/etc/../nginx.conf'},{'configuration':'a'*2000001},{'extra':'x'}])
def test_invalid(url,patch):
    status,body,_=call(url,'/api/analyze',{**PARAMS,**patch});assert status==422 and 'error' in json.loads(body)

def test_cross_origin(url):
    assert call(url,'/api/analyze',PARAMS,{'Origin':'https://example.org'})[0]==403
    assert call(url,'/api/health',headers={'Host':'example.org'})[0]==403

def test_no_arbitrary_file(url):
    assert call(url,'/api/example/../../etc/passwd')[0]==404
    assert call(url,'/README.md')[0]==404

def test_catalog(url):
    status,body,_=call(url,'/api/catalog');assert status==200 and len(json.loads(body))==40

def test_incomplete(url):
    p={**PARAMS,'configuration':(BASE.parent/'resources/nginx/corpus/audit/incomplete.conf').read_text()}
    status,body,_=call(url,'/api/analyze',p);assert status==200 and json.loads(body)['audit']['summary']['NEEDS_REVIEW']==40

def test_ttp_no_fallback(url):
    status,body,_=call(url,'/api/analyze',{**PARAMS,'backend':'ttp'})
    if importlib.util.find_spec('ttp') is None: assert status==422
    else: assert status==200 and json.loads(body)['normalized']['backend']=='ttp'
